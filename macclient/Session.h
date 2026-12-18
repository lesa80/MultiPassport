// The control and capture channels are anonymous socket pairs. Only the
// authenticated XPC connection for this lease can receive their other ends.
#include <sys/stat.h>

#ifdef MP_SERVICE
#include <stdatomic.h>
#include <os/log.h>

// The lease itself supervises mpcapture. Independently supervise the lease
// thread, including blocking system calls during teardown. Uptime excludes
// sleep. A stale timer must never stop a subsequent lease.
static _Atomic uint64_t leasePulse;
static uint64_t awakeNanos(void) { return clock_gettime_nsec_np(CLOCK_UPTIME_RAW); }
static void pulseLease(void) { atomic_store(&leasePulse, awakeNanos()); }
static BOOL claimStalledLease(uint64_t current) {
    uint64_t pulse=atomic_load(&leasePulse);
    return pulse && current>pulse && current-pulse>=12ULL*NSEC_PER_SEC &&
        atomic_compare_exchange_strong(&leasePulse,&pulse,0);
}
static void watchLease(void) {
    if (!claimStalledLease(awakeNanos())) return;
    // launchd serves the next XPC request. Process exit releases the
    // temporary DNS store and the client channel. The route journal stays
    // intact for the normal ownership checks on the next lease.
    os_log_error(OS_LOG_DEFAULT,"MultiPassport: stalled TUN lease, releasing helper");
    _exit(1);
}
#else
static void pulseLease(void) {}
#endif

static int controlFD = -1;
static int pendingScope = -1;
#ifdef MP_SERVICE
static int tunnelChannel(void);
static int offerTunnel(int tun) {
    int fd=tunnelChannel();
    if(fd<0)return -1;
    char tag='T';
    struct iovec iov={.iov_base=&tag,.iov_len=1};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } rights={0};
    struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1,.msg_control=rights.bytes,.msg_controllen=sizeof rights.bytes};
    struct cmsghdr *c=CMSG_FIRSTHDR(&msg);
    c->cmsg_level=SOL_SOCKET;
    c->cmsg_type=SCM_RIGHTS;
    c->cmsg_len=CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c),&tun,sizeof tun);
    if(sendmsg(fd,&msg,0)!=1){
        close(fd);
        return -1;
    }
    return fd;
}
#endif
static BOOL autoRecover, retryNow, waiting, networkChanged;
// Only the first attempt on a new physical path gets a shorter startup
// watchdog and one retry without backoff. Never shorten a healthy lease.
static BOOL firstOnPath;
static NSString *lastProblem;
static double connectedAt;

static BOOL hasLease(void) {
    SCDynamicStoreRef s = SCDynamicStoreCreate(NULL, CFSTR("MultiPassport session"), NULL, NULL);
    if (!s) return NO;
    CFPropertyListRef value = SCDynamicStoreCopyValue(s, CFSTR("State:/Network/Service/MultiPassport2Pilot/DNS"));
    CFRelease(s);
    if (value) CFRelease(value);
    return value != NULL;
}

// Never block the lease watchdog on a stalled UI. A short write breaks
// framing, so fail closed instead of delivering a truncated status record.
static void sendEvent(NSDictionary *event) {
    if (controlFD < 0 || interrupted) return;
    NSMutableData *data = [[NSJSONSerialization dataWithJSONObject:event options:0 error:nil] mutableCopy];
    if (!data) return;
    [data appendBytes:"\n" length:1];
    if (write(controlFD,data.bytes,data.length) != (ssize_t)data.length) interrupted = SIGPIPE;
}

static void problem(NSString *message) {
    lastProblem = [message copy];
    sendEvent(@{@"event":@"problem",@"message":message});
}

// No path, command line or interface is ever supplied by the control channel.
static BOOL running(void) {
    pulseLease();
    if (controlFD < 0 || interrupted) return !interrupted;
    char commands[32];
    ssize_t count = recv(controlFD,commands,sizeof(commands),MSG_DONTWAIT);
    if (count < 0 && (errno == EAGAIN || errno == EINTR)) return YES;
    if (count <= 0) interrupted = SIGTERM;
    for (ssize_t i=0; i<count; i++) {
        switch (commands[i]) {
            case 'G': pendingScope = 1; break;
            case 'g': pendingScope = 0; break;
            case 'R': retryNow = YES; break;
            case 'N':
                if (autoRecover) {
                    networkChanged = YES;
                    if (waiting) retryNow = YES;
                }
                break;
            case '0': autoRecover = networkChanged = firstOnPath = NO; break;
            case '1': autoRecover = YES; break;
            default: interrupted = SIGTERM; break;
        }
    }
    return !interrupted;
}

static int retryDelay(unsigned failures) {
    return failures >= 4 ? 45 : 3 << failures;
}

static BOOL delayUntil(double until) {
    while (running() && !retryNow && now() < until) {
        struct pollfd p = {.fd=controlFD,.events=POLLIN};
        poll(&p,1,200);
        if (waiting && !autoRecover) return NO;
    }
    retryNow = NO;
    return !interrupted;
}

static int __attribute__((unused)) manageSession(BOOL trial, BOOL handover, int (^attempt)(void)) {
    firstOnPath = networkChanged = NO;
    if (handover && hasLease()) {
        sendEvent(@{@"event":@"handover"});
        double deadline = now() + 300;
        while (running() && hasLease()) {
            if (now() >= deadline) return fail(@"Предыдущий сеанс TUN всё ещё работает.");
            if (!delayUntil(now()+0.5)) return 0;
        }
        if (!delayUntil(now()+1.0)) return 0;
    }
    unsigned failures = 0;
    while (running()) {
      @autoreleasepool {
        lastProblem = nil;
        connectedAt = 0;
        networkChanged = NO;
        sendEvent(@{@"event":@"checking"});
        int result = attempt();
        if (!running() || result == 0 || trial || !autoRecover || result == 2) return result;
        // The old DNS lease and tunnel are gone. Repeat the full preflight
        // immediately, without taking an address or route from the UI.
        if (networkChanged || (firstOnPath && !connectedAt)) {
            firstOnPath = networkChanged;
            failures = 0;
            continue;
        }
        firstOnPath = NO;
        if (connectedAt && now()-connectedAt >= 45) failures = 0;
        int delay = retryDelay(failures++);
        waiting = YES;
        sendEvent(@{@"event":@"waiting",@"delay":@(delay),@"attempt":@(failures),
                    @"message":lastProblem ?: @"Соединение прервано"});
        BOOL again = delayUntil(now()+delay);
        waiting = NO;
        if (!again || !autoRecover) break;
        if (networkChanged) {
            firstOnPath = YES;
            failures = 0;
        }
      }
    }
    return 0;
}
