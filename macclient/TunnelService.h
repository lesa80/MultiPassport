// Privileged entry point. No shell, user-supplied executable, path or
// network parameters on the XPC interface. The lease validates worker plans.
#import <libproc.h>
#import <sys/stat.h>
#import <ifaddrs.h>

#define MP_LABEL @"local.multipassport.client2.tun"
#define MP_CLIENT "/Applications/MultiPassport Client.app/Contents/MacOS/MultiPassportClient"

@protocol MPTunnelService
- (void)sessionState:(void (^)(NSInteger))reply;
- (void)begin:(NSInteger)flags reply:(void (^)(NSFileHandle *))reply;
- (void)capture:(void (^)(NSFileHandle *))reply;
@end

static uid_t owner;
static NSString *requirement;

static BOOL allowedUser(uid_t uid) {
    struct stat console;
    return uid && uid == owner && !stat("/dev/console",&console) && console.st_uid == uid;
}

static int makeChannel(NSFileHandle **remote) {
    int pair[2], yes=1;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return -1;
    for (int i=0; i<2; i++) {
        if (fcntl(pair[i], F_SETFD, FD_CLOEXEC) ||
            setsockopt(pair[i], SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes))) {
            close(pair[0]); close(pair[1]);
            return -1;
        }
    }
    *remote = [[NSFileHandle alloc] initWithFileDescriptor:pair[1] closeOnDealloc:YES];
    return pair[0];
}

@interface MPLease : NSObject <MPTunnelService>
@property(nonatomic,strong) NSFileHandle *pending;
@property(nonatomic) BOOL closed;
@end

// Only one TUN can own the dynamic DNS key. Only the lease thread touches
// the watchdog globals. Access to the XPC end is synchronized with teardown.
static MPLease *active;

// A released XPC connection may still be tearing down DNS and utun.
// Never remove a resolver or route owned by another session.
static BOOL hasTunnelAddress(void) {
    struct ifaddrs *list=NULL;
    if (getifaddrs(&list)) return NO;
    BOOL found=NO;
    for (struct ifaddrs *a=list;a;a=a->ifa_next) {
        if (!a->ifa_addr || a->ifa_addr->sa_family!=AF_INET ||
            strncmp(a->ifa_name,"utun",4) || !(a->ifa_flags & IFF_POINTOPOINT)) continue;
        if (((struct sockaddr_in *)a->ifa_addr)->sin_addr.s_addr==inet_addr("198.18.0.1") &&
            a->ifa_dstaddr && a->ifa_dstaddr->sa_family==AF_INET &&
            ((struct sockaddr_in *)a->ifa_dstaddr)->sin_addr.s_addr==inet_addr("198.18.0.2")) {
            found=YES;
            break;
        }
    }
    freeifaddrs(list);
    return found;
}
static int tunnelChannel(void) {
    @synchronized(MPLease.class) {
        if (!active || active.closed || !allowedUser(owner)) return -1;
        NSFileHandle *pending=nil;
        int fd=makeChannel(&pending);
        active.pending=pending;
        return fd;
    }
}

@implementation MPLease
// Values match PreviousSession in ConnectionState.swift. No process handles
// or privileged operations are exposed to the querying connection.
- (void)sessionState:(void (^)(NSInteger))reply {
    @synchronized(MPLease.class) {
        if (self.closed || !allowedUser(owner)) { reply(-1); return; }
        if (active) {
            char peek;
            BOOL closing=active.closed || controlFD<0 ||
                recv(controlFD,&peek,1,MSG_PEEK|MSG_DONTWAIT)==0;
            reply(closing ? 1 : 2);
            return;
        }
        BOOL dns=hasLease(), tunnel=hasTunnelAddress();
        reply(dns && tunnel ? 3 : (dns || tunnel ? 1 : 0));
    }
}
- (void)capture:(void (^)(NSFileHandle *))reply {
    @synchronized(MPLease.class) {
        reply(active==self && !self.closed && allowedUser(owner) ? self.pending : nil);
        self.pending=nil;
    }
}
- (void)invalidate {
    @synchronized(MPLease.class) {
        self.closed=YES;
        self.pending=nil;
        if (active==self && controlFD>=0) shutdown(controlFD,SHUT_RDWR);
    }
}
- (void)begin:(NSInteger)flags reply:(void (^)(NSFileHandle *))reply {
    BOOL full=flags&1, trial=(flags&2)!=0, recover=(flags&4)!=0, handover=(flags&8)!=0;
    @synchronized(MPLease.class) {
        if (active || self.closed || !allowedUser(owner) || (flags & ~15) || (trial && (recover || handover))) {
            reply(nil);
            return;
        }
        NSFileHandle *peer=nil;
        int fd=makeChannel(&peer);
        if (fd<0 || fcntl(fd,F_SETFL,O_NONBLOCK)) {
            if(fd>=0) close(fd);
            reply(nil);
            return;
        }
        pulseLease();
        active=self;
        controlFD=fd;
        interrupted=0;
        retryNow=waiting=NO;
        autoRecover=recover;
        lastProblem=nil;
        reply(peer);
    }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0), ^{
        @autoreleasepool {
            int status=manageSession(trial,handover,^int{
                if (!allowedUser(owner)) return 2;
                return attemptLease(full,trial,YES,owner,0,NULL,NULL);
            });
            sendEvent(@{@"event":@"finished",@"message":status?(lastProblem?:@"Сеанс завершился с ошибкой"):@""});
            @synchronized(MPLease.class) {
                self.pending=nil;
                close(controlFD);
                controlFD=-1;
                atomic_store(&leasePulse,0);
                active=nil;
            }
        }
    });
}
@end

@interface MPListener : NSObject <NSXPCListenerDelegate>
@end
@implementation MPListener
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)peer {
    char path[PROC_PIDPATHINFO_MAXSIZE];
    if (!allowedUser(peer.effectiveUserIdentifier) ||
        proc_pidpath(peer.processIdentifier,path,sizeof path)<=0 || strcmp(path,MP_CLIENT)) return NO;
    // Pin the precise local build on every XPC message, not just the PID.
    [peer setCodeSigningRequirement:requirement];
    MPLease *session=[MPLease new];
    peer.exportedInterface=[NSXPCInterface interfaceWithProtocol:@protocol(MPTunnelService)];
    peer.exportedObject=session;
    peer.invalidationHandler=^{ [session invalidate]; };
    peer.interruptionHandler=^{ [session invalidate]; };
    [peer resume];
    return YES;
}
@end

int main(int argc, char **argv) {
    @autoreleasepool {
        if (geteuid()!=0 || argc!=3 || strlen(argv[2])!=40 ||
            strspn(argv[2],"0123456789abcdef")!=40) return 2;
        owner=(uid_t)strtoul(argv[1],NULL,10);
        if (!owner) return 2;
        requirement=[NSString stringWithFormat:@"identifier \"local.multipassport.client2\" and cdhash H\"%s\"",argv[2]];
        signal(SIGPIPE,SIG_IGN);
        signal(SIGTERM,SIG_DFL);
        NSXPCListener *listener=[[NSXPCListener alloc] initWithMachServiceName:MP_LABEL];
        MPListener *delegate __attribute__((objc_precise_lifetime))=[MPListener new];
        listener.delegate=delegate;
        dispatch_source_t watchdog=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,
            dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0));
        if (!watchdog) return 1;
        dispatch_source_set_timer(watchdog,dispatch_time(DISPATCH_TIME_NOW,NSEC_PER_SEC),
                                  NSEC_PER_SEC,100*NSEC_PER_MSEC);
        dispatch_source_set_event_handler(watchdog,^{ watchLease(); });
        dispatch_resume(watchdog);
        [listener resume];
        [NSRunLoop.currentRunLoop run];
        dispatch_source_cancel(watchdog);
    }
    return 0;
}
