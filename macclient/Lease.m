#include <arpa/inet.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#import <Foundation/Foundation.h>
#import <SystemConfiguration/SystemConfiguration.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <pwd.h>
#include <grp.h>
#include <poll.h>

static volatile sig_atomic_t interrupted;
static void __attribute__((unused)) stop(int sig) { interrupted = sig; }

static BOOL commandTimedOut;

static NSString *runBounded(NSString *path, NSArray *args, double timeout) {
    commandTimedOut=NO;
    NSTask *p = [NSTask new];
    p.executableURL = [NSURL fileURLWithPath:path];
    p.arguments = args;
    NSPipe *pipe = [NSPipe pipe];
    p.standardOutput = pipe;
    dispatch_semaphore_t exited=dispatch_semaphore_create(0);
    p.terminationHandler=^(NSTask *task){ dispatch_semaphore_signal(exited); };
    if (![p launchAndReturnError:nil]) return nil;
    // Drain large netstat output while waiting. Never let a stalled route
    // lookup after DHCP hold the session (or the DNS store) indefinitely.
    uint64_t deadline=clock_gettime_nsec_np(CLOCK_UPTIME_RAW)+(uint64_t)(timeout*NSEC_PER_SEC);
    NSMutableData *data=[NSMutableData data];
    struct pollfd f={.fd=pipe.fileHandleForReading.fileDescriptor,.events=POLLIN};
    BOOL eof=NO;
    while (clock_gettime_nsec_np(CLOCK_UPTIME_RAW)<deadline) {
        int ready=poll(&f,1,100);
        if (ready<0 && errno==EINTR) continue;
        if (ready<0) break;
        if (!ready) continue;
        char bytes[16384];
        ssize_t count=read(f.fd,bytes,sizeof bytes);
        if (!count) { eof=YES; break; }
        if (count<0 && errno==EINTR) continue;
        if (count<0) break;
        [data appendBytes:bytes length:count];
    }
    uint64_t current=clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    int64_t remaining=current>=deadline ? 0 : (int64_t)(deadline-current);
    if (!eof || dispatch_semaphore_wait(exited,dispatch_time(DISPATCH_TIME_NOW,remaining))) {
        commandTimedOut=YES;
        if (p.running) [p terminate];
        [pipe.fileHandleForReading closeFile];
        fprintf(stderr,"MultiPassport: timeout %s\n",path.lastPathComponent.UTF8String);
        return nil;
    }
    return p.terminationStatus ? nil : [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}

static NSString *run(NSString *path, NSArray *args) {
    return runBounded(path,args,2.0);
}

static int fail(NSString *message);
static double now(void) { return clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)/1e9; }
#include "Session.h"
#ifdef MP_SERVICE
#include "SystemHTTPS.h"
#endif
#include "RemoteRoutes.h"

static int fail(NSString *message) {
    problem(message);
    fprintf(stderr, "%s\n",message.UTF8String);
    return 1;
}

static NSString *routeInterface(NSString *ip) {
    NSString *report=run(@"/sbin/route",[ip containsString:@":"] ? @[@"-n",@"get",@"-inet6",ip] : @[@"-n",@"get",ip]);
    for(NSString *line in [report componentsSeparatedByString:@"\n"]){
        NSString *s=[line stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        if([s hasPrefix:@"interface: "]) return [s substringFromIndex:11];
    }
    return nil;
}

static BOOL precheck(BOOL full) {
    NSString *list=run(@"/usr/sbin/netstat",@[@"-rn",@"-f",@"inet"]);
    if(!list.length)return !fail(@"Не удалось проверить маршруты macOS.");
    for(NSString *row in [list componentsSeparatedByString:@"\n"]){
        NSString *dest=[row componentsSeparatedByCharactersInSet:NSCharacterSet.whitespaceCharacterSet].firstObject;
        if([dest hasPrefix:@"198.18."]||[dest hasPrefix:@"198.18/"]||[dest isEqual:@"198.18"])
            return !fail(@"Сеть виртуальных адресов 198.18.0.0/16 уже занята.");
    }
    if(full){
        for(NSString *sample in @[@"1.0.0.1",@"192.0.2.1",@"198.18.0.2"]){
            NSString *nic=routeInterface(sample);
            if(![nic hasPrefix:@"en"])
                return !fail([NSString stringWithFormat:@"Полный режим недоступен · маршрут %@ через %@. Проверьте активные VPN и маршрут через физическую сеть.",sample,nic?:@"неизвестный интерфейс"]);
        }
    }
    return YES;
}

static int createTun(char *dev) {
    int fd=socket(PF_SYSTEM,SOCK_DGRAM,SYSPROTO_CONTROL);
    struct ctl_info ctl={0};
    strlcpy(ctl.ctl_name,UTUN_CONTROL_NAME,sizeof ctl.ctl_name);
    if(fd<0)return -1;
    if(ioctl(fd,CTLIOCGINFO,&ctl)<0){close(fd);return -1;}
    struct sockaddr_ctl addr={.sc_len=sizeof addr,.sc_family=AF_SYSTEM,.ss_sysaddr=AF_SYS_CONTROL,.sc_id=ctl.ctl_id};
    socklen_t len=IFNAMSIZ;
    if(connect(fd,(struct sockaddr *)&addr,sizeof addr)<0 ||
        getsockopt(fd,SYSPROTO_CONTROL,UTUN_OPT_IFNAME,dev,&len)<0){close(fd);return -1;}
    fcntl(fd,F_SETFD,FD_CLOEXEC);
    return fd;
}

static BOOL addRoute(NSString *iface, NSString *base, NSString *mask) {
    return run(@"/sbin/route",@[@"-n",@"add",@"-net",base,@"-netmask",mask,@"-interface",iface])!=nil;
}
static BOOL validSuffixes(NSArray *suffixes) {
    if(![suffixes isKindOfClass:NSArray.class]||!suffixes.count||suffixes.count>101)return NO;
    NSPredicate *valid=[NSPredicate predicateWithFormat:@"SELF MATCHES %@",@"([a-z0-9][a-z0-9-]{0,62}\\.)*[a-z0-9][a-z0-9-]{0,62}"];
    for(id name in suffixes)if(![name isKindOfClass:NSString.class]||![valid evaluateWithObject:name])return NO;
    return YES;
}

static BOOL publishDNS(SCDynamicStoreRef store,NSArray *suffixes,BOOL full,BOOL replace) {
    if(!validSuffixes(suffixes))return NO;
    NSMutableArray *domains=[suffixes mutableCopy];
    if(full)[domains addObject:@""];
    NSMutableArray *orders=[NSMutableArray array];
    for(NSUInteger i=0;i<domains.count;i++)[orders addObject:@96000];
    NSDictionary *dns=@{@"ServerAddresses":@[@"198.18.0.2"],@"SupplementalMatchDomains":domains,
       @"SupplementalMatchOrders":orders,@"SupplementalMatchDomainsNoSearch":@YES};
    CFStringRef key=CFSTR("State:/Network/Service/MultiPassport2Pilot/DNS");
    CFStringRef bridge=CFSTR("State:/Network/Service/MultiPassport2Update/DNS");
    CFDictionaryRef value=(__bridge CFDictionaryRef)dns;
    if(!replace)return SCDynamicStoreAddTemporaryValue(store,key,value);
    // Preserve temporary ownership on process death and avoid a resolver gap.
    if(!SCDynamicStoreAddTemporaryValue(store,bridge,value))return NO;
    if(!SCDynamicStoreRemoveValue(store,key)||!SCDynamicStoreAddTemporaryValue(store,key,value))return NO;
    return SCDynamicStoreRemoveValue(store,bridge);
}

#include "ScopedRoutes.h"

static BOOL install(NSDictionary *plan, NSString *iface, BOOL full, SCDynamicStoreRef store, NSMutableArray *scoped) {
    NSString *ip=plan[@"server"], *nic=plan[@"interface"];
    if(![routeInterface(ip) isEqual:nic])return !fail(@"Сервер недоступен напрямую.");
    if(!run(@"/sbin/ifconfig",@[iface,@"inet",@"198.18.0.1",@"198.18.0.2",@"netmask",@"255.255.255.255",@"mtu",@"1500",@"up"])||
       !addRoute(iface,@"198.18.0.0",@"255.255.0.0")||
       ![routeInterface(@"198.18.0.3") isEqual:iface])return !fail(@"Не удалось настроить сеть виртуальных адресов.");
    if([plan[@"ipv6"] boolValue]){
        // Only fixed prefixes on the newly opened interface, never a gateway
        // or command line supplied by an unprivileged worker.
        NSString *existing=routeInterface(@"2606:4700:4700::1111");
        if(full && [existing hasPrefix:@"utun"])return !fail(@"Есть другой маршрут IPv6 через VPN.");
        if(!run(@"/sbin/ifconfig",@[iface,@"inet6",@"fd4d:5054:3200::1",@"prefixlen",@"128",@"alias"]) ||
           !run(@"/sbin/route",@[@"-n",@"add",@"-inet6",@"-net",@"fd4d:5054:3200::/112",@"-interface",iface]) ||
           ![routeInterface(@"fd4d:5054:3200::4") isEqual:iface])return !fail(@"Не удалось установить сеть DNS IPv6.");
        if(full && (!run(@"/sbin/route",@[@"-n",@"add",@"-inet6",@"-net",@"2000::/3",@"-interface",iface]) ||
            ![routeInterface(@"2606:4700:4700::1111") isEqual:iface]))return !fail(@"Не удалось установить публичный маршрут IPv6.");
    }
    if(full){
        uint32_t server=ntohl(inet_addr(ip.UTF8String));
        if(!visitRoutes(server,^BOOL(uint32_t network,uint32_t mask) {
            if(!running())return NO;
            NSString *base=ipv4String(network);
            if(mask==UINT32_MAX)
                return run(@"/sbin/route",@[@"-n",@"add",@"-host",base,@"-interface",iface])!=nil;
            return addRoute(iface,base,ipv4String(mask));
        }))return !fail(@"Не удалось установить маршруты с исключением для сервера.");
        if([plan[@"groupRouting"] boolValue] || [plan[@"localRules"] boolValue])installScoped(plan,scoped);
        for(NSString *sample in @[@"1.0.0.1",@"192.0.2.1"]){
            if(![ip isEqual:sample] && ![routeInterface(sample) isEqual:iface])
                return !fail(@"Другой маршрут перехватывает публичный TCP.");
        }
    }
    if(![routeInterface(ip) isEqual:nic])return NO;
    return publishDNS(store,plan[@"suffixes"],full,NO);
}

static BOOL validPlan(NSDictionary *p) {
    if(![p isKindOfClass:NSDictionary.class]||
       (p[@"localRules"]&&![p[@"localRules"] isKindOfClass:NSNumber.class])||
       (p[@"groupRouting"]&&![p[@"groupRouting"] isKindOfClass:NSNumber.class])||
       (p[@"endpoint"]&&(![p[@"endpoint"] isKindOfClass:NSString.class]||[p[@"endpoint"] length]>21))||
       (p[@"ipv6"]&&![p[@"ipv6"] isKindOfClass:NSNumber.class])||
       (p[@"udp"]&&![@[@"",@"all",@"rules"] containsObject:p[@"udp"]])||![p[@"server"] isKindOfClass:NSString.class]||
       ![p[@"interface"] isKindOfClass:NSString.class]||![p[@"interface"] hasPrefix:@"en"]||
       ![p[@"suffixes"] isKindOfClass:NSArray.class]||![p[@"checks"] isKindOfClass:NSArray.class]||
       ![p[@"checks"] count]||![p[@"suffixes"] count]||[p[@"suffixes"] count]>101)return NO;
    struct in_addr addr;
    if(inet_pton(AF_INET,[p[@"server"] UTF8String],&addr)!=1)return NO;
    uint32_t ip=ntohl(addr.s_addr);
    if ((ip>>24)==0 || (ip>>24)==127 || (ip>>24)>=224 || (ip>>16)==0xa9fe ||
        (ip>>22)==0x191 || (ip>>17)==0x6309) return NO;
    if ([p[@"checks"] count] > 8) return NO;
    for (id check in p[@"checks"]) if (![check isKindOfClass:NSString.class]) return NO;
    return validSuffixes(p[@"suffixes"]);
}

// Read complete lines without blocking after a partial write. Ordinary
// connection logs cannot extend the watchdog.
static BOOL supervise(int fd,double maxDuration,double timeout,SCDynamicStoreRef store,BOOL full,void (^scopeChange)(BOOL,BOOL)){
    double start=now(),last=start;
    BOOL healthy=NO;
    struct pollfd p={.fd=fd,.events=POLLIN};
    NSMutableData *buf=[NSMutableData data];
    while(running()){
      @autoreleasepool {
        if(networkChanged && autoRecover && maxDuration==0)return NO;
        if(pendingScope>=0){
            BOOL enable=pendingScope==1;
            pendingScope=-1;
            if(full && scopeChange)scopeChange(NO,enable);
        }
        // Leave room for the worker's 2 s warmup and 6 s primary dial.
        double limit=firstOnPath && !healthy ? MIN(timeout,10.0) : timeout;
        if(now()-last>limit)return !fail(@"Нет подтверждения работоспособности TUN. Возвращаем сеть.");
        if(maxDuration>0&&now()-start>=maxDuration)return healthy;
        int n=poll(&p,1,250);
        if(n<0&&errno==EINTR)continue;
        if(n<0)return NO;
        if(!n)continue;
        char block[4096];
        ssize_t size=read(fd,block,sizeof block);
        if(size<=0)return NO;
        [buf appendBytes:block length:size];
        if(buf.length>65536)return NO;
        while(buf.length){
            const char *line=buf.bytes,*end=memchr(line,'\n',buf.length);
            if(!end)break;
            NSUInteger len=end-line;
            if(len==7&&!memcmp(line,"HEALTHY",7)){
                last=now();
                if(!healthy) {
                    connectedAt=last;
                    sendEvent(@{@"event":@"connected"});
                    puts("Проверено · DNS, TUN, сервер и TLS работают. Для остановки нажмите Ctrl+C.");
                }
                healthy=YES;
            }else{
                NSData *record=[NSData dataWithBytes:line length:len];
                id flow=[NSJSONSerialization JSONObjectWithData:record options:0 error:nil];
                if([flow isKindOfClass:NSDictionary.class]){
#ifdef MP_SERVICE
                    if(flow[@"httpsOwner"]){
                        if(!respondHTTPS(fd,flow))return NO;
                    }else
#endif
                    if([flow[@"switchServer"] isEqual:@YES] && autoRecover && maxDuration==0){
                        return !fail(@"Доступен новый адрес сервера, обновляем маршрут.");
                    }else if([flow[@"localRules"] isKindOfClass:NSNumber.class]){
                        if(full && scopeChange)scopeChange(YES,[flow[@"localRules"] boolValue]);
                    }else if(flow[@"dnsSuffixes"]){
                        if(!store||!publishDNS(store,flow[@"dnsSuffixes"],full,YES))
                            return !fail(@"Не удалось обновить временный DNS профиля.");
                        sendEvent(@{@"event":@"updated",@"domains":@([flow[@"dnsSuffixes"] count])});
                    }else if([flow[@"captureError"] isKindOfClass:NSString.class]) problem(flow[@"captureError"]);
                    else if(controlFD>=0)sendEvent(@{@"event":@"flow",@"data":flow});
                }
                if(controlFD<0&&isatty(STDOUT_FILENO))fwrite(line,1,len+1,stdout);
            }
            [buf replaceBytesInRange:NSMakeRange(0,len+1) withBytes:NULL length:0];
        }
      }
    }
    return YES;
}

static void reap(pid_t child){
    if(child==0){sendEvent(@{@"event":@"stopCapture"});return;}
    kill(child,SIGTERM);
    for(int i=0;i<20;i++){
        if(waitpid(child,NULL,WNOHANG)==child)return;
        usleep(50000);
    }
    kill(child,SIGKILL);
    waitpid(child,NULL,0);
}
static NSDictionary *readPlan(int fd){
    NSMutableData *data=[NSMutableData data];
    double end=now()+35;
    struct pollfd pipefd={.fd=fd,.events=POLLIN};
    while(running() && !networkChanged && now()<end && data.length<32768){
        int n=poll(&pipefd,1,300);
        if(n<0)break;
        if(!n)continue;
        char buf[4096];
        ssize_t count=read(fd,buf,sizeof buf);
        if(count<=0)break;
        [data appendBytes:buf length:count];
        if(memchr(buf,'\n',count))return [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    }
    return nil;
}

#ifndef MP_LEASE_TEST
static int attemptLease(BOOL full, BOOL trial, BOOL change, uid_t uid, gid_t gid, const char *program, char **env) {
    printf("%s · %s\n",full?"Весь публичный TCP/IPv4 и DNS":"Только домены профиля",change?"подготовка":"без изменений");
    // No default route between DHCP leases is transient. A conflicting
    // VPN still fails the normal preflight below.
    if(autoRecover && full && !routeInterface(@"1.0.0.1").length)
        return fail(@"Ожидаем подключения к сети.");
    if(!precheck(full))return 2;
    if(change){
        removeScoped([NSArray arrayWithContentsOfFile:scopeJournal]);
        if(!access(scopeJournal.fileSystemRepresentation,F_OK))return fail(@"Не удалось снять предыдущие временные маршруты.");
    }
    int out[2];
    if(pipe(out))return 1;
    char dev[IFNAMSIZ]={0};
    int fd=change?createTun(dev):open("/dev/null",O_RDONLY);
    if(fd<0){close(out[0]);close(out[1]);return fail(@"Не удалось открыть utun.");}

    pid_t child=0;
#ifdef MP_SERVICE
    {
        close(out[0]);close(out[1]);
        out[0]=offerTunnel(fd);
        close(fd);
        if(out[0]<0)return fail(@"Не удалось передать utun приложению.");
        sendEvent(@{@"event":@"capture"});
    }
#else
    {
        child=fork();
        if(child<0){close(out[0]);close(out[1]);close(fd);return fail(@"Не удалось запустить агент.");}
        if(!child){
            close(out[0]);
            if(dup2(fd,0)<0||dup2(out[1],1)<0)_exit(2);
            close(fd);close(out[1]);
            if(change&&(setgroups(1,&gid)||setgid(gid)||setuid(uid)||getuid()!=uid||geteuid()!=uid))_exit(3);
            execle(program,program,change?"capture":"plan",full?"full":"scoped",NULL,env);
            _exit(4);
        }
        close(out[1]);close(fd);
    }
#endif
    NSDictionary *plan=readPlan(out[0]);
    if(!validPlan(plan)){
        close(out[0]);
        reap(child);
        NSString *detail=[plan isKindOfClass:NSDictionary.class]?plan[@"captureError"]:nil;
        return fail([detail isKindOfClass:NSString.class]?detail:@"Не удалось проверить сеанс или профиль сервера.");
    }
    NSString *ip=plan[@"server"],*nic=plan[@"interface"];
    if(![routeInterface(ip) isEqual:nic]){close(out[0]);reap(child);return fail(@"Маршрут до сервера не совпал с физической сетью.");}
    printf("Сервер %s · исключён через %s · DNS-суффиксов %lu\n",ip.UTF8String,nic.UTF8String,(unsigned long)[plan[@"suffixes"] count]);
    for(NSString *result in plan[@"checks"])printf("mTLS · %s\n",result.UTF8String);
    if(!change){close(out[0]);waitpid(child,NULL,0);return 0;}
    NSString *iface=[NSString stringWithUTF8String:dev];
    SCDynamicStoreRef store=SCDynamicStoreCreate(NULL,CFSTR("MultiPassport 2"),NULL,NULL);
    BOOL ok=NO;
    pendingScope=-1;
    NSMutableArray *scoped=[NSMutableArray array];
    if(running()&&!networkChanged&&store&&install(plan,iface,full,store,scoped)){
        printf("%s · проверяем путь через TUN · %s\n",dev,trial?"откат через 60 секунд":"до Ctrl+C или потери связи");
        sendEvent(@{@"event":@"installed",@"ipv6":plan[@"ipv6"]?:@NO,@"udp":plan[@"udp"]?:@"",@"interface":iface,@"server":ip,@"endpoint":plan[@"endpoint"]?:@"",@"external":@(!localServer(ntohl(inet_addr(ip.UTF8String)))),@"domains":@([plan[@"suffixes"] count])});
        __block BOOL groups=[plan[@"groupRouting"] boolValue], rules=[plan[@"localRules"] boolValue];
        ok=supervise(out[0],trial?60:0,28,store,full,^(BOOL fromRules,BOOL active){
            if(fromRules)rules=active; else groups=active;
            BOOL enable=groups||rules;
            if(enable && !scoped.count)installScoped(plan,scoped);
            if(!enable && scoped.count){
                removeScoped(scoped);
                [scoped removeAllObjects];
                NSArray *pending=[NSArray arrayWithContentsOfFile:scopeJournal];
                if(pending)[scoped addObjectsFromArray:pending];
            }
        });
    }
    if(store)CFRelease(store);
    removeScoped(scoped);
    close(out[0]);
    reap(child);
    // Never remove foreign routes. utun routes expire with the descriptor.
    for(int i=0;i<30&&if_nametoindex(dev)!=0;i++)usleep(100000);
    if(if_nametoindex(dev)){
        fail(@"Не удалось подтвердить удаление utun.");
        return 2;
    }
    if(![routeInterface(ip) isEqual:nic])return fail(@"Путь к серверу изменился.");
    puts("Временная DNS-сессия закрыта. Интерфейс снят. Прямой путь до сервера сохранён.");
    return ok?0:1;
}
#ifdef MP_SERVICE
#include "TunnelService.h"
#else
int main(int argc, char **argv){
 @autoreleasepool {
    setbuf(stdout,NULL);
    BOOL full=NO,apply=NO,trial=NO,verify=NO;
    for(int i=1;i<argc;i++){
        if(!strcmp(argv[i],"--full"))full=YES;
        else if(!strcmp(argv[i],"--verify-routes"))verify=YES;
        else if(!strcmp(argv[i],"--trial"))trial=YES;
        else if(!strcmp(argv[i],"--apply"))apply=YES;
        else return fail(@"mptun [--full] [--trial | --apply]");
    }
    if(apply&&trial)return fail(@"Выберите один режим запуска.");
    BOOL change=apply||trial;
    if(verify)return !change && precheck(full)?0:1;
    uid_t uid=getuid();
    if(change){
        uid=(uid_t)atoi(getenv("SUDO_UID")?:"0");
        if(geteuid()||!uid)return fail(@"Для запуска нужен sudo из учётной записи пользователя.");
    }else if(!geteuid())return fail(@"Проверка выполняется без sudo.");
    struct passwd *user=getpwuid(uid);
    if(!user)return 1;
    gid_t gid=user->pw_gid;
    char *home=NULL;
    if(asprintf(&home,"HOME=%s",user->pw_dir)<0)return 1;
    char *env[]={home,"PATH=/usr/bin:/bin:/usr/sbin:/sbin",NULL};
    NSString *binary=[[NSBundle.mainBundle.executablePath stringByDeletingLastPathComponent] stringByAppendingPathComponent:@"mpcapture"];
    const char *program=strdup(binary.fileSystemRepresentation);
    signal(SIGINT,stop);signal(SIGTERM,stop);signal(SIGHUP,stop);signal(SIGPIPE,SIG_IGN);
    return attemptLease(full,trial,change,uid,gid,program,env);
 }
}
#endif
#endif
