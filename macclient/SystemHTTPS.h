// Private to the signed service and its current TUN session. The only
// variable parts of the tuple are the source port and synthetic DNS index.
// No command, arbitrary address, PID or path is accepted from the worker.
#import <libproc.h>

typedef struct {
    BOOL v6;
    uint16_t port;
    struct in6_addr local, remote;
} MPHTTPSQuery;

static BOOL queryNumber(id value, NSUInteger min, NSUInteger max) {
    if (![value isKindOfClass:NSNumber.class]) return NO;
    NSUInteger n=[value unsignedIntegerValue];
    return n>=min && n<=max && [value isEqualToNumber:@(n)];
}

static BOOL parseHTTPS(NSDictionary *request, MPHTTPSQuery *q) {
    if (!queryNumber(request[@"httpsOwner"],1,UINT32_MAX) ||
        !queryNumber(request[@"port"],1,65535) || !queryNumber(request[@"index"],4,65534) ||
        !queryNumber(request[@"v6"],0,1)) return NO;
    *q=(MPHTTPSQuery){.port=[request[@"port"] unsignedShortValue],.v6=[request[@"v6"] boolValue]};
    if (q->v6) {
        inet_pton(AF_INET6,"fd4d:5054:3200::1",&q->local);
    } else {
        inet_pton(AF_INET,"198.18.0.1",&q->local.s6_addr[12]);
    }
    q->remote=q->local;
    unsigned index=[request[@"index"] unsignedIntValue];
    q->remote.s6_addr[14]=index>>8;
    q->remote.s6_addr[15]=index;
    return YES;
}

static uint64_t httpsGeneration(pid_t pid, int fd, MPHTTPSQuery q) {
    struct socket_fdinfo s={0};
    if (proc_pidfdinfo(pid,fd,PROC_PIDFDSOCKETINFO,&s,sizeof s)!=sizeof s ||
        s.psi.soi_kind!=SOCKINFO_TCP || s.psi.soi_protocol!=IPPROTO_TCP ||
        s.psi.soi_proto.pri_tcp.tcpsi_state!=TSI_S_ESTABLISHED) return 0;
    struct in_sockinfo *ip=&s.psi.soi_proto.pri_tcp.tcpsi_ini;
    if (ntohs(ip->insi_lport)!=q.port || ntohs(ip->insi_fport)!=443 ||
        (ip->insi_vflag & (INI_IPV4|INI_IPV6))!=(q.v6?INI_IPV6:INI_IPV4)) return 0;
    int start=q.v6?0:12;
    if (memcmp(ip->insi_laddr.ina_6.s6_addr+start,q.local.s6_addr+start,16-start) ||
        memcmp(ip->insi_faddr.ina_6.s6_addr+start,q.remote.s6_addr+start,16-start)) return 0;
    return ip->insi_gencnt;
}

// Only these system accounts may supply a socket in addition to root.
// Resolve local IDs once, never accept an account or path from the worker.
typedef struct { uid_t update, store, trust, download; } MPUpdateAccounts;

static uid_t serviceUID(const char *name) {
    struct passwd entry, *result=NULL;
    char buffer[4096];
    if (getpwnam_r(name,&entry,buffer,sizeof buffer,&result) || !result ||
        !entry.pw_uid || entry.pw_uid>=500 || strcmp(entry.pw_name,name)) return (uid_t)-1;
    return entry.pw_uid;
}

static MPUpdateAccounts updateAccounts(void) {
    static MPUpdateAccounts accounts;
    static dispatch_once_t once;
    dispatch_once(&once,^{
        accounts.update=serviceUID("_softwareupdate");
        accounts.store=serviceUID("_appstore");
        accounts.trust=serviceUID("_trustd");
        accounts.download=serviceUID("_nsurlsessiond");
    });
    return accounts;
}

static BOOL allowedHTTPSProcess(MPUpdateAccounts accounts, uid_t uid, const char *path) {
    if (!path || !*path || uid==(uid_t)-1) return NO;
    if (!uid) return YES;
    if (uid==accounts.download) return !strcmp(path,"/usr/libexec/nsurlsessiond");
    if (uid==accounts.trust) return !strcmp(path,"/usr/libexec/trustd");
    if (uid==accounts.update)
        return !strcmp(path,"/System/Library/PrivateFrameworks/MobileSoftwareUpdate.framework/Support/softwareupdated") ||
               !strcmp(path,"/System/Library/CoreServices/Software Update.app/Contents/Resources/softwareupdated");
    return uid==accounts.store &&
           !strcmp(path,"/System/Library/PrivateFrameworks/AppStoreDaemon.framework/Support/appstored");
}

static BOOL httpsProcess(pid_t pid, uid_t uid, struct proc_bsdinfo *info) {
    return pid>0 && proc_pidinfo(pid,PROC_PIDTBSDINFO,0,info,sizeof *info)==sizeof *info &&
           info->pbi_pid==pid && info->pbi_uid==uid && info->pbi_ruid==uid;
}

// Bound the work on the lease thread. Never return a partial match on timeout.
static NSString *systemHTTPSOwner(MPHTTPSQuery q, pid_t *pidOut) {
    double until=now()+0.20;
    MPUpdateAccounts accounts=updateAccounts();
    uid_t users[]={0,accounts.update,accounts.store,accounts.trust,accounts.download};
    pid_t pids[2048];
    struct proc_fdinfo fds[4096];
    pid_t found=0;
    int descriptor=-1;
    uint64_t generation=0;
    struct proc_bsdinfo owner={0};
    for (size_t u=0;u<sizeof users/sizeof users[0];u++) {
        uid_t uid=users[u];
        if (uid==(uid_t)-1) continue;
        int size=proc_listpids(PROC_UID_ONLY,uid,pids,sizeof pids);
        if (size<0 || size>=sizeof pids || (!size && !uid)) return nil;
        for (int i=0;i<size/sizeof(pid_t);i++) {
            if (now()>until) return nil;
            pid_t pid=pids[i];
            struct proc_bsdinfo info={0};
            if (!httpsProcess(pid,uid,&info)) continue;
            int bytes=proc_pidinfo(pid,PROC_PIDLISTFDS,0,fds,sizeof fds);
            if (bytes<=0) continue;
            if (bytes>=sizeof fds) return nil;
            for (int j=0;j<bytes/sizeof(*fds);j++) {
                if (fds[j].proc_fdtype!=PROX_FDTYPE_SOCKET) continue;
                if (now()>until) return nil;
                uint64_t g=httpsGeneration(pid,fds[j].proc_fd,q);
                if (!g) continue;
                if (found && (found!=pid || generation!=g)) return nil;
                found=pid;
                owner=info;
                descriptor=fds[j].proc_fd;
                generation=g;
            }
        }
    }
    struct proc_bsdinfo current={0};
    char path[PROC_PIDPATHINFO_MAXSIZE]={0};
    if (!found || proc_pidpath(found,path,sizeof path)<=0 || !httpsProcess(found,owner.pbi_uid,&current) ||
        !allowedHTTPSProcess(accounts,owner.pbi_uid,path) ||
        owner.pbi_start_tvsec!=current.pbi_start_tvsec || owner.pbi_start_tvusec!=current.pbi_start_tvusec ||
        httpsGeneration(found,descriptor,q)!=generation || now()>until) return nil;
    *pidOut=found;
    return [NSString stringWithUTF8String:path].lastPathComponent;
}

static BOOL respondHTTPS(int fd, NSDictionary *request) {
    MPHTTPSQuery q;
    if (!parseHTTPS(request,&q)) return NO;
    pid_t pid=0;
    NSString *name=systemHTTPSOwner(q,&pid);
    if (name.length>96) name=nil;
    NSDictionary *reply=@{@"id":request[@"httpsOwner"],@"name":name?:@"",@"pid":@(name?pid:0)};
    NSMutableData *data=[[NSJSONSerialization dataWithJSONObject:reply options:0 error:nil] mutableCopy];
    if (!data) return NO;
    [data appendBytes:"\n" length:1];
    return send(fd,data.bytes,data.length,MSG_DONTWAIT)==(ssize_t)data.length;
}
