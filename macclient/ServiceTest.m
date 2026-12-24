#define MP_SERVICE
#define main serviceEntry
#include "Lease.m"
#undef main
#include <assert.h>

@interface TestListener : NSObject <NSXPCListenerDelegate>
@property(nonatomic,copy) NSString *signature;
@end

@implementation TestListener
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)peer {
    [peer setCodeSigningRequirement:self.signature];
    peer.exportedInterface=[NSXPCInterface interfaceWithProtocol:@protocol(MPTunnelService)];
    peer.exportedObject=active;
    [peer resume];
    return YES;
}
@end

static NSFileHandle *receiveOverXPC(NSString *hash, BOOL expectSuccess) {
    TestListener *delegate=[TestListener new];
    delegate.signature=[NSString stringWithFormat:@"cdhash H\"%@\"",hash];
    NSXPCListener *listener=NSXPCListener.anonymousListener;
    listener.delegate=delegate;
    [listener resume];
    NSXPCConnection *client=[[NSXPCConnection alloc] initWithListenerEndpoint:listener.endpoint];
    client.remoteObjectInterface=[NSXPCInterface interfaceWithProtocol:@protocol(MPTunnelService)];
    [client resume];
    __block NSFileHandle *peer=nil;
    __block BOOL refused=NO;
    id<MPTunnelService> proxy=[client synchronousRemoteObjectProxyWithErrorHandler:^(NSError *err){refused=YES;}];
    if(expectSuccess) {
        __block NSInteger status=-1;
        [proxy sessionState:^(NSInteger value){status=value;}];
        assert(status==2);
    }
    [proxy capture:^(NSFileHandle *socket){peer=socket;}];
    assert(refused!=expectSuccess);
    [client invalidate];
    [listener invalidate];
    return peer;
}

int main(void) {
    @autoreleasepool {
        // Test descriptor delivery with a pipe, without opening utun or
        // changing the system resolver.
        // Idle and progressing sessions must never trigger helper recovery.
        uint64_t start=awakeNanos();
        assert(!claimStalledLease(start+60*NSEC_PER_SEC));
        pulseLease();
        assert(!claimStalledLease(start+11*NSEC_PER_SEC));
        assert(claimStalledLease(awakeNanos()+13*NSEC_PER_SEC));
        assert(!claimStalledLease(awakeNanos()+14*NSEC_PER_SEC));
        pulseLease();
        assert(!claimStalledLease(awakeNanos()));
        atomic_store(&leasePulse,0);
        owner=getuid();
        assert(owner && !allowedUser(0) && !allowedUser(owner+1));
        assert(allowedUser(owner));
        assert(tunnelChannel()==-1);
        active=[MPLease new];
        NSFileHandle *control;
        controlFD=makeChannel(&control);
        assert(controlFD>=0);
        int p[2];
        assert(pipe(p)==0);
        int channel=offerTunnel(p[0]);
        assert(channel>=0);
        [[MPLease new] capture:^(NSFileHandle *socket){ assert(!socket); }];
        assert(!receiveOverXPC(@"0000000000000000000000000000000000000000",NO));
        NSString *hash=NSProcessInfo.processInfo.environment[@"MP_TEST_CDHASH"];
        assert(hash.length==40);
        NSFileHandle *peer=receiveOverXPC(hash,YES);
        assert(peer);
        [active capture:^(NSFileHandle *socket){assert(!socket);}];
        char tag=0;
        struct iovec iov={.iov_base=&tag,.iov_len=1};
        union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } rights={0};
        struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1,.msg_control=rights.bytes,.msg_controllen=sizeof rights.bytes};
        assert(recvmsg(peer.fileDescriptor,&msg,0)==1 && tag=='T');
        struct cmsghdr *c=CMSG_FIRSTHDR(&msg);
        assert(c && c->cmsg_type==SCM_RIGHTS);
        int fd;
        memcpy(&fd,CMSG_DATA(c),sizeof(fd));
        assert(write(p[1],"x",1)==1 && read(fd,&tag,1)==1 && tag=='x');
        MPHTTPSQuery q;
        NSDictionary *request=@{@"httpsOwner":@42,@"port":@52285,@"v6":@NO,@"index":@0x872f};
        assert(parseHTTPS(request,&q) && !q.v6 && q.port==52285);
        struct in_addr local4,remote4;
        inet_pton(AF_INET,"198.18.0.1",&local4);
        inet_pton(AF_INET,"198.18.135.47",&remote4);
        assert(!memcmp(q.remote.s6_addr+12,&remote4,4) && !memcmp(q.local.s6_addr+12,&local4,4));
        NSMutableDictionary *test=request.mutableCopy;
        test[@"v6"]=@YES;
        struct in6_addr expected;
        inet_pton(AF_INET6,"fd4d:5054:3200::872f",&expected);
        assert(parseHTTPS(test,&q) && q.v6 && !memcmp(&expected,&q.remote,sizeof expected));
        for (id invalid in @[@-1,@0,@2,@65535,@65536,@1.5,@"4",NSNull.null]) {
            test[@"index"]=invalid;
            assert(!parseHTTPS(test,&q));
        }
        struct proc_bsdinfo info={0};
        assert(!httpsProcess(getpid(),0,&info));
        assert(httpsProcess(getpid(),getuid(),&info));
        MPUpdateAccounts accounts={.update=205,.store=35,.trust=285,.download=245};
        const char *update="/System/Library/PrivateFrameworks/MobileSoftwareUpdate.framework/Support/softwareupdated";
        const char *store="/System/Library/PrivateFrameworks/AppStoreDaemon.framework/Support/appstored";
        assert(allowedHTTPSProcess(accounts,0,"/usr/libexec/mobileassetd"));
        assert(allowedHTTPSProcess(accounts,205,update));
        assert(allowedHTTPSProcess(accounts,205,"/System/Library/CoreServices/Software Update.app/Contents/Resources/softwareupdated"));
        assert(allowedHTTPSProcess(accounts,35,store));
        assert(allowedHTTPSProcess(accounts,245,"/usr/libexec/nsurlsessiond"));
        assert(!allowedHTTPSProcess(accounts,245,"/tmp/nsurlsessiond"));
        assert(!allowedHTTPSProcess(accounts,245,"/usr/libexec/trustd"));
        assert(!allowedHTTPSProcess(accounts,501,"/usr/libexec/nsurlsessiond"));
        assert(allowedHTTPSProcess(accounts,285,"/usr/libexec/trustd"));
        assert(!allowedHTTPSProcess(accounts,285,"/tmp/trustd"));
        assert(!allowedHTTPSProcess(accounts,285,store));
        assert(!allowedHTTPSProcess(accounts,205,"/usr/libexec/trustd"));
        assert(!allowedHTTPSProcess(accounts,501,"/usr/libexec/trustd"));
        assert(!allowedHTTPSProcess(accounts,35,update));
        assert(!allowedHTTPSProcess(accounts,205,store));
        assert(!allowedHTTPSProcess(accounts,205,"/tmp/softwareupdated"));
        assert(!allowedHTTPSProcess(accounts,35,"/tmp/appstored"));
        assert(!allowedHTTPSProcess(accounts,501,store));
        assert(!allowedHTTPSProcess(accounts,205,NULL));
        assert(!allowedHTTPSProcess((MPUpdateAccounts){.update=(uid_t)-1},(uid_t)-1,update));
        assert(respondHTTPS(channel,request));
        char response[1024];
        ssize_t n=read(peer.fileDescriptor,response,sizeof response);
        assert(n>0 && response[n-1]=='\n');
        NSDictionary *reply=[NSJSONSerialization JSONObjectWithData:[NSData dataWithBytes:response length:n] options:0 error:nil];
        assert([reply[@"id"] isEqual:@42] && [reply[@"name"] isEqual:@""]);
        close(fd);close(p[0]);close(p[1]);close(channel);
        shutdown(control.fileDescriptor,SHUT_WR);
        [[MPLease new] sessionState:^(NSInteger value){assert(value==1);}];
        [active invalidate];
        close(controlFD);
        controlFD=-1;
        assert(tunnelChannel()==-1);
        active=nil;
        for (NSNumber *bad in @[@(-1), @6, @10, @16]) {
            [[MPLease new] begin:bad.integerValue reply:^(NSFileHandle *socket){assert(!socket);}];
        }
        puts("Проверены владелец, флаги сеанса и однократная выдача дескриптора");
    }
}
