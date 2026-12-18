#define MP_LEASE_TEST
#include "Lease.m"
#include <assert.h>

int main(void) {
 @autoreleasepool {
    for(NSString *sample in @[@"203.0.113.42",@"1.0.0.1",@"192.168.1.20",@"10.0.0.8",@"172.31.0.1"]){
        uint32_t server=ntohl(inet_addr(sample.UTF8String));
        __block uint64_t covered=0;
        __block uint32_t used=0;
        assert(visitRoutes(server,^BOOL(uint32_t network,uint32_t mask){
            assert((network & mask)==network);
            if(!localServer(server)) {
                uint32_t bit=mask & -mask;
                assert(!(used & bit));
                used|=bit;
                assert(((server & mask)^network)==bit);
            }
            covered+=1ULL+(~mask);
            return YES;
        }));
        assert(covered==(1ULL<<32)-(localServer(server)?0:1));
    }
    assert(!visitRoutes(0x08080808,^BOOL(uint32_t net,uint32_t mask){return NO;}));
    NSString *route=@"  interface: en3\n    gateway: 10.1.0.1\n      flags: <UP,GATEWAY,PROTO2,IFSCOPE>\n";
    assert(taggedRoute(route,@"en3",@"10.1.0.1"));
    assert(!taggedRoute(route,@"en0",@"10.1.0.1"));
    assert(!taggedRoute(route,@"en3",@"10.1.0.2"));
    assert(!taggedRoute([route stringByReplacingOccurrencesOfString:@"PROTO2" withString:@"STATIC"],@"en3",@"10.1.0.1"));
    assert(!taggedRoute([route stringByReplacingOccurrencesOfString:@"IFSCOPE" withString:@"GLOBAL"],@"en3",@"10.1.0.1"));
    double before=now();
    assert(!runBounded(@"/bin/sleep",@[@"5"],0.15) && commandTimedOut);
    assert(now()-before<1.5);
    assert([run(@"/usr/bin/printf",@[@"ok"]) isEqual:@"ok"] && !commandTimedOut);
    assert([run(@"/usr/sbin/netstat",@[@"-rn",@"-f",@"inet"]) length]>0);
    puts("Проверены тайм-аут дочернего процесса и повторное чтение маршрутов");
    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair)==0);
    controlFD=pair[0];
    int peer=pair[1];
    autoRecover=YES;
    assert(retryDelay(0)==3 && retryDelay(1)==6 && retryDelay(2)==12 &&
           retryDelay(3)==24 && retryDelay(4)==45 && retryDelay(99)==45);
    assert(write(peer,"G",1)==1 && running() && pendingScope==1);
    assert(write(peer,"g",1)==1 && running() && pendingScope==0);
    pendingScope=-1;
    __block int tries=0;
    assert(manageSession(NO,NO,^int{
        if (++tries == 1) {
            assert(write(peer,"R",1)==1);
            return 1;
        }
        return 0;
    }) == 0 && tries==2);
    // Network changes interrupt a stale worker without consuming the
    // failure backoff. Repeated notifications in one batch coalesce.
    tries=0;
    double started=now();
    assert(manageSession(NO,NO,^int{
        if(++tries==1){
            assert(write(peer,"NN",2)==2);
            assert(running() && networkChanged);
            return 1;
        }
        assert(!networkChanged);
        if(tries==2){
            assert(firstOnPath);
            return 1;
        }
        assert(!firstOnPath);
        return 0;
    })==0 && tries==3 && now()-started<2);
    assert(write(peer,"0N",2)==2 && running() && !networkChanged);
    assert(write(peer,"1",1)==1 && running() && autoRecover);
    waiting=YES;
    assert(write(peer,"N",1)==1);
    assert(delayUntil(now()+3) && now()-started<2 && networkChanged);
    waiting=NO;
    tries=0;
    assert(manageSession(YES,NO,^int{tries++; return 1;})==1 && tries==1);
    assert(manageSession(NO,NO,^int{tries++; return 2;})==2 && tries==2);
    assert(write(peer,"0",1)==1);
    assert(manageSession(NO,NO,^int{tries++; return 1;})==1 && tries==3);
    assert(write(peer,"1",1)==1);
    assert(manageSession(NO,NO,^int{
        tries++;
        assert(write(peer,"0",1)==1);
        return 1;
    })==1 && tries==4);
    assert(!autoRecover);
    autoRecover=YES;
    assert(manageSession(NO,NO,^int{
        tries++;
        assert(shutdown(peer,SHUT_WR)==0);
        return 1;
    })==1 && tries==5);
    assert(interrupted);
    interrupted=0;
    close(pair[0]);close(pair[1]);
    controlFD=-1;
    autoRecover=NO;
    puts("Проверены повторы, проба, конфликт маршрутов, отмена и выход из приложения");
    int fds[2];
    assert(pipe(fds)==0);
    autoRecover=networkChanged=YES;
    started=now();
    assert(!supervise(fds[0],0,2,NULL,NO,nil) && now()-started<1);
    autoRecover=networkChanged=NO;
    firstOnPath=YES;
    started=now();
    assert(!supervise(fds[0],0,28,NULL,NO,nil));
    assert(now()-started>=10 && now()-started<13);
    firstOnPath=NO;
    puts("Проверена граница ожидания первого ответа TUN после смены сети");
    assert(write(fds[1],"HEALTHY\n",8)==8);
    assert(supervise(fds[0],0.05,2,NULL,NO,nil));
    puts("Срок пробного сеанса истёк");
    const char changes[]="{\"localRules\":true}\n{\"localRules\":false}\nHEALTHY\n";
    assert(write(fds[1],changes,sizeof(changes)-1)==sizeof(changes)-1);
    __block int toggles=0;
    assert(supervise(fds[0],0.05,2,NULL,YES,^(BOOL fromRules,BOOL enabled){
        assert(fromRules && enabled==(toggles==0));
        toggles++;
    }));
    assert(toggles==2);
    assert(write(fds[1],"HEALTHY\n{}\nHEALT",16)==16);
    assert(!supervise(fds[0],2,0.10,NULL,NO,nil));
    puts("Остановка по таймеру при зависшем агенте");
    close(fds[1]);
    assert(!supervise(fds[0],0,2,NULL,NO,nil));
    puts("Остановка при потере агента");
    close(fds[0]);
    assert(validSuffixes(@[@"ru",@"test.example.org"]));
    assert(!validSuffixes(@[@""]));
    assert(!validSuffixes(@[@"*"]));
    assert(!validSuffixes(@[@"test..example.org"]));
    assert(!validPlan(@{}));
    assert(!validPlan(@{@"server":@"127.0.0.1",@"interface":@"en0",@"checks":@[@"x"],@"suffixes":@[@"*"]}));
 }
}
