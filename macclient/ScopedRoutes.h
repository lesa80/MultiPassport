#include "../internal/device/physical.h"
// Darwin may reject an IP_BOUND_IF dial if a more specific global prefix
// belongs to utun. Mirror only our prefixes, scoped to the physical NIC.
// Unbound sockets continue to use utun. The gateway comes from macOS.
static NSString *const scopeJournal = @"/private/var/run/local.multipassport.client2.scoped.plist";

static NSString *routeField(NSString *report, NSString *name) {
    NSString *prefix=[name stringByAppendingString:@":"];
    for(NSString *line in [report componentsSeparatedByString:@"\n"]){
        NSString *s=[line stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        if([s hasPrefix:prefix])return [[s substringFromIndex:prefix.length] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
    }
    return nil;
}

static NSString *scopeGateway(NSString *nic, BOOL v6) {
    NSString *route=run(@"/sbin/route",v6 ? @[@"-n",@"get",@"-inet6",@"-ifscope",nic,@"default"] : @[@"-n",@"get",@"-ifscope",nic,@"default"]);
    if(![routeField(route,@"interface") isEqual:nic])return nil;
    NSString *value=routeField(route,@"gateway");
    NSArray *parts=[value componentsSeparatedByString:@"%"];
    if(!value.length || parts.count>2 || (parts.count==2 && (!v6 || ![parts.lastObject isEqual:nic])))return nil;
    struct in6_addr addr;
    return inet_pton(v6?AF_INET6:AF_INET,[parts.firstObject UTF8String],&addr)==1 ? value : nil;
}

static BOOL taggedRoute(NSString *report, NSString *nic, NSString *gateway) {
    NSString *flags=routeField(report,@"flags");
    return [routeField(report,@"interface") isEqual:nic] && [routeField(report,@"gateway") isEqual:gateway]
        && [flags containsString:@"IFSCOPE"] && [flags containsString:@"PROTO2"];
}

static NSString *scopedCommand(NSString *op, NSArray *prefix, NSString *nic, NSString *gateway) {
    NSMutableArray *args=[@[@"-n",op] mutableCopy];
    [args addObjectsFromArray:prefix];
    [args addObjectsFromArray:@[@"-ifscope",nic]];
    if(![op isEqual:@"get"])[args addObjectsFromArray:@[@"-proto2",gateway]];
    return run(@"/sbin/route",args);
}

static void removeScoped(NSArray *records) {
    NSMutableArray *pending=[NSMutableArray array];
    BOOL deferRest=NO;
    for(NSDictionary *item in records){
        if(deferRest){[pending addObject:item];continue;}
        NSArray *prefix=item[@"prefix"];
        NSString *nic=item[@"nic"], *gateway=item[@"gateway"];
        NSString *report=scopedCommand(@"get",prefix,nic,gateway);
        if(commandTimedOut){
            [pending addObject:item];
            deferRest=YES;
            continue;
        }
        if(!taggedRoute(report,nic,gateway))continue;
        if(!scopedCommand(@"delete",prefix,nic,gateway))[pending addObject:item];
        if(commandTimedOut)deferRest=YES;
    }
    if(pending.count)[pending writeToFile:scopeJournal atomically:YES];
    else if(records.count)unlink(scopeJournal.fileSystemRepresentation);
}

static void installScopedForNIC(NSDictionary *plan, NSMutableArray *records, NSString *nic) {
    NSString *v4=scopeGateway(nic,NO);
    void (^add)(NSArray *,NSString *)=^(NSArray *prefix, NSString *gateway){
        if(!gateway || !running())return;
        // Never adopt an existing scoped route, even one with the same tag.
        NSString *prior=scopedCommand(@"get",prefix,nic,gateway);
        if([routeField(prior,@"flags") containsString:@"IFSCOPE"])return;
        NSString *report=scopedCommand(@"add",prefix,nic,gateway);
        if(!report || [report containsString:@"File exists"])return;
        NSDictionary *item=@{@"prefix":prefix,@"nic":nic,@"gateway":gateway};
        [records addObject:item];
        if(![records writeToFile:scopeJournal atomically:YES]){
            scopedCommand(@"delete",prefix,nic,gateway);
            [records removeLastObject];
        }
    };
    if(v4)visitRoutes(ntohl(inet_addr([plan[@"server"] UTF8String])),^BOOL(uint32_t network,uint32_t mask){
        if(!running())return NO;
        NSString *base=ipv4String(network);
        add(mask==UINT32_MAX ? @[@"-host",base] : @[@"-net",base,@"-netmask",ipv4String(mask)],v4);
        return YES;
    });
    if([plan[@"ipv6"] boolValue])add(@[@"-inet6",@"-net",@"2000::/3"],scopeGateway(nic,YES));
}

static void installScoped(NSDictionary *plan, NSMutableArray *records) {
    // Interface names, prefixes and gateways are obtained locally, never
    // from a remote rule. Keep the existing session NIC first.
    NSString *primary=plan[@"interface"];
    installScopedForNIC(plan, records, primary);
    struct if_nameindex *list=if_nameindex();
    if(!list)return;
    for(struct if_nameindex *p=list;p->if_index && running();++p){
        if(!mpPhysicalKind(p->if_name))continue;
        NSString *nic=[NSString stringWithUTF8String:p->if_name];
        if(nic && ![nic isEqual:primary])installScopedForNIC(plan, records, nic);
    }
    if_freenameindex(list);
}
