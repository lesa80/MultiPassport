// Cover the entire IPv4 space except the authenticated external endpoint.
// Global routes expire with utun. Physical scoped mirrors, if needed,
// are tracked independently in ScopedRoutes.h.
static BOOL localServer(uint32_t ip) {
    return (ip>>24)==10 || (ip>>20)==0xac1 || (ip>>16)==0xc0a8;
}

static BOOL visitRoutes(uint32_t ip, BOOL (^visit)(uint32_t, uint32_t)) {
    if (localServer(ip)) {
        return visit(0,0x80000000u) && visit(0x80000000u,0x80000000u);
    }
    uint32_t mask=0;
    for (uint32_t bit=0x80000000u;bit;bit>>=1) {
        mask |= bit;
        if (!visit((ip & mask)^bit,mask)) return NO;
    }
    return YES;
}

static NSString *ipv4String(uint32_t ip) {
    struct in_addr addr = {.s_addr=htonl(ip)};
    char text[INET_ADDRSTRLEN];
    return inet_ntop(AF_INET,&addr,text,sizeof(text)) ? [NSString stringWithUTF8String:text] : nil;
}
