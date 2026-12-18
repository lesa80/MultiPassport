#pragma once
#include <SystemConfiguration/SystemConfiguration.h>
#include <net/if.h>
#include <string.h>

// Read the hardware type, independent of service names and system language.
// Exclude bridges and VPN interfaces. Only active NICs with a gateway are
// used by the scoped route installer.
static inline int mpPhysicalKind(const char *name) {
    if (!name || strncmp(name, "en", 2) != 0) return 0;
    CFArrayRef list = SCNetworkInterfaceCopyAll();
    if (!list) return 0;
    int kind = 0;
    for (CFIndex i = 0; i < CFArrayGetCount(list); ++i) {
        SCNetworkInterfaceRef nic = (SCNetworkInterfaceRef)CFArrayGetValueAtIndex(list, i);
        CFStringRef bsd = SCNetworkInterfaceGetBSDName(nic);
        char id[IF_NAMESIZE];
        if (!bsd || !CFStringGetCString(bsd, id, sizeof(id), kCFStringEncodingUTF8) || strcmp(name, id)) continue;
        CFStringRef type = SCNetworkInterfaceGetInterfaceType(nic);
        if (type && CFEqual(type, kSCNetworkInterfaceTypeIEEE80211)) kind = 1;
        if (type && CFEqual(type, kSCNetworkInterfaceTypeEthernet)) kind = 2;
        break;
    }
    CFRelease(list);
    return kind;
}
