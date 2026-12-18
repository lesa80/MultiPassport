//go:build darwin && cgo

#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <libproc.h>
#import <sys/stat.h>

// Do not use paths, names or bundle metadata alone to establish a match.
// Require an Apple-issued signature and compare signing teams across bundles.
static NSDictionary *signingInfo(SecStaticCodeRef code) {
    CFDictionaryRef info=NULL;
    if (SecCodeCopySigningInformation(code,kSecCSSigningInformation,&info)!=errSecSuccess) return nil;
    return [(NSDictionary *)info autorelease];
}

static NSDictionary *applicationInfo(NSString *path, NSString *team, SecRequirementRef anchor) {
    NSRange boundary=[path rangeOfString:@".app/Contents/" options:NSCaseInsensitiveSearch];
    if (boundary.location==NSNotFound) return nil;
    NSURL *url=[NSURL fileURLWithPath:[path substringToIndex:boundary.location+4]];
    SecStaticCodeRef root=NULL;
    if (SecStaticCodeCreateWithPath((CFURLRef)url,0,&root)!=errSecSuccess) return nil;
    NSDictionary *info=nil;
    if (SecStaticCodeCheckValidity(root,kSecCSDoNotValidateResources,anchor)==errSecSuccess)
        info=signingInfo(root);
    CFRelease(root);
    return [team isEqual:info[(id)kSecCodeInfoTeamIdentifier]] ? info : nil;
}

static NSData *resolveProcess(pid_t pid, NSString *path) {
    static SecRequirementRef anchor=NULL;
    static NSCache *cache;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        SecRequirementCreateWithString(CFSTR("anchor apple generic"),0,&anchor);
        cache=[[NSCache alloc] init];
        cache.countLimit=256;
    });
    if (!anchor) return nil;
    SecCodeRef guest=NULL;
    NSDictionary *attrs=@{(id)kSecGuestAttributePid:@(pid)};
    if (SecCodeCopyGuestWithAttributes(NULL,(CFDictionaryRef)attrs,0,&guest)!=errSecSuccess) return nil;
    OSStatus status=SecCodeCheckValidity(guest,0,anchor);
    NSDictionary *info=status==errSecSuccess ? signingInfo((SecStaticCodeRef)guest) : nil;
    CFRelease(guest);
    NSString *team=info[(id)kSecCodeInfoTeamIdentifier], *code=info[(id)kSecCodeInfoIdentifier];
    NSData *hash=info[(id)kSecCodeInfoUnique];
    if (!team.length || !code.length || !hash.length) return nil;
    // Recheck the running code on every lookup. Cache only bundle attribution.
    NSArray *key=@[path,hash,team,@((long long)[NSDate timeIntervalSinceReferenceDate]/60)];
    NSData *hit=[cache objectForKey:key];
    if (hit) return hit;
    NSDictionary *outer=applicationInfo(path,team,anchor) ?: info;
    NSDictionary *plist=outer[(id)kSecCodeInfoPList];
    NSString *label=plist[@"CFBundleDisplayName"] ?: plist[@"CFBundleName"];
    NSDictionary *identity=@{@"team":team,@"code":code,
        @"application":outer[(id)kSecCodeInfoIdentifier] ?: code,
        @"label":[label isKindOfClass:NSString.class] ? label : @""};
    NSData *json=[NSJSONSerialization dataWithJSONObject:identity options:0 error:nil];
    if (json) [cache setObject:json forKey:key];
    return json;
}

static uint64_t generation(pid_t pid, char *path) {
    struct proc_bsdinfo info={0};
    if (proc_pidinfo(pid,PROC_PIDTBSDINFO,0,&info,sizeof info)!=sizeof info ||
        proc_pidpath(pid,path,PROC_PIDPATHINFO_MAXSIZE)<=0) return 0;
    return info.pbi_start_tvsec*1000000ULL+info.pbi_start_tvusec;
}

char *mpSignedApp(int pid, long long observed) {
    @autoreleasepool {
        char path[PROC_PIDPATHINFO_MAXSIZE]={0}, after[PROC_PIDPATHINFO_MAXSIZE]={0};
        uint64_t start=generation(pid,path);
        if (!start || start>observed) return NULL;
        NSString *file=[NSString stringWithUTF8String:path];
        if (!file) return NULL;
        NSData *data=resolveProcess(pid,file);
        if (!data || generation(pid,after)!=start || strcmp(path,after)) return NULL;
        return strndup(data.bytes,data.length);
    }
}
