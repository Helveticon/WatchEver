#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <stdio.h>

int main(int argc, char **argv) { @autoreleasepool {
    if (argc!=2) return 2;
    // This executable itself links no Swift/CryptoKit. Match the production
    // boundary: load later, resolve the C factory, consume its retained result.
    void *handle=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);
    if (!handle) { fprintf(stderr,"curve dlopen: %s\n",dlerror()); return 1; }
    void *(*factory)(void)=(void *(*)(void))dlsym(handle,"PBOpticalCreateCurveBundle");
    if (!factory) return 1;
    NSDictionary *bundle=CFBridgingRelease((CFTypeRef)factory());
    if (![bundle isKindOfClass:NSDictionary.class] || !bundle[@"owner"]) return 1;
    for (NSString *name in @[@"identity",@"signingD",@"agreementD",@"signingC",@"agreementC"])
        if (![bundle[name] isKindOfClass:NSData.class] || [bundle[name] length]!=32) return 1;
    // Keep handle open for the lifetime of Swift metadata and owners.
    puts("PASS: late dlopen of CryptoKit companion; retained C/Objective-C owner and five public keys");
} return 0; }
