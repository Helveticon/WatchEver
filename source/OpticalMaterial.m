#import "OpticalMaterial.h"
#import "OpticalPSK.h"
#import <Security/Security.h>
#include <dlfcn.h>
#if defined(PB_OPTICAL_TESTING) || defined(PB_TESTING)
extern void *PBOpticalCreateCurveBundle(void); // host tests link the same Swift object
#endif
typedef void *(*CurveFactory)(void); // retained NSDictionary, explicit C ownership
static CurveFactory LoadCurves(NSString **error) {
#if defined(PB_OPTICAL_TESTING) || defined(PB_TESTING)
    (void)error; return PBOpticalCreateCurveBundle;
#else
    static CurveFactory factory;
    static void *handle;
    static NSString *failure;
    static dispatch_once_t once;
    dispatch_once(&once,^{
        handle=dlopen("/var/jb/usr/lib/PairingOpticalCurves.dylib",RTLD_NOW|RTLD_LOCAL);
        if (handle) factory=(CurveFactory)dlsym(handle,"PBOpticalCreateCurveBundle");
        if (!factory) {
            const char *why=dlerror();
            failure=[NSString stringWithFormat:@"CryptoKit companion library unavailable: %s",why ?: "factory missing"];
        }
        // Retain the handle: live CryptoKit owners contain code from this image.
    });
    if (!factory && error) *error=failure;
    return factory;
#endif
}

@interface PBOpticalMaterial ()
@property(nonatomic) NSArray *privateKeys;
@property(nonatomic) NSArray<NSDictionary *> *entries;
@end
@implementation PBOpticalMaterial

static NSData *PublicPair(NSData *signing, NSData *dh) {
    const uint8_t first[] = {1,0,32}, second[] = {2,0,32};
    NSMutableData *data=[NSMutableData dataWithBytes:first length:3];
    [data appendData:signing]; [data appendBytes:second length:3]; [data appendData:dh];
    return data;
}
static NSArray<NSData *> *Addresses(void) {
    uint8_t i[16]={0xfd,0x74,0x65,0x72,0x6d,0x6e,0x75,0x73,0,0x0d};
    uint8_t r[16]={0xfd,0x74,0x65,0x72,0x6d,0x6e,0x75,0x73,0,0x0d};
    if (SecRandomCopyBytes(kSecRandomDefault,6,i+10) || SecRandomCopyBytes(kSecRandomDefault,6,r+10)) return nil;
    if (!memcmp(i,r,16)) return nil;
    NSData *idD=[NSData dataWithBytes:i length:16], *rD=[NSData dataWithBytes:r length:16];
    i[9]=r[9]=0x0c;
    return @[idD,rD,[NSData dataWithBytes:i length:16],[NSData dataWithBytes:r length:16]];
}
+ (instancetype)createWithOOB:(NSData *)oob error:(NSString **)error {
    if (error) *error=nil;
    NSString *refusal=PBOpticalPrivateNotifyRefusal(0xc547,oob);
    if (refusal) { if(error)*error=refusal; return nil; }
    CurveFactory factory=LoadCurves(error);
    if (!factory) return nil;
    NSDictionary *bundle=CFBridgingRelease((CFTypeRef)factory());
    NSData *identityPub=bundle[@"identity"], *sd=bundle[@"signingD"], *dd=bundle[@"agreementD"];
    NSData *sc=bundle[@"signingC"], *dc=bundle[@"agreementC"];
    if (identityPub.length!=32 || sd.length!=32 || dd.length!=32 || sc.length!=32 || dc.length!=32 || !bundle[@"owner"]) {
        if(error)*error=@"CryptoKit Ed25519/X25519 export or address RNG failed"; return nil;
    }
    uuid_t uuid; [[NSUUID UUID] getUUIDBytes:uuid];
    NSMutableData *identityPayload=[NSMutableData dataWithBytes:uuid length:16];
    [identityPayload appendData:identityPub];
    NSMutableData *publicD=[sd mutableCopy];[publicD appendData:dd];
    NSMutableData *publicC=[sc mutableCopy];[publicC appendData:dc];
    return [self createWithOOB:oob publicD:publicD publicC:publicC identity:identityPayload owner:bundle[@"owner"] error:error];
}
+ (instancetype)createWithOOB:(NSData *)oob publicD:(NSData *)publicD publicC:(NSData *)publicC
                    identity:(NSData *)identityPayload owner:(id)owner error:(NSString **)error {
    if (error) *error=nil;
    NSString *refusal=PBOpticalPrivateNotifyRefusal(0xc547,oob);
    NSArray *addresses=Addresses();
    if (refusal || ![publicD isKindOfClass:NSData.class] || publicD.length!=64 ||
        ![publicC isKindOfClass:NSData.class] || publicC.length!=64 ||
        PBOpticalPrivateNotifyRefusal(0xc4af,identityPayload) || !owner || !addresses) {
        if(error)*error=@"public key/identity/OOB material or address RNG differs";return nil;
    }
    const uint8_t version[]={0,24}, flag[]={1};
    NSMutableArray *entries=[NSMutableArray new];
    void (^add)(uint16_t,NSData *)=^(uint16_t code,NSData *data) {
        [entries addObject:@{@"type":@(code),@"data":data}];
    };
    add(0xc547,[oob mutableCopy]);
    add(0xc548,PublicPair([publicD subdataWithRange:NSMakeRange(0,32)],[publicD subdataWithRange:NSMakeRange(32,32)]));
    add(0xc549,PublicPair([publicC subdataWithRange:NSMakeRange(0,32)],[publicC subdataWithRange:NSMakeRange(32,32)]));
    add(0xc4af,identityPayload); add(0xbdda,[NSData dataWithBytes:version length:2]);
    add(0xbddb,[@"iPhone" dataUsingEncoding:NSUTF8StringEncoding]);
    add(0xbddc,[@"22B91" dataUsingEncoding:NSUTF8StringEncoding]);
    add(0xbdde,[NSData dataWithBytes:flag length:1]); add(0xc8c9,[NSData dataWithBytes:flag length:1]);
    const uint16_t codes[]={0xc671,0xc672,0xc67b,0xc67c};
    for (NSUInteger n=0;n<4;n++) add(codes[n],addresses[n]);
    for (NSDictionary *entry in entries) {
        refusal=PBOpticalPrivateNotifyRefusal([entry[@"type"] unsignedShortValue],entry[@"data"]);
        if (refusal) { if(error)*error=refusal; return nil; }
    }
    PBOpticalMaterial *result=[self new];
    result.privateKeys=@[owner]; result.entries=entries;
    return result;
}
- (void)dealloc {
    // The only secret carried in a notify is OOB. Erase our own mutable copy;
    // CoreBluetooth/NetworkExtension manage their separately owned copies.
    for (NSDictionary *entry in _entries) {
        if ([entry[@"type"] unsignedShortValue] != 0xc547) continue;
        NSMutableData *data=entry[@"data"];
        volatile uint8_t *p=data.mutableBytes;
        for (NSUInteger i=0;i<data.length;i++) p[i]=0;
    }
}
@end
