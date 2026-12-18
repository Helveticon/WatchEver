// MRC preserves the +1 return ownership of the two native objc_direct factories.
#import "NativeMLKEM.h"
#import "PBMLKEM.h"
#import "../NativeProposal.h"
#import "../Guard.h"
#import "../HookProvider.h"
#import <objc/runtime.h>
#include <CommonCrypto/CommonDigest.h>
#include <dlfcn.h>
#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#endif

static Class HandlerClass;
static Ivar MethodIvar, KeyIvar, SharedIvar;
static char SecretKey;
static id (*OriginalFactory)(Class, NSUInteger);
static id (*OriginalPeerFactory)(Class, NSUInteger, NSData *);
static PBHookProvider HookProvider;
typedef struct {
    NSUInteger method,bits;size_t pk,sk,ct;
    int (*keypair)(uint8_t *,uint8_t *);
    int (*encapsulate)(uint8_t *,uint8_t *,const uint8_t *);
    int (*decapsulate)(uint8_t *,const uint8_t *,const uint8_t *);
} PBKEMVariant;
static const PBKEMVariant Variants[]={
    {36,768,PB_MLKEM768_PK,PB_MLKEM768_SK,PB_MLKEM768_CT,PBMLKEM768Keypair,PBMLKEM768Encapsulate,PBMLKEM768Decapsulate},
    {37,1024,PB_MLKEM_PK,PB_MLKEM_SK,PB_MLKEM_CT,PBMLKEMKeypair,PBMLKEMEncapsulate,PBMLKEMDecapsulate}};
static const PBKEMVariant *Variant(NSUInteger method){for(unsigned i=0;i<2;i++)if(Variants[i].method==method)return &Variants[i];return NULL;}

@interface PBMLKEMSecret : NSObject { @public uint8_t bytes[PB_MLKEM_SK]; }
@end
@implementation PBMLKEMSecret
- (void)dealloc { PBMLKEMClear(bytes, sizeof(bytes)); [super dealloc]; }
@end

static void StoreData(id handler, Ivar ivar, const uint8_t *bytes, size_t length) {
    NSData *data = [[NSData alloc] initWithBytes:bytes length:length];
    object_setIvarWithStrongDefault(handler, ivar, data);
    [data release];
}

static BOOL Process(id self, SEL command, NSData *ciphertext) {
    (void)command;
    @synchronized(self) {
        NSUInteger method=0;memcpy(&method,(uint8_t *)(void *)self+ivar_getOffset(MethodIvar),sizeof(method));
        const PBKEMVariant *v=Variant(method);
        PBMLKEMSecret *secret = objc_getAssociatedObject(self, &SecretKey);
        if (!v || !secret || ![ciphertext isKindOfClass:NSData.class] || ciphertext.length != v->ct) {
            PBLog(@"ML-KEM: rejected peer method/payload length/state"); return NO;
        }
        uint8_t shared[PB_MLKEM_SS];
        int result = v->decapsulate(shared, ciphertext.bytes, secret->bytes);
        if (!result) StoreData(self, SharedIvar, shared, sizeof(shared));
        PBMLKEMClear(shared, sizeof(shared));
        PBLog([NSString stringWithFormat:@"ML-KEM-%lu: decapsulation result=%d sharedLength=%u; authentication remains native",
                (unsigned long)v->bits,result, result ? 0 : PB_MLKEM_SS]);
        return result == 0;
    }
}

NSString *PBPrepareMLKEMHandlerClass(Class base) {
    if (HandlerClass) return nil;
    if (!base) return @"Native KEM handler class missing";
    Method process = class_getInstanceMethod(base, sel_registerName("processPeerPayload:"));
    if (!process || strcmp(method_getTypeEncoding(process), "B24@0:8@16"))
        return [NSString stringWithFormat:@"Native KEM handler processPeerPayload signature differs: %s",
                                          process ? method_getTypeEncoding(process) : "(missing)"];
    MethodIvar = class_getInstanceVariable(base, "_method");
    KeyIvar = class_getInstanceVariable(base, "_keyExchangeData");
    SharedIvar = class_getInstanceVariable(base, "_sharedSecret");
    Ivar ivars[] = {MethodIvar, KeyIvar, SharedIvar};
    for (unsigned i=0; i<3; i++) {
        Ivar ivar = ivars[i];
        if (!ivar || ivar_getOffset(ivar) < (ptrdiff_t)sizeof(id) ||
            (size_t)ivar_getOffset(ivar) + 8 > class_getInstanceSize(base))
            return [NSString stringWithFormat:@"Native KEM handler ivar %u missing/outside instance", i];
        const char *type = ivar_getTypeEncoding(ivar);
        if ((i == 0 && strcmp(type, "Q") && strcmp(type, "q")) || (i > 0 && type[0] != '@'))
            return [NSString stringWithFormat:@"Native KEM handler ivar %u type differs: %s", i, type];
    }
    HandlerClass = objc_allocateClassPair(base, "PBMLKEMBackportHandler", 0);
    if (!HandlerClass) return @"ML-KEM adapter class name already registered";
    if (!class_addMethod(HandlerClass, sel_registerName("processPeerPayload:"), (IMP)Process, "B24@0:8@16")) {
        objc_disposeClassPair(HandlerClass); HandlerClass = Nil;
        return @"Could not add ML-KEM peer processor";
    }
    objc_registerClassPair(HandlerClass);
    return nil;
}

static id EmptyHandler(NSUInteger method) {
    if (!HandlerClass) return nil;
    id handler = [[HandlerClass alloc] init];
    if (!handler) return nil;
    memcpy((uint8_t *)(void *)handler + ivar_getOffset(MethodIvar), &method, sizeof(method));
    return handler;
}

id PBCreateMLKEMHandlerForMethod(NSUInteger method) {
    const PBKEMVariant *v=Variant(method);
    if (!HandlerClass || !v) return nil;
    PBMLKEMSecret *secret = [PBMLKEMSecret new];
    uint8_t publicKey[PB_MLKEM_PK];
    int result = v->keypair(publicKey, secret->bytes);
    if (result) { [secret release]; PBLog(@"ML-KEM: secure key generation failed"); return nil; }
    id handler = EmptyHandler(method);
    if (handler) {
        StoreData(handler, KeyIvar, publicKey, v->pk);
        objc_setAssociatedObject(handler, &SecretKey, secret, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        PBLog([NSString stringWithFormat:@"ML-KEM-%lu: created initiator handler method=%lu publicLength=%lu",(unsigned long)v->bits,(unsigned long)method,(unsigned long)v->pk]);
    }
    PBMLKEMClear(publicKey, sizeof(publicKey)); [secret release];
    return handler;
}

id PBCreateMLKEMResponderForMethod(NSUInteger method,NSData *publicKey) {
    const PBKEMVariant *v=Variant(method);
    if (!HandlerClass || !v || ![publicKey isKindOfClass:NSData.class] || publicKey.length != v->pk) return nil;
    uint8_t ciphertext[PB_MLKEM_CT], shared[PB_MLKEM_SS];
    int result = v->encapsulate(ciphertext, shared, publicKey.bytes);
    id handler = result ? nil : EmptyHandler(method);
    if (handler) {
        StoreData(handler, KeyIvar, ciphertext, v->ct);
        StoreData(handler, SharedIvar, shared, sizeof(shared));
        PBLog([NSString stringWithFormat:@"ML-KEM-%lu: created responder handler method=%lu ciphertextLength=%lu",(unsigned long)v->bits,(unsigned long)method,(unsigned long)v->ct]);
    }
    PBMLKEMClear(ciphertext, sizeof(ciphertext)); PBMLKEMClear(shared, sizeof(shared));
    return handler;
}
id PBCreateMLKEMHandler(void){return PBCreateMLKEMHandlerForMethod(37);}
id PBCreateMLKEMResponder(NSData *key){return PBCreateMLKEMResponderForMethod(37,key);}

static id Factory(Class self, NSUInteger method) {
    return Variant(method) ? PBCreateMLKEMHandlerForMethod(method) : OriginalFactory(self, method);
}
static id PeerFactory(Class self, NSUInteger method, NSData *peer) {
    return Variant(method) ? PBCreateMLKEMResponderForMethod(method,peer) : OriginalPeerFactory(self, method, peer);
}

static NSString *Hash(const void *bytes, size_t length) {
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    CC_SHA256(bytes, (CC_LONG)length, digest);
#pragma clang diagnostic pop
    NSMutableString *result = [NSMutableString string];
    for (unsigned i=0; i<sizeof(digest); i++) [result appendFormat:@"%02x", digest[i]];
    return result;
}

NSString *PBInstallMLKEMBackend(Class sessionClass, Class handlerClass) {
    PBSetStatus(@"framing active; initializing ML-KEM: locating NetworkExtension");
    SEL selector = sel_registerName("initWithIKEConfig:firstChildConfig:sessionConfig:queue:ipsecInterface:ikeSocketHandler:kernelSASessionName:packetDelegate:");
    Method method = class_getInstanceMethod(sessionClass, selector);
    if (!method) return @"NetworkExtension session initializer missing";
    void *address = (void *)method_getImplementation(method);
#if __has_feature(ptrauth_calls)
    address = ptrauth_strip(address, ptrauth_key_function_pointer);
#endif
    Dl_info owner = {0};
    if (!dladdr(address, &owner) || !owner.dli_fbase || !owner.dli_fname ||
        ![[NSString stringWithUTF8String:owner.dli_fname] hasSuffix:@"/NetworkExtension.framework/NetworkExtension"])
        return @"Native session initializer owner differs from NetworkExtension";
    const struct mach_header_64 *header = owner.dli_fbase;
    PBSetStatus(@"framing active; initializing ML-KEM: checking VM ranges and image UUID");
    PBLog([@"NetworkExtension layout: " stringByAppendingString:PBTextLayoutDescription(header)]);
    if (!PBCodeRangeIsMapped(header, (uintptr_t)header + 0x9702c, 2664) ||
        !PBCodeRangeIsMapped(header, (uintptr_t)header + 0x97b30, 1036))
        return [@"Native KEM factories outside NetworkExtension TEXT: " stringByAppendingString:PBTextLayoutDescription(header)];
    const uint8_t uuid[16] = {0xa5,0xae,0x1c,0x53,0xf5,0x58,0x34,0x8a,0xbf,0x5c,0x22,0x47,0xbf,0xf4,0x53,0x87};
    const uint8_t *cursor = (const void *)(header + 1);
    const uint8_t *end = cursor + header->sizeofcmds;
    BOOL uuidMatches = NO;
    NSString *actualUUID = @"(missing)";
    for (unsigned i=0; i<header->ncmds; i++) {
        if ((size_t)(end-cursor) < sizeof(struct load_command)) return @"Truncated NetworkExtension load commands";
        const struct load_command *lc = (const void *)cursor;
        if (lc->cmdsize < sizeof(*lc) || lc->cmdsize > (size_t)(end-cursor))
            return @"Invalid NetworkExtension load command length";
        if (lc->cmd == LC_UUID && lc->cmdsize >= sizeof(struct uuid_command)) {
            NSUUID *value = [[NSUUID alloc] initWithUUIDBytes:((const struct uuid_command *)lc)->uuid];
            actualUUID = [value UUIDString]; [value release];
            uuidMatches = memcmp(((const struct uuid_command *)lc)->uuid, uuid, 16) == 0;
        }
        cursor += lc->cmdsize;
    }
    if (!uuidMatches) return [NSString stringWithFormat:@"NetworkExtension UUID differs: actual=%@ expected=A5AE1C53-F558-348A-BF5C-2247BFF45387", actualUUID];
    void *first = (uint8_t *)(void *)header + 0x9702c;
    void *second = (uint8_t *)(void *)header + 0x97b30;
    PBSetStatus(@"framing active; initializing ML-KEM: verifying factory fingerprints");
    NSString *hash1 = Hash(first, 2664), *hash2 = Hash(second, 1036);
    if (![hash1 isEqual:@"692178ab2600b665b2d8636d50ee0896163ad6d7ab23cc6a48ab3f391e5e989c"] ||
        ![hash2 isEqual:@"2a731904f98d6ec2218b235f958106f5b50f6d3f7f95aa0fa0a18239ddf9e118"])
        return [NSString stringWithFormat:@"Native factory fingerprints differ: first=%@ second=%@", hash1, hash2];
    PBSetStatus(@"framing active; initializing ML-KEM: opening installed hook engine");
    NSString *providerSource = nil;
    // Paths are installed by ElleKit's rootless package (Makefile). Loading the
    // injector does not itself guarantee its separate hook library is visible.
    NSString *providerRefusal = PBResolveHookProvider(@[
        @"/var/jb/usr/lib/libsubstrate.dylib",
        @"/var/jb/usr/lib/libellekit.dylib",
        @"/var/jb/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate"
    ], &HookProvider, &providerSource);
    if (providerRefusal) return providerRefusal;
    PBLog([@"Native hook provider: " stringByAppendingString:providerSource ?: @"unknown"]);
    PBHookFunction hook = HookProvider.hook;
    PBSetStatus(@"framing active; initializing ML-KEM: preparing handler class");
    NSString *refusal = PBPrepareMLKEMHandlerClass(handlerClass);
    if (refusal) return refusal;
    PBSetStatus(@"framing active; initializing ML-KEM: secure-RNG self-test");
    if (PBMLKEMSelfTest() || PBMLKEM768SelfTest()) return @"ML-KEM-768/1024 secure-RNG self-test failed";
    void *replacement = (void *)Factory, *peerReplacement = (void *)PeerFactory;
#if __has_feature(ptrauth_calls)
    replacement = ptrauth_strip(replacement, ptrauth_key_function_pointer);
    peerReplacement = ptrauth_strip(peerReplacement, ptrauth_key_function_pointer);
#endif
    PBSetStatus(@"framing active; initializing ML-KEM: installing initiator factory hook");
    hook(first, replacement, (void **)&OriginalFactory);
    if (!OriginalFactory) return @"Native KEM factory hook returned no original stub";
#if __has_feature(ptrauth_calls)
    OriginalFactory = ptrauth_sign_unauthenticated(
        ptrauth_strip(OriginalFactory, ptrauth_key_function_pointer), ptrauth_key_function_pointer, 0);
#endif
    PBSetStatus(@"framing active; initializing ML-KEM: installing responder factory hook");
    hook(second, peerReplacement, (void **)&OriginalPeerFactory);
    if (!OriginalPeerFactory) return @"Native KEM peer factory hook returned no original stub";
#if __has_feature(ptrauth_calls)
    OriginalPeerFactory = ptrauth_sign_unauthenticated(
        ptrauth_strip(OriginalPeerFactory, ptrauth_key_function_pointer), ptrauth_key_function_pointer, 0);
#endif
    PBLog(@"ML-KEM-768/1024 backend installed: native factory fingerprints verified; secure-RNG self-tests passed");
    return nil;
}
