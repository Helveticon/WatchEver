#import "NativeKeys.h"
#import "OpticalPSK.h"
#import "Guard.h"
#import <objc/runtime.h>
#include <CommonCrypto/CommonDigest.h>
#include <string.h>
#include <stdio.h>
#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#endif
extern void PBLog(NSString *message);

@protocol PBNativeDeviceAPI
- (void)setHasCompletedBluetoothPairing:(BOOL)value;
- (void)setLastSeenName:(NSString *)value;
- (void)setLastSeenBuildVersion:(NSString *)value;
- (void)setLastSeenAlwaysOnWiFiSupported:(BOOL)value;
- (void)setDeviceType:(uint8_t)value;
- (void)setLastSeenInnerLinkVersionHBO:(uint16_t)value;
- (void)setLocalInnerIPv6AddressBytesClassD:(NSData *)value;
- (void)setRemoteInnerIPv6AddressBytesClassD:(NSData *)value;
- (void)setLocalInnerIPv6AddressBytesClassC:(NSData *)value;
- (void)setRemoteInnerIPv6AddressBytesClassC:(NSData *)value;
@end

static PBNativeKeyFunctions F;
static Class DeviceClass,GroupClass,DataClass,IdentityClass;
static dispatch_queue_t NativeQueue;
BOOL PBNativeKeysQueueMatches(dispatch_queue_t queue) { return !NativeQueue || NativeQueue==queue; }
static Ivar NRUUID,BTUUID,RemoteIdentity,GroupD,GroupC,Shared,Secret;
static char OwnerKey;
@interface PBNativeKeys ()
@property(nonatomic) id<PBNativeDeviceAPI> device;
@property(nonatomic) NSUUID *uuid;
@property(nonatomic) NSUUID *bluetoothUUID;
@property(nonatomic) NSObject *token;
@property(nonatomic) NSData *publicD;
@property(nonatomic) NSData *publicC;
@property(nonatomic) NSData *identity;
@property(nonatomic) BOOL imported;
@property(nonatomic) BOOL importStarted;
@property(nonatomic) BOOL resetCompleted;
@property(nonatomic) NSData *sharedDHash;
@property(nonatomic) NSData *sharedCHash;
@property(nonatomic) id expectedRemoteIdentity;
- (void)queryPublicWithCompletion:(void (^)(PBNativeKeys *,NSString *))completion;
@end

static Ivar Field(Class cls,const char *name,ptrdiff_t offset) {
    Ivar i=class_getInstanceVariable(cls,name);
    return i && ivar_getOffset(i)==offset && ivar_getTypeEncoding(i)[0]=='@' ? i : NULL;
}
static BOOL Shape(id object,Class cls,size_t size) {
    return [object isKindOfClass:cls] && class_getInstanceSize(object_getClass(object))==size;
}
static BOOL Registered(id device) { return *((const uint8_t *)(__bridge const void *)device+8)!=0; }
static BOOL Enabled(id device) { return *((const uint8_t *)(__bridge const void *)device+9)!=0; }
static BOOL CompletedBluetooth(id device) { return *((const uint8_t *)(__bridge const void *)device+10)!=0; }
static NSData *SecretHash(id device,Ivar field) {
    id group=object_getIvar(device,field);
    id item=Shape(group,GroupClass,40) ? object_getIvar(group,Shared) : nil;
    NSData *secret=Shape(item,DataClass,24) ? object_getIvar(item,Secret) : nil;
    if (![secret isKindOfClass:NSData.class] || secret.length!=32)return nil;
    uint8_t hash[CC_SHA256_DIGEST_LENGTH];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    CC_SHA256(secret.bytes,(CC_LONG)secret.length,hash);
#pragma clang diagnostic pop
    return [NSData dataWithBytes:hash length:sizeof(hash)];
}
static NSString *Configure(PBNativeKeyFunctions functions,Class device,Class group,Class data,Class identity) {
    if (!functions.copyBT || !functions.copyIdentity || !functions.query || !functions.identity || !functions.classD || !functions.classC || !functions.resetPending)
        return @"native key helper missing";
    if (!device || !group || !data || !identity || class_getInstanceSize(device)!=224 || class_getInstanceSize(group)!=40 || class_getInstanceSize(data)!=24)
        return @"native key object layout differs";
    NRUUID=Field(device,"_nrUUID",32);BTUUID=Field(device,"_bluetoothUUID",40);
    RemoteIdentity=Field(device,"_remoteIdentity",64);GroupD=Field(device,"_classDKeychainItems",72);GroupC=Field(device,"_classCKeychainItems",80);
    Shared=Field(group,"_sharedSecret",24);Secret=Field(data,"_secretData",16);
    if (!NRUUID || !BTUUID || !RemoteIdentity || !GroupD || !GroupC || !Shared || !Secret) return @"native key ivar layout differs";
    Ivar registered=class_getInstanceVariable(device,"_isRegistered"),enabled=class_getInstanceVariable(device,"_isEnabled");
    if (!registered || !enabled || ivar_getOffset(registered)!=8 || ivar_getOffset(enabled)!=9 ||
        strcmp(ivar_getTypeEncoding(registered),"B") || strcmp(ivar_getTypeEncoding(enabled),"B"))return @"native device state flag layout differs";
    struct {const char *selector,*type;} methods[]={
        {"setHasCompletedBluetoothPairing:","v20@0:8B16"},{"setLastSeenName:","v24@0:8@16"},
        {"setLastSeenBuildVersion:","v24@0:8@16"},{"setLastSeenAlwaysOnWiFiSupported:","v20@0:8B16"},
        {"setDeviceType:","v20@0:8C16"},{"setLastSeenInnerLinkVersionHBO:","v20@0:8S16"},
        {"setLocalInnerIPv6AddressBytesClassD:","v24@0:8@16"},{"setRemoteInnerIPv6AddressBytesClassD:","v24@0:8@16"},
        {"setLocalInnerIPv6AddressBytesClassC:","v24@0:8@16"},{"setRemoteInnerIPv6AddressBytesClassC:","v24@0:8@16"}};
    for (NSUInteger n=0;n<sizeof(methods)/sizeof(*methods);n++) {
        Method m=class_getInstanceMethod(device,sel_registerName(methods[n].selector));
        if (!m || strcmp(method_getTypeEncoding(m),methods[n].type)) return @"native device setter ABI differs";
    }
    F=functions;DeviceClass=device;GroupClass=group;DataClass=data;IdentityClass=identity;
    return nil;
}

NSString *PBPrepareNativeKeys(const struct mach_header_64 *owner) {
    struct {size_t rva,length;const char *digest;} profile[]={
        {0x13f5dc,984,"44961219a38196d40a69866b7a8a326fe97291e2fd8d5a64bf5efa66fc45dc0f"},
        {0x1430ac,184,"4e4c8220933b8c040fa336e56c3c47b9cf6fc98c448fc7f824eeb699dd05c8f9"},
        {0x143164,2140,"71f4f54a9e9def168a1475f9b258e3e5332c2240fe43ec09508374100a76e738"},
        {0x1444a4,864,"4bef00dedbca5a41493c189efbad464a40268bc6d96e2cf044b241d8ddfefe20"},
        {0x144804,948,"c444b6f325bc47faf2d0295a9a4977ab64e27322db7d6a7d2150b88b30d43ed7"},
        {0x144bb8,744,"58156253aeddea7eae546f0c42fc085d0873423158fa70fad64785a0dfa1f642"},
        {0x15868c,492,"40443e3c2ad5b1fe3577eb4829b0cba972d3baf4047aecaca4a0d411db8f183c"},
        {0x141c00,1132,"a148125448f6ee8c99c47ed64e3d29a3185d3ccc243411580355a6994c4b4fed"}};
    void *addresses[8];
    for (NSUInteger n=0;n<8;n++) {
        uintptr_t a=(uintptr_t)owner+profile[n].rva;
        if (!owner || !PBCodeRangeIsMapped(owner,a,profile[n].length)) return @"native key helper outside executable TEXT";
        uint8_t digest[CC_SHA256_DIGEST_LENGTH];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        CC_SHA256((const void *)a,(CC_LONG)profile[n].length,digest);
#pragma clang diagnostic pop
        char actual[65];for (NSUInteger i=0;i<32;i++) snprintf(actual+i*2,3,"%02x",digest[i]);
        if (strcmp(actual,profile[n].digest)) return [NSString stringWithFormat:@"native key helper fingerprint differs at RVA 0x%lx",(unsigned long)profile[n].rva];
        addresses[n]=(void *)a;
#if __has_feature(ptrauth_calls)
        addresses[n]=ptrauth_sign_unauthenticated(addresses[n],ptrauth_key_function_pointer,0);
#endif
    }
    void *(*copyQueue)(void)=(void *)addresses[6];
    NativeQueue=(dispatch_queue_t)CFBridgingRelease((CFTypeRef)copyQueue());
    if (!NativeQueue) return @"native Terminusd queue unavailable";
    PBNativeKeyFunctions functions={(void *)addresses[0],(void *)addresses[1],(void *)addresses[2],(void *)addresses[3],(void *)addresses[4],(void *)addresses[5],(void *)addresses[7]};
    return Configure(functions,objc_getClass("NRDLocalDevice"),objc_getClass("NRDLDDataClassKeychainItems"),objc_getClass("NRDLDKeychainItemData"),objc_getClass("NRDDeviceIdentity"));
}

@implementation PBNativeKeys
- (NSUUID *)nativeUUID {return self.uuid;}
- (BOOL)isPendingOperationalSource {
    if(![self ownsNativeRecord] || Registered(self.device) || !Enabled(self.device) || !CompletedBluetooth(self.device) || !self.imported)return NO;
    id selected=CFBridgingRelease((CFTypeRef)F.copyBT(DeviceClass,self.bluetoothUUID,NO));
    return selected==self.device && object_getIvar(self.device,RemoteIdentity)==self.expectedRemoteIdentity &&
        [SecretHash(self.device,GroupD) isEqual:self.sharedDHash] && [SecretHash(self.device,GroupC) isEqual:self.sharedCHash];
}
- (BOOL)ownsNativeRecord {
    return Shape(self.device,DeviceClass,224) &&
        objc_getAssociatedObject(self.device,&OwnerKey)==self.token &&
        [object_getIvar(self.device,NRUUID) isEqual:self.uuid] && [object_getIvar(self.device,BTUUID) isEqual:self.bluetoothUUID];
}
- (BOOL)ownsDevice {return [self ownsNativeRecord] && !Registered(self.device) && !Enabled(self.device);}
+ (void)prepareForBluetoothUUID:(NSUUID *)uuid completion:(void (^)(PBNativeKeys *,NSString *))completion {
    if (!F.copyBT || ![uuid isKindOfClass:NSUUID.class]) {completion(nil,@"native key source not prepared");return;}
    id node=CFBridgingRelease((CFTypeRef)F.copyBT(DeviceClass,uuid,YES));
    if (!Shape(node,DeviceClass,224) || Registered(node) || objc_getAssociatedObject(node,&OwnerKey) ||
        ![object_getIvar(node,NRUUID) isKindOfClass:NSUUID.class] || ![object_getIvar(node,BTUUID) isEqual:uuid]) {
        completion(nil,@"native device missing, already registered or owned by another attempt");return;
    }
    PBNativeKeys *context=[self new];context.device=node;context.uuid=object_getIvar(node,NRUUID);context.bluetoothUUID=uuid;context.token=[NSObject new];
    objc_setAssociatedObject(node,&OwnerKey,context.token,OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    if (!Enabled(node)) {[context queryPublicWithCompletion:completion];return;}
    // Only a selected, unregistered pending record is cleaned up. Do this
    // BEFORE publishing any keys. The native registration entry otherwise
    // unregisters enabled/unregistered records after our authenticated exchange.
    PBLog(@"Optical native pending record: resetting selected unregistered record before local key publication");
    F.resetPending(DeviceClass,context.uuid,^(int64_t result,NSString *error){
        if (context.resetCompleted)return;
        context.resetCompleted=YES;
        if (result || error || Registered(context.device) || objc_getAssociatedObject(context.device,&OwnerKey)!=context.token ||
            ![object_getIvar(context.device,NRUUID) isEqual:context.uuid]) {
            completion(nil,@"selected pending-record native cleanup failed or ownership changed");return;
        }
        id fresh=CFBridgingRelease((CFTypeRef)F.copyBT(DeviceClass,uuid,YES));
        if (!Shape(fresh,DeviceClass,224) || Registered(fresh) || Enabled(fresh) ||
            ![object_getIvar(fresh,NRUUID) isKindOfClass:NSUUID.class] || ![object_getIvar(fresh,BTUUID) isEqual:uuid] ||
            (objc_getAssociatedObject(fresh,&OwnerKey) && objc_getAssociatedObject(fresh,&OwnerKey)!=context.token)) {
            completion(nil,@"native cleanup did not yield an unregistered disabled selected record");return;
        }
        if (fresh!=context.device) {
            objc_setAssociatedObject(context.device,&OwnerKey,nil,OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            context.device=fresh;context.uuid=object_getIvar(fresh,NRUUID);
            objc_setAssociatedObject(fresh,&OwnerKey,context.token,OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }
        PBLog(@"Optical native pending record: cleanup completed; selected source is disabled; preparing fresh native keys");
        [context queryPublicWithCompletion:completion];
    });
}
- (void)queryPublicWithCompletion:(void (^)(PBNativeKeys *,NSString *))completion {
    // Class C is 3; callback is (D[64], C[64], optional A[64]).
    F.query(DeviceClass,self.uuid,3,^(NSData *d,NSData *c,NSData *a){
        (void)a;
        if (![self ownsDevice] || ![d isKindOfClass:NSData.class] || d.length!=64 || ![c isKindOfClass:NSData.class] || c.length!=64) {
            completion(nil,@"native Class D/C material unavailable or selected source became enabled");return;
        }
        NSData *identity=CFBridgingRelease((CFTypeRef)F.copyIdentity(DeviceClass,self.uuid));
        if (PBOpticalPrivateNotifyRefusal(0xc4af,identity)) {completion(nil,@"native identity payload unavailable");return;}
        self.publicD=[d copy];self.publicC=[c copy];self.identity=[identity copy];completion(self,nil);
    });
}
static NSData *Unwrap(NSData *data,uint16_t code) {
    if (PBOpticalPrivateNotifyRefusal(code,data)) return nil;
    const uint8_t *p=data.bytes;NSMutableData *result=[NSMutableData dataWithLength:64];
    for (NSUInteger i=0;i<2;i++) memcpy((uint8_t *)result.mutableBytes+(p[i*35]-1)*32,p+i*35+3,32);
    return result;
}
- (void)ingestPeer:(NSDictionary<NSNumber *,NSData *> *)fields completion:(void (^)(BOOL,NSString *))completion {
    NSData *identity=fields[@(0xc4af)],*d=Unwrap(fields[@(0xc548)],0xc548),*c=Unwrap(fields[@(0xc549)],0xc549);
    if (![self ownsDevice] || self.importStarted || !d || !c || PBOpticalPrivateNotifyRefusal(0xc4af,identity)) {
        completion(NO,@"native peer import preconditions differ");return;
    }
    self.importStarted=YES;
    F.identity(DeviceClass,identity,self.uuid,^(id node){
        if (node!=self.device || ![self ownsDevice]) {completion(NO,@"native identity import failed");return;}
        F.classD(DeviceClass,d,self.uuid,^(id nodeD){
            if (nodeD!=self.device || ![self ownsDevice]) {completion(NO,@"native Class D import failed");return;}
            F.classC(DeviceClass,c,self.uuid,^(id nodeC){
                if (nodeC!=self.device || ![self ownsDevice]) {completion(NO,@"native Class C import failed");return;}
                // Re-query: do not register different private keys than those advertised.
                F.query(DeviceClass,self.uuid,3,^(NSData *nowD,NSData *nowC,NSData *a){
                    (void)a;
                    NSData *nowIdentity=CFBridgingRelease((CFTypeRef)F.copyIdentity(DeviceClass,self.uuid));
                    if (![self ownsDevice] || ![nowD isEqual:self.publicD] || ![nowC isEqual:self.publicC] || ![nowIdentity isEqual:self.identity]) {
                        completion(NO,@"native local keys changed during authenticated exchange");return;
                    }
                    for (NSValue *field in @[[NSValue valueWithPointer:GroupD],[NSValue valueWithPointer:GroupC]]) {
                        id group=object_getIvar(self.device,field.pointerValue);
                        id item=Shape(group,GroupClass,40) ? object_getIvar(group,Shared) : nil;
                        id secret=Shape(item,DataClass,24) ? object_getIvar(item,Secret) : nil;
                        if (![secret isKindOfClass:NSData.class] || [secret length]!=32) {completion(NO,@"native Class D/C shared secret unavailable");return;}
                    }
                    if (![object_getIvar(self.device,RemoteIdentity) isKindOfClass:IdentityClass]) {completion(NO,@"native remote identity missing");return;}
                    self.sharedDHash=SecretHash(self.device,GroupD);self.sharedCHash=SecretHash(self.device,GroupC);
                    self.expectedRemoteIdentity=object_getIvar(self.device,RemoteIdentity);
                    if (!self.sharedDHash || !self.sharedCHash) {completion(NO,@"native secret fingerprints unavailable");return;}
                    self.imported=YES;completion(YES,nil);
                });
            });
        });
    });
}
- (BOOL)prepareRegistrationWithNotifies:(NSArray<NSDictionary *> *)entries peer:(NSDictionary<NSNumber *,NSData *> *)fields error:(NSString **)error {
    if (error) *error=nil;
    if (![self ownsDevice] || !self.imported) {if(error)*error=@"native key context no longer owns unregistered device";return NO;}
    for (NSNumber *key in @[@(0xc547),@(0xc548),@(0xc549),@(0xc4af),@(0xbdda),@(0xbddb),@(0xbddc),@(0xbdde),@(0xc8c9)])
        if (PBOpticalPrivateNotifyRefusal(key.unsignedShortValue,fields[key])) {if(error)*error=@"native registration peer schema differs";return NO;}
    NSMutableDictionary *local=[NSMutableDictionary new];for (NSDictionary *e in entries) local[e[@"type"]]=e[@"data"];
    if (![Unwrap(local[@(0xc548)],0xc548) isEqual:self.publicD] || ![Unwrap(local[@(0xc549)],0xc549) isEqual:self.publicC] ||
        ![local[@(0xc4af)] isEqual:self.identity]) {if(error)*error=@"registration keys differ from advertised native keys";return NO;}
    for (NSNumber *key in @[@(0xc671),@(0xc672),@(0xc67b),@(0xc67c)]) if (PBOpticalPrivateNotifyRefusal(key.unsignedShortValue,local[key])) {if(error)*error=@"native endpoint material differs";return NO;}
    NSData *v=fields[@(0xbdda)],*type=fields[@(0xbdde)],*wifi=fields[@(0xc8c9)];
    if (v.length!=2 || type.length!=1 || wifi.length!=1) {if(error)*error=@"native peer metadata lengths differ";return NO;}
    [self.device setLocalInnerIPv6AddressBytesClassD:local[@(0xc671)]];[self.device setRemoteInnerIPv6AddressBytesClassD:local[@(0xc672)]];
    [self.device setLocalInnerIPv6AddressBytesClassC:local[@(0xc67b)]];[self.device setRemoteInnerIPv6AddressBytesClassC:local[@(0xc67c)]];
    [self.device setLastSeenName:[[NSString alloc] initWithData:fields[@(0xbddb)] encoding:NSUTF8StringEncoding]];
    [self.device setLastSeenBuildVersion:[[NSString alloc] initWithData:fields[@(0xbddc)] encoding:NSUTF8StringEncoding]];
    const uint8_t *p=v.bytes;[self.device setLastSeenInnerLinkVersionHBO:(uint16_t)((p[0]<<8)|p[1])];
    [self.device setDeviceType:*(const uint8_t *)type.bytes];[self.device setLastSeenAlwaysOnWiFiSupported:*(const uint8_t *)wifi.bytes!=0];
    // Called only after an independently verified encrypted Bluetooth bond.
    [self.device setHasCompletedBluetoothPairing:YES];
    if (![self ownsDevice]) {if(error)*error=@"native source became enabled or changed during registration preparation";return NO;}
    return YES;
}
- (void)verifyRegistrationMaterial:(void (^)(BOOL,NSString *))completion {
    if (![self ownsNativeRecord] || !Enabled(self.device) || !self.imported || !self.sharedDHash || !self.sharedCHash) {
        completion(NO,@"native registration source missing, disabled or replaced");return;
    }
    id current=CFBridgingRelease((CFTypeRef)F.copyBT(DeviceClass,self.bluetoothUUID,NO));
    if (current!=self.device) {completion(NO,@"native registration lookup selected a different record");return;}
    F.query(DeviceClass,self.uuid,3,^(NSData *d,NSData *c,NSData *a){
        (void)a;
        NSData *identity=CFBridgingRelease((CFTypeRef)F.copyIdentity(DeviceClass,self.uuid));
        id selected=CFBridgingRelease((CFTypeRef)F.copyBT(DeviceClass,self.bluetoothUUID,NO));
        if ([self ownsNativeRecord] && !CompletedBluetooth(self.device)) {
            completion(NO,@"native registration cleared the verified Bluetooth pairing marker");return;
        }
        if (selected!=self.device || ![self ownsNativeRecord] || !Enabled(self.device) || ![d isEqual:self.publicD] || ![c isEqual:self.publicC] || ![identity isEqual:self.identity] ||
            object_getIvar(self.device,RemoteIdentity)!=self.expectedRemoteIdentity ||
            ![SecretHash(self.device,GroupD) isEqual:self.sharedDHash] || ![SecretHash(self.device,GroupC) isEqual:self.sharedCHash]) {
            completion(NO,@"native registration changed authenticated public material, identity or shared secrets");return;
        }
        completion(YES,nil);
    });
}
- (void)dealloc {
    if (_token && objc_getAssociatedObject(_device,&OwnerKey)==_token)
        objc_setAssociatedObject(_device,&OwnerKey,nil,OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}
@end
#if defined(PB_OPTICAL_TESTING) || defined(PB_NATIVE_KEYS_TESTING)
NSString *PBPrepareNativeKeysForTesting(PBNativeKeyFunctions functions,Class device,Class group,Class data,Class identity) {
    return Configure(functions,device,group,data,identity);
}
#endif
