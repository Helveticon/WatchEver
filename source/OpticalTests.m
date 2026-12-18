#import "OpticalProbe.h"
#import "OpticalPSK.h"
#import "OpticalMaterial.h"
#import "NativeKeysFixture.h"
#import <objc/runtime.h>
#include <stdio.h>

static NSUInteger Checks;
static NSMutableArray *Messages;
void PBLog(NSString *message) { @synchronized(NSObject.class) { if (!Messages) Messages=[NSMutableArray new]; [Messages addObject:message]; } }
extern bool PBOpticalCurveKnownAnswerTest(void);
static void Check(BOOL result, const char *what) {
    Checks++; if (!result) { fprintf(stderr,"FAIL: %s\n",what); exit(1); }
}
#define CHECK(x) Check((x),#x)

@interface OTInfo : NSObject
@property NSUUID *uuid;
@property NSUUID *cbUUID;
@property NSData *identifier;
@property NSData *metadata;
@end
@implementation OTInfo @end
@interface OTTarget : NSObject
@property OTInfo *candidate;
@property NSUInteger authMethod;
@property NSData *authData;
@end
@implementation OTTarget @end
@interface OTDevice : NSObject
@property NSData *watchSetupData;
@property NSString *identifier;
@end
@implementation OTDevice @end
@interface OTPeripheral : NSObject
@property NSInteger state;
@property NSInteger pairingState;
@property _Bool isLinkEncrypted;
@property NSUUID *identifier;
@end
@implementation OTPeripheral @end
@interface NSObject (OTPairingRequests)
- (void)pairingAgent:(id)agent peerDidRequestPairing:(id)peer type:(NSInteger)type passkey:(id)passkey;
- (void)pairingAgent:(id)agent peerDidCompletePairing:(id)peer;
- (void)pairingAgent:(id)agent peerDidFailToCompletePairing:(id)peer error:(NSError *)error;
@end
@interface OTNativePairingDelegate : NSObject @end
@implementation OTNativePairingDelegate
- (void)pairingAgent:(id)agent peerDidRequestPairing:(id)peer type:(NSInteger)type passkey:(id)passkey {
    (void)agent;(void)peer;(void)type;(void)passkey;
}
@end
@interface OTPairingAgent : NSObject
@property(nonatomic,weak) id delegate;
@property NSMutableArray<NSString *> *events;
@property NSUInteger responses;
@property id responsePeer;
@property NSInteger responseType;
@property BOOL responseAccepted;
@property NSDictionary *responseData;
@property NSUInteger pairCalls;
@property id pairedPeer;
- (void)pairPeer:(id)peer useMITM:(_Bool)mitm;
@property(weak) id enabledPeer;
@property NSUInteger enables;
@property NSUInteger disables;
@property NSUInteger retrievals;
@property BOOL emptyReply;
@property BOOL malformedReply;
// C99 bool preserves the iOS 'B' encoding on Intel macOS, where BOOL is 'c'.
- (void)setOOBPairingEnabled:(_Bool)enabled forPeer:(id)peer;
- (void)respondToPairingRequest:(id)peer type:(NSInteger)type accept:(_Bool)accept data:(id)data;
- (NSData *)retrieveOOBDataForPeer:(id)peer;
@end
@implementation OTPairingAgent
@synthesize delegate=_delegate;
- (instancetype)init { if ((self=[super init])) _events=[NSMutableArray new];return self; }
- (void)setDelegate:(id)delegate {
    _delegate=delegate;[self.events addObject:delegate ? @"register" : @"unregister"];
}
- (void)respondToPairingRequest:(id)peer type:(NSInteger)type accept:(_Bool)accept data:(id)data {
    CHECK(accept ? [data isKindOfClass:NSDictionary.class] : data==nil);
    self.responses++;self.responsePeer=peer;self.responseType=type;self.responseAccepted=accept;self.responseData=data;
}
- (void)pairPeer:(id)peer useMITM:(_Bool)mitm {
    CHECK(mitm && peer==self.enabledPeer);self.pairCalls++;self.pairedPeer=peer;
}
- (void)setOOBPairingEnabled:(_Bool)enabled forPeer:(id)peer {
    CHECK(peer!=nil);
    [self.events addObject:enabled ? @"enable" : @"disable"];
    if (enabled) { self.enabledPeer=peer; self.enables++; }
    else { CHECK(self.enabledPeer==peer); self.enabledPeer=nil; self.disables++; }
}
- (NSData *)retrieveOOBDataForPeer:(id)peer {
    self.retrievals++;
    [self.events addObject:@"retrieve"];
    CHECK([self.delegate respondsToSelector:@selector(pairingAgent:peerDidRequestPairing:type:passkey:)]);
    CHECK(peer==self.enabledPeer); // reproduce the missing 0.4.1 prerequisite
    if (self.emptyReply) return nil;
    if (self.malformedReply) return [NSMutableData dataWithLength:32];
    NSMutableData *data=[NSMutableData dataWithLength:34];uint8_t *p=data.mutableBytes;
    memset(p,1,34);p[0]='r';p[17]='c';return data;
}
@end
@interface OTCentral : NSObject
@property NSUInteger connections;
@property NSUInteger cancels;
@property NSUInteger forcedCancels;
@property BOOL forceStalls;
@property OTPairingAgent *agent;
@property(weak) OTPeripheral *bound;
@property BOOL daemonEncrypted;
@property id receiptOverride;
@property NSUInteger syncReceipts,asyncReceipts;
@property BOOL holdReceipt,rejectReceipt,receiptError,duplicateReceipt;
@property(copy) void (^heldReceipt)(id,NSError *);
- (id)receipt;
- (id)sendSyncMsg:(uint16_t)message args:(id)args;
- (_Bool)sendMsg:(uint16_t)message args:(id)args withReply:(void (^)(id,NSError *))reply;
- (void)connectPeripheral:(id)peripheral options:(id)options;
- (void)cancelPeripheralConnection:(id)peripheral;
- (void)cancelPeripheralConnection:(id)peripheral force:(_Bool)force;
- (id)sharedPairingAgent;
@end
@implementation OTCentral
- (void)connectPeripheral:(id)peripheral options:(id)options { self.bound=peripheral; (void)options; self.connections++; }
- (void)cancelPeripheralConnection:(id)peripheral { (void)peripheral; self.cancels++; }
- (void)cancelPeripheralConnection:(OTPeripheral *)peripheral force:(_Bool)force {
    CHECK(force && peripheral==self.bound);self.forcedCancels++;
    peripheral.state=self.forceStalls ? 3 : 0;
}
- (id)sharedPairingAgent { if (!self.agent) self.agent=[OTPairingAgent new]; return self.agent; }
- (id)sendSyncMsg:(uint16_t)message args:(id)args {
    CHECK(message==10 && args==nil);
    self.syncReceipts++;
    return [self receipt];
}
- (id)receipt {
    if (self.receiptOverride) return self.receiptOverride;
    if (self.bound.pairingState!=1) return @{@"kCBMsgArgDevices":@[]};
    return @{@"kCBMsgArgDevices":@[@{@"kCBMsgArgDeviceUUID":self.bound.identifier,
        @"kCBMsgArgPairingState":@1,@"kCBMsgArgIsLinkEncrypted":@(self.daemonEncrypted || self.bound.isLinkEncrypted),
        @"kCBMsgArgConnectionTransport":@2}]};
}
- (_Bool)sendMsg:(uint16_t)message args:(id)args withReply:(void (^)(id,NSError *))reply {
    CHECK(message==10 && args==nil);self.asyncReceipts++;
    if(self.rejectReceipt)return NO;
    if(self.holdReceipt){self.heldReceipt=reply;return YES;}
    NSError *error=self.receiptError?[NSError errorWithDomain:@"NativeReceipt" code:5 userInfo:nil]:nil;
    reply([self receipt],error);if(self.duplicateReceipt)reply([self receipt],error);
    return YES;
}
@end
@interface OTManager : NSObject {
@public id connection, queue, info, _pairingTarget, _pairingCandidates, _cbUUIDCandidateMappings, discovery, advertiser;
    OTCentral *_centralManager;
    id pipeManager, client;
}
@end
@implementation OTManager @end
@interface OTCandidate : NSObject {
@public _Bool _active, _ikeSessionControlConnected, _ikeSessionPairingConnected, pendingClient;
    __weak OTManager *_pairingManager;
    dispatch_queue_t _queue;
    OTInfo *_candidateInfo;
    OTTarget *_pairingTarget;
    OTDevice *_cbDevice;
    id endpoint;
    OTPeripheral *_peripheral;
    id _pipe;
    uintptr_t channel, inputRing, outputRing;
    id _pipeInputSource, _ikeListener;
    id _ikeSessionControl, _ikeSessionPairing, _ikePacketReceiver;
    NSUInteger pending, requested, current;
    id salt, _derivedPSKForPairing, group;
}
@end
@implementation OTCandidate @end

@interface OTNull : NSObject @end
@implementation OTNull @end
@interface OTKeyID : NSObject
@property NSString *value;
- (instancetype)initWithKeyIDString:(NSString *)string;
@end
@implementation OTKeyID
- (instancetype)initWithKeyIDString:(NSString *)string { if ((self=[super init])) _value=[string copy]; return self; }
@end
@interface OTAuth : NSObject
@property(readonly) NSUInteger method;
- (instancetype)initWithMethod:(NSUInteger)method;
@end
@implementation OTAuth
- (instancetype)initWithMethod:(NSUInteger)method { if ((self=[super init])) _method=method; return self; }
@end
@interface OTConfig : NSObject <NSCopying>
@property id localIdentifier;
@property OTKeyID *remoteIdentifier;
@property OTAuth *authenticationProtocol;
@property OTAuth *remoteAuthentication;
@property(copy) NSData *sharedSecret;
@property NSData *sharedSecretReference;
@end
@implementation OTConfig
- (id)copyWithZone:(NSZone *)zone {
    OTConfig *c=[[[self class] allocWithZone:zone] init];
    c.localIdentifier=self.localIdentifier; c.remoteIdentifier=self.remoteIdentifier;
    c.authenticationProtocol=self.authenticationProtocol; c.remoteAuthentication=self.remoteAuthentication;
    c.sharedSecret=self.sharedSecret; c.sharedSecretReference=self.sharedSecretReference;
    return c;
}
@end
@interface OTNotify : NSObject
@property uint16_t notifyStatus;
@property NSData *notifyData;
- (instancetype)initWithNotifyStatus:(uint16_t)type notifyData:(NSData *)data;
@end
@implementation OTNotify
- (instancetype)initWithNotifyStatus:(uint16_t)type notifyData:(NSData *)data {
    if ((self=[super init])) { _notifyStatus=type;_notifyData=data; }return self;
}
@end
@interface OTSession : NSObject
@property NSUInteger state;
@property NSUInteger invalidations;
@property(copy) void (^stateUpdateBlock)(NSUInteger, NSError *);
@property(copy) void (^privateNotifyStatusEvent)(NSArray *);
@property NSArray *outgoing;
- (void)sendPrivateNotifies:(NSArray *)notifies maxRetries:(uint32_t)retries
    retryIntervalInMilliseconds:(NSUInteger)interval callbackQueue:(dispatch_queue_t)queue callback:(void (^)(BOOL))callback;
- (void)invalidate;
@end
@implementation OTSession
- (void)invalidate { self.invalidations++; }
- (void)sendPrivateNotifies:(NSArray *)notifies maxRetries:(uint32_t)retries
    retryIntervalInMilliseconds:(NSUInteger)interval callbackQueue:(dispatch_queue_t)queue callback:(void (^)(BOOL))callback {
    CHECK(retries==1 && interval==1500);self.outgoing=notifies;
    dispatch_async(queue,^{callback(YES);});
}
@end

static NSData *Bytes(NSUInteger n, uint8_t fill) {
    NSMutableData *data=[NSMutableData dataWithLength:n]; memset(data.mutableBytes,fill,n); return data;
}
static NSData *Advertisement(void) {
    uint8_t bytes[]={0x20,0x8a,0x73,0x53,0x96,0x68,0x30,0xe0,0x00,0xd0,0x30,0x00};
    return [NSData dataWithBytes:bytes length:sizeof(bytes)];
}
static NSUInteger FoundCalls;
static void ApplyFound(OTManager *m,OTDevice *device) {
    FoundCalls++;NSUUID *bt=[[NSUUID alloc] initWithUUIDString:device.identifier];
    OTCandidate *c=m->_pairingCandidates[m->_cbUUIDCandidateMappings[bt]];
    c->_candidateInfo.identifier=[device.watchSetupData subdataWithRange:NSMakeRange(1,4)];
}
static void FoundOriginal(id block,id device){((void(^)(id))block)(device);}
static OTCandidate *Candidate(void) {
    OTCandidate *c=[OTCandidate new];
    c->_active=YES;
    c->_queue=dispatch_queue_create("optical.test.candidate",DISPATCH_QUEUE_SERIAL);
    c->_candidateInfo=[OTInfo new]; c->_candidateInfo.uuid=[NSUUID UUID]; c->_candidateInfo.cbUUID=[NSUUID UUID];
    NSData *ad=Advertisement();
    c->_candidateInfo.identifier=[ad subdataWithRange:NSMakeRange(1,4)];
    c->_candidateInfo.metadata=[ad subdataWithRange:NSMakeRange(5,7)];
    c->_pairingTarget=[OTTarget new]; c->_pairingTarget.candidate=c->_candidateInfo;
    c->_pairingTarget.authMethod=1; c->_pairingTarget.authData=Bytes(32,0xa6);
    // The actual direct native caller loads this non-nil field as its PSK
    // argument. The old nil fixture hid the contradictory 0.5.5 retry guard.
    c->_derivedPSKForPairing=c->_pairingTarget.authData;
    c->_cbDevice=[OTDevice new]; c->_cbDevice.watchSetupData=ad;
    c->_peripheral=[OTPeripheral new]; c->_peripheral.identifier=c->_candidateInfo.cbUUID;
    c->_cbDevice.identifier=c->_candidateInfo.cbUUID.UUIDString;
    // Native candidates have a weak manager. Keep the external owner alive
    // until the surrounding test's autorelease pool drains, as the daemon's
    // director does; a strong child->parent fixture would create a false cycle.
    __autoreleasing OTManager *manager=[OTManager new];
    c->_pairingManager=manager;manager->_centralManager=[OTCentral new];
    manager->_pairingTarget=c->_pairingTarget;
    manager->_pairingCandidates=[NSMutableDictionary dictionaryWithObject:c forKey:c->_candidateInfo.uuid];
    manager->_cbUUIDCandidateMappings=[NSMutableDictionary dictionaryWithObject:c->_candidateInfo.uuid forKey:c->_candidateInfo.cbUUID];
    return c;
}
static BOOL Arm(OTCandidate *c) {
    __block BOOL result;
    dispatch_sync(c->_queue, ^{ result=PBOpticalCaptureForTesting(c,c->_pairingTarget.authData); });
    dispatch_sync(c->_queue, ^{}); // drain the actual asynchronous connect request
    return result;
}
static OTSession *Create(OTCandidate *c) {
    OTConfig *control=[OTConfig new]; control.localIdentifier=[OTNull new];
    control.authenticationProtocol=[[OTAuth alloc] initWithMethod:13];
    control.remoteAuthentication=control.authenticationProtocol;
    control.sharedSecretReference=Bytes(3,0x18);
    OTConfig *config=PBOpticalCopyConfiguration(c,control);
    CHECK(config && config!=control);
    CHECK(config.authenticationProtocol.method==2 && config.remoteAuthentication.method==2);
    CHECK(control.authenticationProtocol.method==13 && control.remoteAuthentication.method==13);
    CHECK(control.sharedSecret==nil && config.sharedSecretReference==nil);
    CHECK(config.sharedSecret.length==44);
    CHECK([config.sharedSecret subdataWithRange:NSMakeRange(0,32)].length==32);
    CHECK([[config.sharedSecret subdataWithRange:NSMakeRange(32,12)] isEqual:Advertisement()]);
    CHECK([config.remoteIdentifier.value isEqual:@"com.apple.networkrelay.companionlink.pairing.auth.randomKey"]);
    CHECK(config.localIdentifier==control.localIdentifier);
    OTSession *session=[OTSession new];
    PBOpticalDidCreateSession(c,session); c->_ikeSessionControl=session;
    [session setStateUpdateBlock:^(NSUInteger state,NSError *error) {
        (void)state;(void)error;CHECK(NO); // a control callback must never run for this SA
    }];
    [session setPrivateNotifyStatusEvent:^(NSArray *notifies) { (void)notifies;CHECK(NO); }];
    CHECK([PBOpticalPhaseForTesting(c) isEqual:@"authenticating"]);
    return session;
}
static void EmitState(OTCandidate *c, OTSession *s, NSUInteger state, NSError *error) {
    dispatch_sync(c->_queue,^{ s.stateUpdateBlock(state,error); });
}
static void EmitNotifies(OTCandidate *c, OTSession *s, NSArray *notifies) {
    dispatch_sync(c->_queue,^{ s.privateNotifyStatusEvent(notifies); });
}
static void DrainQueue(OTCandidate *c){for(unsigned i=0;i<3;i++)dispatch_sync(c->_queue,^{});}
static NSUInteger NativeRegistrations;
static BOOL RegisterNative(id object,NSData *key,id properties) {
    OTCandidate *c=object;CHECK([key isEqual:c->_pairingTarget.authData] && properties==nil);
    PBNativeFixtureRegisterBluetoothUUID(c->_peripheral.identifier);NativeRegistrations++;return YES;
}
int main(void) { @autoreleasepool {
    PBInstallNativeKeyFixture();PBOpticalSetRegisterForTesting(RegisterNative);
    CHECK(PBOpticalCurveKnownAnswerTest());
    PBOpticalClasses classes={.candidate=OTCandidate.class,.manager=OTManager.class,.info=OTInfo.class,
        .target=OTTarget.class,.device=OTDevice.class,.central=OTCentral.class,.peripheral=OTPeripheral.class,
        .session=OTSession.class,.config=OTConfig.class,.auth=OTAuth.class,.keyID=OTKeyID.class,
        .nullID=OTNull.class,.notify=OTNotify.class,.pairingAgent=OTPairingAgent.class};
    CHECK(class_getInstanceSize(classes.candidate)==192 && class_getInstanceSize(classes.manager)==96);
    NSString *refusal=PBOpticalPrepareForTesting(classes);
    if (refusal) fprintf(stderr,"Prepare: %s\n",refusal.UTF8String);
    CHECK(!refusal);
    OTCandidate *c=Candidate(); NSData *key=c->_pairingTarget.authData,*ad=Advertisement();
    NSMutableData *secret=PBOpticalBindSecret(key,ad,c->_candidateInfo.identifier,c->_candidateInfo.metadata);
    CHECK(secret.length==44);
    CHECK([[secret subdataWithRange:NSMakeRange(0,32)] isEqual:key]);
    for (NSUInteger n=0;n<45;n++) if (n!=32)
        CHECK(!PBOpticalBindSecret(Bytes(n,1),ad,c->_candidateInfo.identifier,c->_candidateInfo.metadata));
    for (NSUInteger n=0;n<20;n++) if (n!=12)
        CHECK(!PBOpticalBindSecret(key,Bytes(n,1),c->_candidateInfo.identifier,c->_candidateInfo.metadata));
    for (NSUInteger i=0;i<12;i++) {
        NSMutableData *bad=[ad mutableCopy]; ((uint8_t *)bad.mutableBytes)[i]^=0x80;
        CHECK(!PBOpticalBindSecret(key,bad,c->_candidateInfo.identifier,c->_candidateInfo.metadata));
    }
    CHECK(!PBOpticalBindSecret(key,ad,Bytes(4,0),c->_candidateInfo.metadata));
    CHECK(!PBOpticalBindSecret(key,ad,c->_candidateInfo.identifier,Bytes(7,0)));
    CHECK(!PBOpticalBindSecret((id)@"not data",ad,c->_candidateInfo.identifier,c->_candidateInfo.metadata));
    for (NSUInteger n=0;n<80;n++) {
        CHECK(PBOpticalPrivateNotifyRefusal(0xc547,Bytes(n,1))!=nil);
        CHECK((PBOpticalPrivateNotifyRefusal(0xc4af,Bytes(n,1))==nil)==(n==48));
    }
    NSMutableData *oob=[Bytes(34,1) mutableCopy];uint8_t *oobBytes=oob.mutableBytes;
    oobBytes[0]='r';oobBytes[17]='c';CHECK(!PBOpticalPrivateNotifyRefusal(0xc547,oob));
    oobBytes[0]='c';oobBytes[17]='r';CHECK(!PBOpticalPrivateNotifyRefusal(0xc547,oob));
    NSString *materialError=nil;
    CHECK(![PBOpticalMaterial createWithOOB:Bytes(32,0) error:&materialError]);CHECK(materialError!=nil);
    PBOpticalMaterial *material=[PBOpticalMaterial createWithOOB:oob error:&materialError];
    if (!material) fprintf(stderr,"Material: %s\n",materialError.UTF8String);
    CHECK(material && !materialError && material.entries.count==13);
    NSMutableSet *codes=[NSMutableSet new];
    for (NSDictionary *entry in material.entries) {
        CHECK(!PBOpticalPrivateNotifyRefusal([entry[@"type"] unsignedShortValue],entry[@"data"]));
        [codes addObject:entry[@"type"]];
    }
    CHECK(codes.count==13);
    PBOpticalMaterial *other=[PBOpticalMaterial createWithOOB:oob error:&materialError];CHECK(other!=nil);
    CHECK(![material.entries[1][@"data"] isEqual:other.entries[1][@"data"]]);
    CHECK(![material.entries[2][@"data"] isEqual:material.entries[1][@"data"]]);
    CHECK(![material.entries[3][@"data"] isEqual:other.entries[3][@"data"]]);
    oobBytes[17]='c';CHECK(PBOpticalPrivateNotifyRefusal(0xc547,oob)!=nil);
    CHECK(PBOpticalPrivateNotifyRefusal(0xc548,Bytes(70,0))!=nil);
    NSMutableData *pub=[Bytes(70,1) mutableCopy]; uint8_t *p=pub.mutableBytes;
    p[0]=1;p[1]=0;p[2]=32;p[35]=2;p[36]=0;p[37]=32;
    CHECK(!PBOpticalPrivateNotifyRefusal(0xc548,pub)); CHECK(!PBOpticalPrivateNotifyRefusal(0xc549,pub));
    CHECK(PBOpticalPrivateNotifyRefusal(0xc548,[pub subdataWithRange:NSMakeRange(0,69)])!=nil);
    CHECK(PBOpticalPrivateNotifyRefusal(0x9999,Bytes(4,1))!=nil);
    CHECK(!PBOpticalPrivateNotifyRefusal(0xbddb,[@"Watch" dataUsingEncoding:NSUTF8StringEncoding]));
    CHECK(PBOpticalPrivateNotifyRefusal(0xbddb,Bytes(3,0))!=nil);

    // Native callbacks unrelated to this SA retain exact pass-through behavior.
    OTSession *ordinary=[OTSession new]; __block NSUInteger calls=0;
    ordinary.stateUpdateBlock=^(NSUInteger state,NSError *error) { (void)state;(void)error;calls++; };
    ordinary.privateNotifyStatusEvent=^(NSArray *a) { (void)a;calls++; };
    ordinary.stateUpdateBlock(2,nil); ordinary.privateNotifyStatusEvent(@[]); CHECK(calls==2);
    CHECK(!PBOpticalCopyConfiguration(c,[OTConfig new]));

    OTCandidate *bad=Candidate(); bad->_pairingTarget.authMethod=2;CHECK(!Arm(bad));
    bad=Candidate();bad->_peripheral.identifier=[NSUUID UUID];CHECK(!Arm(bad));
    bad=Candidate();bad->_cbDevice.watchSetupData=Bytes(12,0);CHECK(!Arm(bad));
    // Native found-device updates can rotate candidateInfo.identifier while
    // the candidate retains the CBDevice from its initial discovery.
    for(NSUInteger mode=0;mode<10;mode++) {
        bad=Candidate();NSMutableData *rotated=[Advertisement() mutableCopy];
        ((uint8_t *)rotated.mutableBytes)[1]^=1;
        bad->_candidateInfo.identifier=[rotated subdataWithRange:NSMakeRange(1,4)];
        OTDevice *fresh=[OTDevice new];fresh.identifier=bad->_candidateInfo.cbUUID.UUIDString;fresh.watchSetupData=rotated;
        PBOpticalObserveForTesting(bad->_pairingManager,fresh,mode==1 ? 6 : mode==2 ? -1 : 0);
        if(mode==3)bad->_pairingManager->_pairingCandidates=[bad->_pairingManager->_pairingCandidates mutableCopy];
        if(mode==4)bad->_cbDevice.identifier=NSUUID.UUID.UUIDString;
        if(mode==5)bad->_candidateInfo.identifier=Bytes(4,0);
        if(mode==6)bad->_candidateInfo.metadata=Bytes(7,0);
        if(mode==7){fresh.watchSetupData=Bytes(12,0);PBOpticalObserveForTesting(bad->_pairingManager,fresh,0);}
        if(mode==8){fresh.identifier=NSUUID.UUID.UUIDString;PBOpticalObserveForTesting(bad->_pairingManager,fresh,0);}
        if(mode==9)((uint8_t *)rotated.mutableBytes)[1]^=0x40; // immutable receipt copy
        BOOL accepted=Arm(bad);
        CHECK(accepted==(mode==0 || mode==8 || mode==9));
        if(accepted)PBOpticalExpireForTesting(bad);
    }
    bad=Candidate();CHECK(Arm(bad));bad->_candidateInfo.identifier=Bytes(4,0);bad->_peripheral.state=2;
    dispatch_sync(bad->_queue,^{PBOpticalReconnectForTesting(bad);});
    CHECK(bad->_pairingManager->_centralManager.forcedCancels==0);
    CHECK(!PBOpticalCopyConfiguration(bad,[OTConfig new]));
    CHECK([PBOpticalPhaseForTesting(bad) isEqual:@"failed"]);
    bad=Candidate();OTDevice *foundDevice=[OTDevice new];foundDevice.identifier=bad->_candidateInfo.cbUUID.UUIDString;
    NSMutableData *foundAd=[Advertisement() mutableCopy];((uint8_t *)foundAd.mutableBytes)[1]^=2;foundDevice.watchSetupData=foundAd;
    __weak OTManager *foundManager=bad->_pairingManager;
    void (^foundBlock)(id)=^(id device){ApplyFound(foundManager,device);};
    PBOpticalFoundForTesting(foundBlock,foundDevice,FoundOriginal);
    CHECK(FoundCalls==1 && Arm(bad));PBOpticalExpireForTesting(bad);
    // Reproduce 0.5.11: the selected peripheral can already be Connected while
    // every native pipe/session/receiver/flag is clear. Skip redundant connect
    // and use the same bounded one-shot retry as the disconnected-entry path.
    bad=Candidate();bad->_peripheral.state=2;bad->_pairingManager->_centralManager.bound=bad->_peripheral;
    CHECK(Arm(bad));CHECK(bad->_pairingManager->_centralManager.connections==0);
    dispatch_sync(bad->_queue,^{PBOpticalReconnectForTesting(bad);});
    CHECK(bad->_pairingManager->_centralManager.forcedCancels==1 && bad->_pairingManager->_centralManager.connections==1);
    dispatch_sync(bad->_queue,^{PBOpticalReconnectForTesting(bad);});
    CHECK(bad->_pairingManager->_centralManager.forcedCancels==1 && bad->_pairingManager->_centralManager.connections==1);
    PBOpticalExpireForTesting(bad);
    // Reproduce AWlog0.5.17: a late native pipe creates an optical SA
    // between force-cancel request and the actual disconnected receipt.
    bad=Candidate();bad->_peripheral.state=2;
    OTCentral *raceCentral=bad->_pairingManager->_centralManager;
    raceCentral.bound=bad->_peripheral;raceCentral.forceStalls=YES;
    CHECK(Arm(bad));
    dispatch_sync(bad->_queue,^{PBOpticalReconnectForTesting(bad);});
    CHECK(raceCentral.forcedCancels==1 && raceCentral.connections==0);
    OTSession *cancelledSA=Create(bad);cancelledSA.state=1;
    bad->_pipe=[NSObject new];
    // Native disconnect owns the teardown; the adapter must not clear slots.
    bad->_peripheral.state=0;bad->_pipe=nil;bad->_ikeSessionControl=nil;
    cancelledSA.state=0;
    dispatch_sync(bad->_queue,^{PBOpticalPollReconnectForTesting(bad);});
    CHECK([PBOpticalPhaseForTesting(bad) isEqual:@"armed"] && raceCentral.connections==1);
    dispatch_sync(bad->_queue,^{PBOpticalPollReconnectForTesting(bad);PBOpticalReconnectForTesting(bad);});
    CHECK(raceCentral.connections==1 && raceCentral.forcedCancels==1);
    EmitState(bad,cancelledSA,2,nil);CHECK([PBOpticalPhaseForTesting(bad) isEqual:@"armed"]);
    OTSession *replacementSA=Create(bad);
    EmitState(bad,cancelledSA,0,[NSError errorWithDomain:@"NEIKEv2ErrorDomain" code:6 userInfo:nil]);
    CHECK([PBOpticalPhaseForTesting(bad) isEqual:@"authenticating"]);
    EmitState(bad,cancelledSA,2,nil);CHECK([PBOpticalPhaseForTesting(bad) isEqual:@"authenticating"]);
    bad->_peripheral.state=2;
    EmitState(bad,replacementSA,2,nil);CHECK([PBOpticalPhaseForTesting(bad) isEqual:@"verified"]);
    EmitNotifies(bad,cancelledSA,@[NSNull.null]);CHECK([PBOpticalPhaseForTesting(bad) isEqual:@"verified"]);
    PBOpticalExpireForTesting(bad);
    for(NSUInteger mode=0;mode<10;mode++){
        bad=Candidate();bad->_peripheral.state=2;
        OTCentral *central=bad->_pairingManager->_centralManager;
        central.bound=bad->_peripheral;central.forceStalls=YES;
        CHECK(Arm(bad));dispatch_sync(bad->_queue,^{PBOpticalReconnectForTesting(bad);});
        OTSession *old=Create(bad);old.state=0;
        if(mode==0){
            EmitState(bad,old,0,[NSError errorWithDomain:@"NEIKEv2ErrorDomain" code:6 userInfo:nil]);
            CHECK([PBOpticalPhaseForTesting(bad) isEqual:@"authenticating"]);
        }
        if(mode==7)EmitState(bad,old,2,nil); // authenticated sessions may never be replayed
        if(mode==8)EmitState(bad,old,0,[NSError errorWithDomain:@"NEIKEv2ErrorDomain" code:24 userInfo:nil]);
        if(mode==9)PBOpticalExpireForTesting(bad);
        bad->_peripheral.state=0;bad->_ikeSessionControl=nil;
        if(mode==1)bad->_ikeSessionControl=old; // native teardown incomplete
        if(mode==2)bad->_pipe=[NSObject new];
        if(mode==3)old.state=1; // native SA still connecting
        if(mode==4)old.state=2; // native SA connected despite detached slots
        if(mode==5)bad->_pairingTarget=[OTTarget new]; // another camera owner
        if(mode==6)bad->_ikeSessionControl=[OTSession new]; // replacement native session
        dispatch_sync(bad->_queue,^{PBOpticalPollReconnectForTesting(bad);});
        CHECK(central.forcedCancels==1 && central.connections==(mode==0?1u:0u));
        if(mode==0){
            CHECK([PBOpticalPhaseForTesting(bad) isEqual:@"armed"]);
            OTSession *fresh=Create(bad);
            EmitState(bad,fresh,0,[NSError errorWithDomain:@"NEIKEv2ErrorDomain" code:6 userInfo:nil]);
            CHECK([PBOpticalPhaseForTesting(bad) isEqual:@"failed"]); // no second reconnect
        }else if(mode!=5)CHECK([PBOpticalPhaseForTesting(bad) isEqual:@"failed"]);
        PBOpticalExpireForTesting(bad);
        dispatch_sync(bad->_queue,^{PBOpticalPollReconnectForTesting(bad);});
        CHECK(central.connections==(mode==0?1u:0u));
    }
    for(NSUInteger mode=0;mode<10;mode++) {
        bad=Candidate();bad->_peripheral.state=2;bad->_pairingManager->_centralManager.bound=bad->_peripheral;
        if(mode==0)bad->_pipe=[NSObject new];
        if(mode==1)bad->_ikeSessionControl=[NSObject new];
        if(mode==2)bad->_ikeSessionPairing=[NSObject new];
        if(mode==3)bad->_ikePacketReceiver=[NSObject new];
        if(mode==4)bad->_pipeInputSource=[NSObject new];
        if(mode==5)bad->_ikeListener=[NSObject new];
        if(mode==6)bad->_ikeSessionControlConnected=YES;
        if(mode==7)bad->_ikeSessionPairingConnected=YES;
        if(mode==8)bad->_peripheral.state=1;
        if(mode==9)bad->_peripheral.state=3;
        CHECK(!Arm(bad));CHECK(!bad->_pairingManager->_centralManager.forcedCancels && !bad->_pairingManager->_centralManager.connections);
    }
    for(NSUInteger mode=0;mode<3;mode++) {
        bad=Candidate();bad->_peripheral.state=2;bad->_pairingManager->_centralManager.bound=bad->_peripheral;
        __block BOOL captured;
        dispatch_sync(bad->_queue,^{
            captured=PBOpticalCaptureForTesting(bad,bad->_pairingTarget.authData);
            if(mode==0)bad->_pipe=[NSObject new];
            if(mode==1)bad->_peripheral.state=1;
            if(mode==2)bad->_peripheral.state=0;
        });
        dispatch_sync(bad->_queue,^{});
        CHECK(captured && !bad->_pairingManager->_centralManager.forcedCancels);
        CHECK(bad->_pairingManager->_centralManager.connections==(mode==2 ? 1u : 0u));
        PBOpticalExpireForTesting(bad);
    }
    bad=Candidate();bad->_peripheral.state=2;bad->_pairingManager->_centralManager.bound=bad->_peripheral;
    foundDevice=[OTDevice new];foundDevice.identifier=bad->_candidateInfo.cbUUID.UUIDString;
    foundAd=[Advertisement() mutableCopy];((uint8_t *)foundAd.mutableBytes)[1]^=3;foundDevice.watchSetupData=foundAd;
    bad->_candidateInfo.identifier=[foundAd subdataWithRange:NSMakeRange(1,4)];
    PBOpticalObserveForTesting(bad->_pairingManager,foundDevice,0);CHECK(Arm(bad));
    dispatch_sync(bad->_queue,^{PBOpticalReconnectForTesting(bad);});
    CHECK(bad->_pairingManager->_centralManager.forcedCancels==1 && bad->_pairingManager->_centralManager.connections==1);
    PBOpticalExpireForTesting(bad);
    bad=Candidate();bad->_peripheral.pairingState=2;CHECK(!Arm(bad));
    bad=Candidate();bad->_peripheral.pairingState=1;CHECK(Arm(bad));PBOpticalExpireForTesting(bad);
    bad=Candidate();bad->_pipe=[NSObject new];CHECK(!Arm(bad));
    bad=Candidate();bad->_pairingTarget.authData=Bytes(31,1);CHECK(!Arm(bad));
    for (NSUInteger mode=0;mode<10;mode++) {
        bad=Candidate();
        if(mode==0)bad->_pairingManager->_pairingCandidates=nil;
        if(mode==1)bad->_derivedPSKForPairing=nil;
        if(mode==2)bad->_derivedPSKForPairing=Bytes(32,0x99);
        if(mode==3)bad->_pairingManager->_pairingTarget=[OTTarget new];
        if(mode==4)bad->_ikePacketReceiver=[NSObject new];
        if(mode==5)bad->_pipeInputSource=[NSObject new];
        if(mode==6)bad->_ikeListener=[NSObject new];
        if(mode==7)bad->_ikeSessionControlConnected=YES;
        if(mode==8)bad->_ikeSessionPairingConnected=YES;
        if(mode==9)bad->_ikeSessionPairing=[NSObject new];
        CHECK(!Arm(bad));CHECK(bad->_pairingManager->_centralManager.connections==0);
    }
    CHECK(Arm(c)); CHECK(c->_pairingManager->_centralManager.connections==1);
    CHECK(!Arm(c)); // cannot replace a live attempt with a different optical key
    OTSession *s=Create(c);
    EmitNotifies(c,s,@[]); CHECK([PBOpticalPhaseForTesting(c) isEqual:@"authenticating"]);
    EmitState(c,s,1,nil); CHECK([PBOpticalPhaseForTesting(c) isEqual:@"authenticating"]);
    OTPairingAgent *agent=[c->_pairingManager->_centralManager sharedPairingAgent];
    CHECK(agent.enables==0 && agent.retrievals==0);
    EmitState(c,s,2,nil); CHECK([PBOpticalPhaseForTesting(c) isEqual:@"verified"]);
    CHECK(agent.enables==1 && agent.retrievals==1 && agent.enabledPeer==c->_peripheral);
    CHECK(([agent.events isEqual:@[@"register",@"enable",@"retrieve"]]));
    EmitState(c,s,2,nil);CHECK(agent.enables==1 && agent.retrievals==1);
    dispatch_sync(c->_queue,^{});CHECK(s.outgoing.count==13);
    OTNotify *notify=[OTNotify new];notify.notifyStatus=0xc548;notify.notifyData=pub;
    EmitNotifies(c,s,@[notify]); CHECK([PBOpticalPhaseForTesting(c) isEqual:@"verified"]);
    EmitNotifies(c,s,@[notify]); CHECK([PBOpticalPhaseForTesting(c) isEqual:@"verified"]);
    PBOpticalExpireForTesting(c);CHECK([PBOpticalPhaseForTesting(c) isEqual:@"failed"]);
    CHECK(s.invalidations==1 && c->_pairingManager->_centralManager.cancels==1);
    CHECK(agent.disables==1 && agent.enabledPeer==nil);
    CHECK((agent.delegate==nil && [agent.events isEqual:@[@"register",@"enable",@"retrieve",@"disable",@"unregister"]]));
    PBOpticalExpireForTesting(c);CHECK(agent.disables==1);
    EmitState(c,s,2,nil);CHECK([PBOpticalPhaseForTesting(c) isEqual:@"failed"]);

    c=Candidate();CHECK(Arm(c));s=Create(c);
    EmitState(c,s,2,[NSError errorWithDomain:@"NativeIKE" code:24 userInfo:nil]);
    CHECK([PBOpticalPhaseForTesting(c) isEqual:@"failed"] && s.invalidations==1);
    agent=[c->_pairingManager->_centralManager sharedPairingAgent];CHECK(agent.enables==0 && agent.disables==0);
    // Empty and legacy-shaped replies fail before any key batch, with a balanced
    // per-peer OOB disable. Neither can be substituted with fabricated OOB bytes.
    for (NSUInteger mode=0;mode<2;mode++) {
        c=Candidate();CHECK(Arm(c));s=Create(c);
        agent=[c->_pairingManager->_centralManager sharedPairingAgent];
        agent.emptyReply=mode==0;agent.malformedReply=mode==1;
        EmitState(c,s,2,nil);
        CHECK([PBOpticalPhaseForTesting(c) isEqual:@"failed"]);
        CHECK(agent.enables==1 && agent.disables==1 && agent.retrievals==1);
        CHECK(agent.enabledPeer==nil && s.outgoing==nil && s.invalidations==1);
        CHECK(agent.delegate==nil && [agent.events.lastObject isEqual:@"unregister"]);
        PBOpticalExpireForTesting(c);CHECK(agent.disables==1);
    }
    // Native cancellation may discard a candidate/session before our deadline.
    // Its temporary per-peer mode must still be cleaned up without a retain cycle.
    __weak OTCandidate *discarded;
    @autoreleasepool {
        OTCandidate *temporary=Candidate();CHECK(Arm(temporary));
        OTSession *temporarySession=Create(temporary);
        agent=[temporary->_pairingManager->_centralManager sharedPairingAgent];
        EmitState(temporary,temporarySession,2,nil);
        dispatch_sync(temporary->_queue,^{});
        CHECK(agent.enables==1 && agent.disables==0);
        discarded=temporary;
        temporarySession=nil;temporary=nil;
    }
    CHECK(discarded==nil && agent.disables==1 && agent.enabledPeer==nil && agent.delegate==nil);
    // A second candidate must not disable or cancel a peer whose preparation
    // still belongs to the first live probe.
    c=Candidate();CHECK(Arm(c));s=Create(c);EmitState(c,s,2,nil);
    agent=[c->_pairingManager->_centralManager sharedPairingAgent];
    OTCandidate *conflict=Candidate();conflict->_peripheral=c->_peripheral;
    conflict->_candidateInfo.cbUUID=c->_peripheral.identifier;
    CHECK(Arm(conflict));OTSession *conflictSession=Create(conflict);
    EmitState(conflict,conflictSession,2,nil);
    CHECK([PBOpticalPhaseForTesting(conflict) isEqual:@"failed"]);
    CHECK(conflict->_pairingManager->_centralManager.cancels==0 && conflictSession.outgoing==nil);
    CHECK(agent.disables==0 && agent.enabledPeer==c->_peripheral);
    PBOpticalExpireForTesting(c);CHECK(agent.disables==1 && c->_pairingManager->_centralManager.cancels==1);
    // Never replace an existing native delegate. A capable handler is reused;
    // an incompatible owner causes refusal before OOB or a key batch is sent.
    for (NSUInteger mode=0;mode<2;mode++) {
        c=Candidate();CHECK(Arm(c));s=Create(c);
        agent=[c->_pairingManager->_centralManager sharedPairingAgent];
        id existing=mode==0 ? [OTNativePairingDelegate new] : [NSObject new];
        agent.delegate=existing;[agent.events removeAllObjects];
        EmitState(c,s,2,nil);
        CHECK(agent.delegate==existing);
        CHECK(s.outgoing==nil);
        CHECK(agent.retrievals==0);
        PBOpticalExpireForTesting(c);CHECK(agent.delegate==existing);
        CHECK(![agent.events containsObject:@"register"] && ![agent.events containsObject:@"unregister"]);
    }
    // A real request callback must decline SMP, preserve its type and peer,
    // stop the selected probe and restore the nil delegate without a cycle.
    c=Candidate();CHECK(Arm(c));s=Create(c);EmitState(c,s,2,nil);
    agent=[c->_pairingManager->_centralManager sharedPairingAgent];
    id ownedHandler=agent.delegate;
    [ownedHandler pairingAgent:agent peerDidRequestPairing:c->_peripheral type:7 passkey:@"PRIVATE_PASSKEY_SENTINEL"];
    dispatch_sync(c->_queue,^{});
    CHECK(agent.responses==1 && agent.responsePeer==c->_peripheral && agent.responseType==7);
    CHECK([PBOpticalPhaseForTesting(c) isEqual:@"failed"] && agent.delegate==nil && agent.disables==1);
    [ownedHandler pairingAgent:agent peerDidRequestPairing:c->_peripheral type:7 passkey:nil];
    dispatch_sync(c->_queue,^{});CHECK(agent.responses==1);
    // If native code selects a new delegate meanwhile, old cleanup/callbacks
    // must not remove it or answer requests on its behalf.
    c=Candidate();CHECK(Arm(c));s=Create(c);EmitState(c,s,2,nil);
    agent=[c->_pairingManager->_centralManager sharedPairingAgent];ownedHandler=agent.delegate;
    id replacement=[OTNativePairingDelegate new];agent.delegate=replacement;
    [ownedHandler pairingAgent:agent peerDidRequestPairing:c->_peripheral type:9 passkey:nil];
    dispatch_sync(c->_queue,^{});CHECK(agent.responses==0);
    PBOpticalExpireForTesting(c);CHECK(agent.delegate==replacement);
    c=Candidate();CHECK(Arm(c));s=Create(c);EmitState(c,s,2,nil);
    EmitNotifies(c,s,@[notify]);
    notify=[OTNotify new];notify.notifyStatus=0xc548;notify.notifyData=[pub mutableCopy];
    ((uint8_t *)((NSMutableData *)notify.notifyData).mutableBytes)[5]^=1;
    EmitNotifies(c,s,@[notify]);CHECK([PBOpticalPhaseForTesting(c) isEqual:@"failed"]);
    c=Candidate();CHECK(Arm(c));PBOpticalExpireForTesting(c);CHECK([PBOpticalPhaseForTesting(c) isEqual:@"failed"]);
    CHECK(c->_pairingManager->_centralManager.cancels==1); // pending connection also belongs to this probe
    c=Candidate();CHECK(Arm(c));s=Create(c);EmitState(c,s,2,nil);
    dispatch_sync(c->_queue,^{});
    NSMutableArray *peerBatch=[NSMutableArray new];
    for (NSDictionary *entry in other.entries) {
        OTNotify *n=[[OTNotify alloc] initWithNotifyStatus:[entry[@"type"] unsignedShortValue] notifyData:entry[@"data"]];
        [peerBatch addObject:n];
    }
    c->_peripheral.state=2;
    EmitNotifies(c,s,peerBatch);
    CHECK([PBOpticalPhaseForTesting(c) isEqual:@"smp-pending"]);
    agent=[c->_pairingManager->_centralManager sharedPairingAgent];ownedHandler=agent.delegate;
    CHECK(agent.pairCalls==1 && agent.pairedPeer==c->_peripheral && s.invalidations==1);
    OTPeripheral *unrelated=[OTPeripheral new];unrelated.identifier=[NSUUID UUID];unrelated.state=2;
    [ownedHandler pairingAgent:agent peerDidRequestPairing:unrelated type:5 passkey:nil];
    dispatch_sync(c->_queue,^{});
    CHECK(!agent.responseAccepted && agent.responseData==nil && [PBOpticalPhaseForTesting(c) isEqual:@"smp-pending"]);
    [ownedHandler pairingAgent:agent peerDidCompletePairing:unrelated];dispatch_sync(c->_queue,^{});
    CHECK([PBOpticalPhaseForTesting(c) isEqual:@"smp-pending"]);
    [ownedHandler pairingAgent:agent peerDidRequestPairing:c->_peripheral type:5 passkey:@"PRIVATE_PASSKEY_SENTINEL"];
    dispatch_sync(c->_queue,^{});
    CHECK(agent.responseAccepted && agent.responseType==5 && agent.responsePeer==c->_peripheral);
    CHECK([agent.responseData[@"kCBMsgArgPairingData"] isEqual:other.entries[0][@"data"]]);
    c->_peripheral.pairingState=1;c->_peripheral.isLinkEncrypted=YES;
    OTCentral *asyncCentral=c->_pairingManager->_centralManager;
    NSUInteger beforeSync=asyncCentral.syncReceipts;
    asyncCentral.duplicateReceipt=YES;
    [ownedHandler pairingAgent:agent peerDidCompletePairing:c->_peripheral];DrainQueue(c);
    CHECK([PBOpticalPhaseForTesting(c) isEqual:@"handed-off"] && NativeRegistrations==1);
    CHECK(asyncCentral.asyncReceipts==1 && asyncCentral.syncReceipts==beforeSync);
    CHECK(PBOpticalCachedBondForTesting(c,-1)==1);
    CHECK(PBOpticalCachedBondForTesting(c,4)==-1);
    CHECK(PBOpticalOperationalSelectionForTesting(c)); // optical secret has already been erased
    NSMutableDictionary *operationalRegistry=c->_pairingManager->_pairingCandidates;
    [operationalRegistry removeObjectForKey:c->_candidateInfo.uuid];CHECK(!PBOpticalOperationalSelectionForTesting(c));
    operationalRegistry[c->_candidateInfo.uuid]=c;CHECK(PBOpticalOperationalSelectionForTesting(c));
    c->_pairingManager->_pairingCandidates=[operationalRegistry mutableCopy];CHECK(!PBOpticalOperationalSelectionForTesting(c));
    c->_pairingManager->_pairingCandidates=operationalRegistry;
    operationalRegistry[c->_candidateInfo.uuid]=[NSObject new];CHECK(!PBOpticalOperationalSelectionForTesting(c));
    operationalRegistry[c->_candidateInfo.uuid]=c;CHECK(PBOpticalOperationalSelectionForTesting(c));
    PBOpticalExpireForTesting(c);CHECK([PBOpticalPhaseForTesting(c) isEqual:@"handed-off"]);
    CHECK(c->_peripheral.pairingState==1 && agent.delegate==nil); // never unpair an existing/new bond automatically
    for (NSUInteger mode=0;mode<6;mode++) {
        c=Candidate();CHECK(Arm(c));s=Create(c);EmitState(c,s,2,nil);
        dispatch_sync(c->_queue,^{});c->_peripheral.state=2;
        if (mode==0) c->_peripheral.pairingState=1; // ownership changed before SMP start
        EmitNotifies(c,s,peerBatch);agent=[c->_pairingManager->_centralManager sharedPairingAgent];ownedHandler=agent.delegate;
        if (mode==0) { CHECK(agent.pairCalls==0 && c->_peripheral.pairingState==1); }
        if (mode==1) {
            [ownedHandler pairingAgent:agent peerDidRequestPairing:c->_peripheral type:0 passkey:nil];
            dispatch_sync(c->_queue,^{});CHECK(!agent.responseAccepted && agent.responseData==nil);
        }
        if (mode==2) {
            // A completion without our type-5 OOB response cannot certify SMP.
            c->_peripheral.pairingState=1;c->_peripheral.isLinkEncrypted=YES;
            [ownedHandler pairingAgent:agent peerDidCompletePairing:c->_peripheral];DrainQueue(c);
        }
        if (mode==3) {
            [ownedHandler pairingAgent:agent peerDidFailToCompletePairing:c->_peripheral
                error:[NSError errorWithDomain:@"NativeSMP" code:42 userInfo:@{NSLocalizedDescriptionKey:@"PRIVATE_PASSKEY_SENTINEL"}]];
            dispatch_sync(c->_queue,^{});
        }
        if (mode==4) {
            [ownedHandler pairingAgent:agent peerDidRequestPairing:c->_peripheral type:5 passkey:nil];dispatch_sync(c->_queue,^{});
            c->_peripheral.pairingState=1;
            [ownedHandler pairingAgent:agent peerDidCompletePairing:c->_peripheral];DrainQueue(c);
            CHECK([PBOpticalPhaseForTesting(c) isEqual:@"smp-pending"]); // native callback without encryption is insufficient
            PBOpticalExpireForTesting(c);
        }
        if (mode==5) {
            c->_pairingTarget=[OTTarget new]; // Watch.app replaced/aborted the authenticated target
            [ownedHandler pairingAgent:agent peerDidRequestPairing:c->_peripheral type:5 passkey:nil];dispatch_sync(c->_queue,^{});
            CHECK(agent.responses==0);PBOpticalExpireForTesting(c);
        }
        CHECK([PBOpticalPhaseForTesting(c) isEqual:@"failed"] && agent.delegate==nil);
    }
    // A retained encrypted bond does not certify this optical attempt's SMP.
    // The cached CBPeripheral getter can still be false, as on the real phone.
    c=Candidate();c->_peripheral.pairingState=1;CHECK(Arm(c));s=Create(c);EmitState(c,s,2,nil);
    dispatch_sync(c->_queue,^{});c->_peripheral.state=2;c->_pairingManager->_centralManager.daemonEncrypted=YES;
    EmitNotifies(c,s,peerBatch);agent=[c->_pairingManager->_centralManager sharedPairingAgent];
    CHECK([PBOpticalPhaseForTesting(c) isEqual:@"smp-pending"] && NativeRegistrations==1);
    CHECK(agent.pairCalls==1 && agent.delegate!=nil && !c->_peripheral.isLinkEncrypted);
    ownedHandler=agent.delegate;
    [ownedHandler pairingAgent:agent peerDidRequestPairing:c->_peripheral type:5 passkey:nil];dispatch_sync(c->_queue,^{});
    CHECK(agent.responseAccepted && agent.responseType==5);
    [ownedHandler pairingAgent:agent peerDidCompletePairing:c->_peripheral];DrainQueue(c);
    CHECK([PBOpticalPhaseForTesting(c) isEqual:@"handed-off"] && NativeRegistrations==2);
    CHECK(agent.delegate==nil && c->_peripheral.pairingState==1);
    // An immediate completion for the old bond is not evidence of a fresh
    // authenticated OOB exchange; neither keys nor registration may be certified.
    c=Candidate();c->_peripheral.pairingState=1;CHECK(Arm(c));s=Create(c);EmitState(c,s,2,nil);
    dispatch_sync(c->_queue,^{});c->_peripheral.state=2;c->_pairingManager->_centralManager.daemonEncrypted=YES;
    EmitNotifies(c,s,peerBatch);agent=[c->_pairingManager->_centralManager sharedPairingAgent];ownedHandler=agent.delegate;
    CHECK(agent.pairCalls==1 && NativeRegistrations==2);
    [ownedHandler pairingAgent:agent peerDidCompletePairing:c->_peripheral];DrainQueue(c);
    CHECK([PBOpticalPhaseForTesting(c) isEqual:@"failed"] && NativeRegistrations==2 && c->_peripheral.pairingState==1);
    // Malformed/duplicate/foreign/non-LE receipts cannot authorize requesting
    // a replacement bond for an already paired peer.
    for (NSUInteger mode=0;mode<4;mode++) {
        c=Candidate();c->_peripheral.pairingState=1;CHECK(Arm(c));s=Create(c);EmitState(c,s,2,nil);
        dispatch_sync(c->_queue,^{});c->_peripheral.state=2;
        NSMutableDictionary *row=[@{@"kCBMsgArgDeviceUUID":c->_peripheral.identifier,@"kCBMsgArgPairingState":@1,
            @"kCBMsgArgIsLinkEncrypted":@YES,@"kCBMsgArgConnectionTransport":@2} mutableCopy];
        id receipt=@{@"kCBMsgArgDevices":@[row]};
        if (mode==0) receipt=NSNull.null;
        if (mode==1) receipt=@{@"kCBMsgArgDevices":@[row,row]};
        if (mode==2) row[@"kCBMsgArgConnectionTransport"]=@1;
        if (mode==3) row[@"kCBMsgArgDeviceUUID"]=NSUUID.UUID;
        c->_pairingManager->_centralManager.receiptOverride=receipt;
        EmitNotifies(c,s,peerBatch);agent=[c->_pairingManager->_centralManager sharedPairingAgent];
        CHECK(agent.pairCalls==0 && NativeRegistrations==2 && c->_peripheral.pairingState==1);
        CHECK([PBOpticalPhaseForTesting(c) isEqual:@"failed"]);
    }
    // The post-handoff pairing-client reader stays strict even when the
    // ordinary normal central is permitted to omit PairingState.
    c=Candidate();OTCentral *proofCentral=c->_pairingManager->_centralManager;
    NSMutableDictionary *proofRow=[@{@"kCBMsgArgDeviceUUID":c->_peripheral.identifier,@"kCBMsgArgPairingState":@1,
        @"kCBMsgArgIsLinkEncrypted":@YES,@"kCBMsgArgConnectionTransport":@2} mutableCopy];
    proofCentral.receiptOverride=@{@"kCBMsgArgDevices":@[proofRow]};
    CHECK(PBOpticalBondReceiptForTesting(proofCentral,c->_peripheral.identifier)==1);
    [proofRow removeObjectForKey:@"kCBMsgArgPairingState"];
    CHECK(PBOpticalBondReceiptForTesting(proofCentral,c->_peripheral.identifier)==-1);
    proofRow[@"kCBMsgArgPairingState"]=@0;CHECK(PBOpticalBondReceiptForTesting(proofCentral,c->_peripheral.identifier)!=1);
    proofRow[@"kCBMsgArgPairingState"]=@1;proofRow[@"kCBMsgArgIsLinkEncrypted"]=@NO;
    CHECK(PBOpticalBondReceiptForTesting(proofCentral,c->_peripheral.identifier)!=1);
    proofRow[@"kCBMsgArgIsLinkEncrypted"]=@YES;proofRow[@"kCBMsgArgDeviceUUID"]=NSUUID.UUID;
    CHECK(PBOpticalBondReceiptForTesting(proofCentral,c->_peripheral.identifier)!=1);
    proofRow[@"kCBMsgArgDeviceUUID"]=c->_peripheral.identifier;
    proofCentral.receiptOverride=@{@"kCBMsgArgDevices":@[proofRow,proofRow]};
    CHECK(PBOpticalBondReceiptForTesting(proofCentral,c->_peripheral.identifier)==-1);
    // Reproduce 0.5.6-4: native selection can legitimately be inactive after
    // discovery stops. Preserve that flag; prove ownership through the actual
    // manager registry instead, through connect/retry and the PSK constructor.
    for (NSUInteger flag=0;flag<2;flag++) {
        c=Candidate();c->_active=flag;CHECK(Arm(c));CHECK(c->_active==flag);
        c->_active=!flag;c->_peripheral.state=2;
        OTCentral *central=c->_pairingManager->_centralManager;
        dispatch_sync(c->_queue,^{PBOpticalReconnectForTesting(c);});
        CHECK(central.forcedCancels==1 && central.connections==2 && c->_active==!flag);
        s=Create(c);CHECK([PBOpticalPhaseForTesting(c) isEqual:@"authenticating"] && c->_active==!flag);
        PBOpticalExpireForTesting(c);
    }
    for (NSUInteger mode=0;mode<4;mode++) {
        c=Candidate();c->_active=NO;
        if(mode==0)c->_pairingManager->_pairingCandidates=@{};
        if(mode==1)c->_pairingManager->_pairingCandidates=@{c->_candidateInfo.uuid:[NSObject new]};
        if(mode==2)c->_pairingManager->_pairingCandidates=@{NSUUID.UUID:c};
        if(mode==3)c->_pairingManager->_pairingCandidates=@"not a registry";
        CHECK(!Arm(c));CHECK(c->_pairingManager->_centralManager.connections==0);
    }
    c=Candidate();__block BOOL accepted=NO;
    dispatch_sync(c->_queue,^{
        accepted=PBOpticalCaptureForTesting(c,c->_pairingTarget.authData);
        [c->_pairingManager->_pairingCandidates removeObjectForKey:c->_candidateInfo.uuid];
    });
    dispatch_sync(c->_queue,^{});
    CHECK(accepted && c->_pairingManager->_centralManager.connections==0);
    CHECK([PBOpticalPhaseForTesting(c) isEqual:@"failed"] && c->_pairingManager->_centralManager.cancels==0);
    c=Candidate();CHECK(Arm(c));[c->_pairingManager->_pairingCandidates removeObjectForKey:c->_candidateInfo.uuid];
    OTConfig *staleConfig=[OTConfig new];staleConfig.localIdentifier=[OTNull new];
    CHECK(!PBOpticalCopyConfiguration(c,staleConfig));CHECK([PBOpticalPhaseForTesting(c) isEqual:@"failed"]);
    CHECK(c->_pairingManager->_centralManager.cancels==0);
    // Reproduce 0.5.4: connect succeeds, but no pairing-pipe callback follows.
    c=Candidate();CHECK(Arm(c));c->_peripheral.state=2;
    OTCentral *retryCentral=c->_pairingManager->_centralManager;
    CHECK(c->_derivedPSKForPairing!=nil && [c->_derivedPSKForPairing isEqual:c->_pairingTarget.authData]);
    dispatch_sync(c->_queue,^{PBOpticalReconnectForTesting(c);});
    CHECK(retryCentral.forcedCancels==1 && retryCentral.connections==2);
    CHECK([PBOpticalPhaseForTesting(c) isEqual:@"armed"]);
    c->_peripheral.state=2;dispatch_sync(c->_queue,^{PBOpticalReconnectForTesting(c);});
    CHECK(retryCentral.forcedCancels==1 && retryCentral.connections==2);
    s=Create(c);CHECK([PBOpticalPhaseForTesting(c) isEqual:@"authenticating"]);
    PBOpticalExpireForTesting(c);
    // No receipt from our discovery hook is necessary. The detached camera
    // snapshot must still own the same graph, queue and native derived key.
    for (NSUInteger mode=0;mode<24;mode++) {
        c=Candidate();CHECK(Arm(c));c->_peripheral.state=2;
        retryCentral=c->_pairingManager->_centralManager;
        if(mode==0)c->_pairingManager->_pairingCandidates=[NSMutableDictionary new];
        if(mode==1)c->_pairingTarget=[OTTarget new];
        if(mode==2)c->_peripheral=[OTPeripheral new];
        if(mode==3)c->_pairingManager->_centralManager=[OTCentral new];
        if(mode==4)c->_candidateInfo=[OTInfo new];
        if(mode==5)c->_pairingTarget.authData=Bytes(32,0x99);
        if(mode==6)c->_pipe=[NSObject new];
        if(mode==7)c->_ikeSessionControl=[NSObject new];
        if(mode==8)PBOpticalExpireForTesting(c);
        if(mode==9)c->_derivedPSKForPairing=nil;
        if(mode==10)c->_derivedPSKForPairing=Bytes(32,0x99);
        if(mode==11)c->_derivedPSKForPairing=Bytes(32,0xa6); // same bytes, different owner
        if(mode==12)c->_pairingManager->_pairingTarget=[OTTarget new];
        if(mode==13)c->_queue=dispatch_queue_create("replacement.candidate",DISPATCH_QUEUE_SERIAL);
        if(mode==14)c->_ikePacketReceiver=[NSObject new];
        if(mode==15)c->_pipeInputSource=[NSObject new];
        if(mode==16)c->_ikeListener=[NSObject new];
        if(mode==17)c->_ikeSessionControlConnected=YES;
        if(mode==18)c->_ikeSessionPairingConnected=YES;
        if(mode==19)[c->_pairingManager->_pairingCandidates removeObjectForKey:c->_candidateInfo.uuid];
        if(mode==20)[c->_pairingManager->_pairingCandidates setObject:[NSObject new] forKey:c->_candidateInfo.uuid];
        if(mode==21)c->_candidateInfo.uuid=NSUUID.UUID;
        if(mode==22)c->_pairingManager->_pairingCandidates=[c->_pairingManager->_pairingCandidates mutableCopy];
        if(mode==23)c->_pairingManager->_pairingCandidates=NSNull.null;
        dispatch_sync(c->_queue,^{PBOpticalReconnectForTesting(c);});
        CHECK(retryCentral.forcedCancels==0 && retryCentral.connections==1);
        PBOpticalExpireForTesting(c);
    }
    // A forced disconnect may finish asynchronously, after the selected
    // candidate has stopped owning the work. Do not reconnect that new owner.
    for (NSUInteger mode=0;mode<9;mode++) {
        c=Candidate();CHECK(Arm(c));c->_peripheral.state=2;
        retryCentral=c->_pairingManager->_centralManager;retryCentral.forceStalls=YES;
        dispatch_sync(c->_queue,^{PBOpticalReconnectForTesting(c);});
        CHECK(retryCentral.forcedCancels==1 && retryCentral.connections==1);
        c->_peripheral.state=0;
        if(mode==0)c->_pairingManager->_pairingCandidates=[NSMutableDictionary new];
        if(mode==1)c->_derivedPSKForPairing=Bytes(32,0xa6);
        if(mode==2)c->_ikeSessionControl=[NSObject new];
        if(mode==3)c->_pairingManager->_pairingTarget=[OTTarget new];
        if(mode==4)c->_pairingTarget.authData=Bytes(32,0x99);
        if(mode==5)[c->_pairingManager->_pairingCandidates removeObjectForKey:c->_candidateInfo.uuid];
        if(mode==6)[c->_pairingManager->_pairingCandidates setObject:[NSObject new] forKey:c->_candidateInfo.uuid];
        if(mode==7)c->_candidateInfo.uuid=NSUUID.UUID;
        if(mode==8)c->_pairingManager->_pairingCandidates=[c->_pairingManager->_pairingCandidates mutableCopy];
        dispatch_sync(c->_queue,^{PBOpticalPollReconnectForTesting(c);});
        CHECK(retryCentral.connections==1 && retryCentral.forcedCancels==1);
        PBOpticalExpireForTesting(c);
        CHECK(retryCentral.cancels==0); // neither the poll nor the old deadline cancels a new owner
    }
    c=Candidate();CHECK(Arm(c));c->_peripheral.state=2;
    retryCentral=c->_pairingManager->_centralManager;retryCentral.forceStalls=YES;
    dispatch_sync(c->_queue,^{PBOpticalReconnectForTesting(c);});
    dispatch_group_t retryWait=dispatch_group_create();dispatch_group_enter(retryWait);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,2500*NSEC_PER_MSEC),c->_queue,^{dispatch_group_leave(retryWait);});
    CHECK(dispatch_group_wait(retryWait,dispatch_time(DISPATCH_TIME_NOW,4*NSEC_PER_SEC))==0);
    CHECK(retryCentral.forcedCancels==1 && retryCentral.connections==1 && [PBOpticalPhaseForTesting(c) isEqual:@"failed"]);
    NSString *logs=[Messages componentsJoinedByString:@"\n"];
    CHECK([logs containsString:@"Optical PSK AUTH verified by native IKE"]);
    CHECK([logs containsString:@"Optical private-notify exchange verified"]);
    CHECK([logs containsString:@"Optical native registration material preserved:"]);
    CHECK([logs containsString:@"detached-start snapshot verified; camera-derived key retained"]);
    CHECK([logs containsString:@"native manager registry verified; discoveryActive=0 (preserved)"]);
    CHECK(![logs containsString:key.description]);
    CHECK(![logs containsString:@"PRIVATE_PASSKEY_SENTINEL"]);
    // A missing daemon reply must leave the native queue and deadline live.
    // API refusal, daemon errors and malformed replies cannot authorize handoff;
    // late/duplicate replies and replaced camera ownership cannot revive it.
    PBOpticalBondTimeoutForTesting(0.03);
    for(NSUInteger mode=0;mode<5;mode++){
        c=Candidate();CHECK(Arm(c));s=Create(c);EmitState(c,s,2,nil);
        dispatch_sync(c->_queue,^{});c->_peripheral.state=2;
        EmitNotifies(c,s,peerBatch);agent=[c->_pairingManager->_centralManager sharedPairingAgent];ownedHandler=agent.delegate;
        [ownedHandler pairingAgent:agent peerDidRequestPairing:c->_peripheral type:5 passkey:nil];DrainQueue(c);
        c->_peripheral.pairingState=1;c->_peripheral.isLinkEncrypted=YES;
        OTCentral *central=c->_pairingManager->_centralManager;
        central.holdReceipt=(mode==0 || mode==4);central.rejectReceipt=(mode==1);central.receiptError=(mode==2);
        if(mode==3)central.receiptOverride=NSNull.null;
        NSUInteger registrations=NativeRegistrations,syncBefore=central.syncReceipts;
        [ownedHandler pairingAgent:agent peerDidCompletePairing:c->_peripheral];DrainQueue(c);
        CHECK(central.asyncReceipts==1 && central.syncReceipts==syncBefore);
        if(mode==0){
            CHECK([PBOpticalPhaseForTesting(c) isEqual:@"smp-pending"]);
            dispatch_semaphore_t live=dispatch_semaphore_create(0);
            dispatch_async(c->_queue,^{dispatch_semaphore_signal(live);});
            CHECK(dispatch_semaphore_wait(live,dispatch_time(DISPATCH_TIME_NOW,NSEC_PER_SEC))==0);
            [NSThread sleepForTimeInterval:0.06];DrainQueue(c);
        }
        if(mode==4){
            c->_pairingTarget=[OTTarget new];
            central.heldReceipt([central receipt],nil);DrainQueue(c);
            CHECK([PBOpticalPhaseForTesting(c) isEqual:@"smp-pending"]);
            PBOpticalExpireForTesting(c);
        }
        CHECK([PBOpticalPhaseForTesting(c) isEqual:@"failed"] && NativeRegistrations==registrations);
        if(central.heldReceipt){central.heldReceipt([central receipt],nil);DrainQueue(c);central.heldReceipt=nil;}
        CHECK([PBOpticalPhaseForTesting(c) isEqual:@"failed"] && NativeRegistrations==registrations);
    }
    PBOpticalBondTimeoutForTesting(2.0);
    // The watchdog must remain alive while the native queue is blocked, keep
    // only one ping pending, resume sampling after release and stop on budget.
    c=Candidate();CHECK(Arm(c));
    id pulse=PBOpticalStartPulseForTesting(c,0.01,30);
    NSDate *until=[NSDate dateWithTimeIntervalSinceNow:2];
    while([PBOpticalPulseSnapshotForTesting(pulse)[@"acks"] unsignedIntegerValue]==0 && until.timeIntervalSinceNow>0)[NSThread sleepForTimeInterval:0.002];
    CHECK([PBOpticalPulseSnapshotForTesting(pulse)[@"acks"] unsignedIntegerValue]>0);
    dispatch_semaphore_t entered=dispatch_semaphore_create(0),release=dispatch_semaphore_create(0);
    dispatch_async(c->_queue,^{dispatch_semaphore_signal(entered);dispatch_semaphore_wait(release,DISPATCH_TIME_FOREVER);});
    CHECK(dispatch_semaphore_wait(entered,dispatch_time(DISPATCH_TIME_NOW,NSEC_PER_SEC))==0);
    NSDictionary *beforePulse=PBOpticalPulseSnapshotForTesting(pulse);
    NSUInteger ackBefore=[beforePulse[@"acks"] unsignedIntegerValue],tickBefore=[beforePulse[@"ticks"] unsignedIntegerValue];
    until=[NSDate dateWithTimeIntervalSinceNow:2];
    while([PBOpticalPulseSnapshotForTesting(pulse)[@"ticks"] unsignedIntegerValue]<tickBefore+3 && until.timeIntervalSinceNow>0)[NSThread sleepForTimeInterval:0.002];
    NSDictionary *blocked=PBOpticalPulseSnapshotForTesting(pulse);
    CHECK([blocked[@"ticks"] unsignedIntegerValue]>=tickBefore+3 && [blocked[@"acks"] unsignedIntegerValue]==ackBefore);
    CHECK([blocked[@"queued"] unsignedIntegerValue]==1 && [blocked[@"age"] unsignedIntegerValue]>=10);
    dispatch_semaphore_signal(release);DrainQueue(c);
    CHECK([PBOpticalPulseSnapshotForTesting(pulse)[@"acks"] unsignedIntegerValue]>ackBefore);
    until=[NSDate dateWithTimeIntervalSinceNow:2];
    while([PBOpticalPulseSnapshotForTesting(pulse)[@"ticks"] unsignedIntegerValue]<30 && until.timeIntervalSinceNow>0)[NSThread sleepForTimeInterval:0.002];
    [NSThread sleepForTimeInterval:0.04];
    CHECK([PBOpticalPulseSnapshotForTesting(pulse)[@"ticks"] unsignedIntegerValue]==30);
    CHECK(c->_pairingManager->_centralManager.forcedCancels==0 && NativeRegistrations==2);
    PBOpticalExpireForTesting(c);
    printf("PASS: %lu optical binding, native configuration, callback isolation and lifecycle checks\n",(unsigned long)Checks);
} return 0; }
