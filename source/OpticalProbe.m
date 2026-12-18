#import "OpticalProbe.h"
#import "OpticalPSK.h"
#import "OpticalMaterial.h"
#import "NativeKeys.h"
#import "NormalRecovery.h"
#import "ModernNormal.h"
#import "Guard.h"
#import "HookProvider.h"
#import <objc/runtime.h>
#include <CommonCrypto/CommonDigest.h>
#include <string.h>
#include <stdbool.h>
#include <math.h>
#include <stdio.h>
#include <stdatomic.h>
#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#endif

extern void PBLog(NSString *message);
static void Wipe(void *memory, size_t length) {
    volatile uint8_t *p = memory;
    while (length--) *p++ = 0;
}

@protocol PBOpticalPairingAgentAPI <NSObject>
- (id)delegate;
- (void)setDelegate:(id)delegate;
- (void)respondToPairingRequest:(id)peer type:(NSInteger)type accept:(BOOL)accept data:(id)data;
- (void)pairPeer:(id)peer useMITM:(BOOL)mitm;
- (void)setOOBPairingEnabled:(BOOL)enabled forPeer:(id)peer;
- (NSData *)retrieveOOBDataForPeer:(id)peer;
@end
@interface NSObject (PBOpticalNativeAPI)
- (id)watchSetupData;
- (id)uuid;
- (id)cbUUID;
- (id)identifier;
- (id)metadata;
- (id)candidate;
- (NSUInteger)authMethod;
- (id)authData;
- (NSInteger)state;
- (NSInteger)pairingState;
- (BOOL)isLinkEncrypted;
- (void)connectPeripheral:(id)peripheral options:(id)options;
- (void)cancelPeripheralConnection:(id)peripheral;
- (void)cancelPeripheralConnection:(id)peripheral force:(BOOL)force;
- (id)sharedPairingAgent;
- (id)sendSyncMsg:(uint16_t)message args:(id)args;
- (BOOL)sendMsg:(uint16_t)message args:(id)args withReply:(void (^)(id,NSError *))reply;
- (void)pairingAgent:(id)agent peerDidRequestPairing:(id)peer type:(NSInteger)type passkey:(id)passkey;
- (id)localIdentifier;
- (void)setAuthenticationProtocol:(id)protocol;
- (void)setRemoteAuthentication:(id)protocol;
- (void)setRemoteIdentifier:(id)identifier;
- (void)setSharedSecret:(id)secret;
- (void)setSharedSecretReference:(id)reference;
- (id)initWithMethod:(NSUInteger)method;
- (NSUInteger)method;
- (id)initWithKeyIDString:(NSString *)string;
- (void)setStateUpdateBlock:(void (^)(NSUInteger, NSError *))block;
- (void)setPrivateNotifyStatusEvent:(void (^)(NSArray *))block;
- (uint16_t)notifyStatus;
- (id)notifyData;
- (id)initWithNotifyStatus:(uint16_t)type notifyData:(NSData *)data;
- (void)sendPrivateNotifies:(NSArray *)notifies maxRetries:(uint32_t)retries
    retryIntervalInMilliseconds:(NSUInteger)interval callbackQueue:(dispatch_queue_t)queue callback:(void (^)(BOOL))callback;
- (void)invalidate;
@end

typedef NS_ENUM(NSUInteger, PBOpticalPhase) {
    PBOpticalArmed, PBOpticalConstructing, PBOpticalAuthenticating,
    PBOpticalVerified, PBOpticalSMPPending, PBOpticalSMPVerified, PBOpticalHandedOff, PBOpticalStopped, PBOpticalFailed
};
static NSString *PhaseName(PBOpticalPhase p);
static char OOBKey;
// Supplying this real request callback makes CoreBluetooth register programmatic
// pairing. Only an authenticated selected peer's OOB type-5 request is accepted,
// after the entire key exchange; other request types never fall back to JustWorks.
@interface PBOpticalPairingDelegate : NSObject
@property(nonatomic,copy) void (^requested)(id, id, NSInteger);
@property(nonatomic,copy) void (^completed)(id, id, NSError *);
@end
@implementation PBOpticalPairingDelegate
- (void)pairingAgent:(id)agent peerDidRequestPairing:(id)peer type:(NSInteger)type passkey:(id)passkey {
    (void)passkey; // Never log or retain passkeys.
    if (_requested) _requested(agent,peer,type);
}
- (void)pairingAgent:(id)agent peerDidCompletePairing:(id)peer {
    if (_completed) _completed(agent,peer,nil);
}
- (void)pairingAgent:(id)agent peerDidFailToCompletePairing:(id)peer error:(NSError *)error {
    if (_completed) _completed(agent,peer,error ?: [NSError errorWithDomain:@"PairingFraming.NativeSMP" code:-1 userInfo:nil]);
}
@end
// Independent observer reads only atomic samples. Native objects are inspected
// exclusively by a queued ping; at most one ping may be pending at a time.
@interface PBOpticalPulse : NSObject {
@public
    atomic_uint ticks,acks,queued,step,polls,phase,pending,slots;
    atomic_int peer,sa;
    atomic_uint_fast64_t ackMS,stepMS;
}
@end
@implementation PBOpticalPulse
- (instancetype)init {
    if((self=[super init])){
        atomic_init(&ticks,0);atomic_init(&acks,0);atomic_init(&queued,0);
        atomic_init(&step,0);atomic_init(&polls,0);atomic_init(&phase,0);
        atomic_init(&pending,0);atomic_init(&slots,0);atomic_init(&peer,-1);atomic_init(&sa,-1);
        atomic_init(&ackMS,0);atomic_init(&stepMS,0);
    }return self;
}
@end
@interface PBOpticalAttempt : NSObject
@property(nonatomic, weak) id candidate;
@property(nonatomic, weak) id selectedTarget;
@property(nonatomic, weak) id selectedInfo;
@property(nonatomic, weak) id selectedManager;
@property(nonatomic, weak) id selectedCentral;
@property(nonatomic, weak) id selectedPeripheral;
@property(nonatomic, weak) id selectedManagerTarget;
@property(nonatomic, weak) id selectedDerived;
@property(nonatomic, weak) id selectedRegistry;
@property(nonatomic) NSUUID *selectedCandidateUUID;
@property(nonatomic, weak) id session;
@property(nonatomic) dispatch_queue_t queue;
@property(nonatomic) NSMutableData *secret;
@property(nonatomic) NSMutableDictionary<NSNumber *, NSData *> *notifies;
@property(nonatomic) PBOpticalPhase phase;
@property(nonatomic) PBOpticalMaterial *material;
@property(nonatomic) BOOL localAcknowledged;
@property(nonatomic) BOOL peerComplete;
@property(nonatomic) BOOL checkpointReported;
@property(nonatomic) id<PBOpticalPairingAgentAPI> oobAgent;
@property(nonatomic) id oobPeer;
@property(nonatomic) NSObject *oobToken;
@property(nonatomic) PBOpticalPairingDelegate *pairingDelegate;
@property(nonatomic) BOOL smpResponded;
@property(nonatomic) BOOL smpNativeCompleted;
@property(nonatomic) PBNativeKeys *nativeKeys;
@property(nonatomic) id operationalProperties;
@property(nonatomic) BOOL importing;
@property(nonatomic) BOOL reconnectRequested;
@property(nonatomic) BOOL reconnectPending;
@property(nonatomic) BOOL detachedTransportCaptured;
@property(nonatomic) NSInteger bondReceipt;
@property(nonatomic) NSTimeInterval bondReceiptTime;
@property(nonatomic) NSTimeInterval bondMonitorDeadline;
@property(nonatomic) PBOpticalPulse *pulse;
- (void)clearOOB;
@end
@implementation PBOpticalAttempt
- (void)clearOOB {
    // The token has no back-reference to this attempt, so early destruction
    // of the candidate/session also releases and cleans up the temporary mode.
    if (_oobToken && objc_getAssociatedObject(_oobPeer,&OOBKey)==_oobToken) {
        [_oobAgent setOOBPairingEnabled:NO forPeer:_oobPeer];
        objc_setAssociatedObject(_oobPeer,&OOBKey,nil,OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        PBLog(@"Optical local OOB: probe-owned peer enable cleared");
    }
    if (_pairingDelegate && [_oobAgent delegate]==_pairingDelegate) {
        [_oobAgent setDelegate:nil];
        PBLog(@"Optical pairing agent: probe-owned request handler removed");
    }
    _pairingDelegate=nil;
    _oobAgent=nil; _oobPeer=nil; _oobToken=nil;
}
- (void)dealloc {
    if (_phase!=PBOpticalFailed && _phase!=PBOpticalStopped && _phase!=PBOpticalHandedOff)
        PBLog([NSString stringWithFormat:@"Optical lifecycle: attempt released before handoff (previous=%@); temporary material erased",PhaseName(_phase)]);
    [self clearOOB];
    // Erase our copy. NetworkExtension owns and cleans up its separate copy.
    if (_secret.length) Wipe(_secret.mutableBytes, _secret.length);
    for (NSData *data in _notifies.allValues)
        if ([data isKindOfClass:NSMutableData.class]) Wipe(((NSMutableData *)data).mutableBytes, data.length);
}
@end

static PBOpticalClasses C;
static Ivar Info, Target, Device, Manager, Queue, Peripheral, ControlSession, PairingSession, Pipe, Derived;
static Ivar ManagerCentral, ManagerTarget, ManagerCandidates, ManagerMappings, Active, ControlConnected, PairingConnected, Receiver, InputSource, Listener;
static char AttemptKey, SessionKey;
static char AdvertisementKey;
static const uint8_t OpticalProfile[]={0x68,0x30,0xe0,0x00,0xd0,0x30,0x00};
@interface PBObservedAdvertisement : NSObject
@property(nonatomic,weak) id manager,registry;
@property(nonatomic,strong) NSUUID *candidateUUID,*bluetoothUUID;
@property(nonatomic,strong) NSData *data;
@property(nonatomic) NSTimeInterval time;
@end
@implementation PBObservedAdvertisement @end
// Pinned native deviceFound block: 32-byte block header, one weak manager.
typedef struct {void *isa;int flags,reserved;void *invoke,*descriptor;__weak id manager;} PBFoundBlock;
_Static_assert(offsetof(PBFoundBlock,manager)==32 && sizeof(PBFoundBlock)==40,"native found block layout");
static void (*OriginalFound)(id,id);
static void (*OriginalStateSetter)(id, SEL, id);
static void (*OriginalNotifySetter)(id, SEL, id);
static BOOL (*OriginalRegister)(id, NSData *, id);
static PBHookProvider Provider;

static NSUUID *DeviceUUID(id device) {
    id value=[device identifier];
    return [value isKindOfClass:NSString.class] ? [[NSUUID alloc] initWithUUIDString:value] : nil;
}
static void RememberAdvertisement(id manager,id device,NSTimeInterval now) {
    if(object_getClass(manager)!=C.manager || ![device isKindOfClass:C.device] || !isfinite(now))return;
    NSUUID *bt=DeviceUUID(device);if(!bt)return;
    id mappings=object_getIvar(manager,ManagerMappings),registry=object_getIvar(manager,ManagerCandidates);
    if(![mappings isKindOfClass:NSDictionary.class] || ![registry isKindOfClass:NSDictionary.class])return;
    id uuid=mappings[bt];id c=[uuid isKindOfClass:NSUUID.class] ? registry[uuid] : nil;
    if(object_getClass(c)!=C.candidate || object_getIvar(c,Manager)!=manager)return;
    // A newer unsupported/mismatching observation invalidates the old receipt.
    objc_setAssociatedObject(c,&AdvertisementKey,nil,OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    id info=object_getIvar(c,Info);NSData *ad=[device watchSetupData];
    if(object_getClass(info)!=C.info || ![[info uuid] isEqual:uuid] || ![[info cbUUID] isEqual:bt] ||
        ![ad isKindOfClass:NSData.class] || ad.length!=12)return;
    const uint8_t *p=ad.bytes;
    if((p[0]&0xe0)!=0x20 || memcmp(p+5,OpticalProfile,7) ||
        ![[info identifier] isEqual:[ad subdataWithRange:NSMakeRange(1,4)]] ||
        ![[info metadata] isEqual:[ad subdataWithRange:NSMakeRange(5,7)]])return;
    PBObservedAdvertisement *receipt=[PBObservedAdvertisement new];
    receipt.manager=manager;receipt.registry=registry;receipt.candidateUUID=uuid;receipt.bluetoothUUID=bt;
    receipt.data=[ad copy];receipt.time=now;
    objc_setAssociatedObject(c,&AdvertisementKey,receipt,OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}
static void Found(id block,id device) {
    PBFoundBlock *layout=(__bridge void *)block;id manager=layout->manager;
    OriginalFound(block,device);
    RememberAdvertisement(manager,device,NSProcessInfo.processInfo.systemUptime);
}
static NSData *FreshAdvertisement(id c,id manager,id registry,id info,id device) {
    PBObservedAdvertisement *r=objc_getAssociatedObject(c,&AdvertisementKey);
    NSTimeInterval age=NSProcessInfo.processInfo.systemUptime-r.time;
    if(!r || !isfinite(age) || age<0 || age>5 || r.manager!=manager || r.registry!=registry ||
        ![r.candidateUUID isEqual:[info uuid]] || ![r.bluetoothUUID isEqual:[info cbUUID]] ||
        ![DeviceUUID(device) isEqual:r.bluetoothUUID])return nil;
    return r.data;
}

static BOOL OwnsSelection(PBOpticalAttempt *a) {
    id candidate=a.candidate;
    if (!candidate || objc_getAssociatedObject(candidate,&AttemptKey)!=a ||
        object_getIvar(candidate,Target)!=a.selectedTarget || object_getClass(a.selectedTarget)!=C.target ||
        object_getIvar(candidate,Info)!=a.selectedInfo || object_getClass(a.selectedInfo)!=C.info ||
        object_getIvar(candidate,Manager)!=a.selectedManager || object_getClass(a.selectedManager)!=C.manager ||
        object_getIvar(a.selectedManager,ManagerCentral)!=a.selectedCentral ||
        object_getIvar(a.selectedManager,ManagerCandidates)!=a.selectedRegistry ||
        ![a.selectedRegistry isKindOfClass:NSDictionary.class] ||
        ![[a.selectedInfo uuid] isEqual:a.selectedCandidateUUID] ||
        [a.selectedRegistry objectForKey:a.selectedCandidateUUID]!=candidate ||
        object_getIvar(candidate,Peripheral)!=a.selectedPeripheral ||
        ![[a.selectedInfo cbUUID] isEqual:[a.selectedPeripheral identifier]] || a.secret.length!=44) return NO;
    NSData *key=[a.selectedTarget authData];
    if (![key isKindOfClass:NSData.class] || key.length!=32 || [a.selectedTarget authMethod]!=1) return NO;
    NSData *identifier=[a.selectedInfo identifier],*metadata=[a.selectedInfo metadata];
    if(![identifier isKindOfClass:NSData.class] || identifier.length!=4 ||
        ![metadata isKindOfClass:NSData.class] || metadata.length!=7 ||
        memcmp((const uint8_t *)a.secret.bytes+33,identifier.bytes,4) ||
        memcmp((const uint8_t *)a.secret.bytes+37,metadata.bytes,7))return NO;
    const uint8_t *p=key.bytes,*q=a.secret.bytes;uint8_t difference=0;
    for (NSUInteger i=0;i<32;i++) difference|=p[i]^q[i];
    return difference==0;
}

// Handoff has erased our PSK copy. Retain native selection/attempt ownership,
// without pretending that post-handoff key storage is the optical secret buffer.
static BOOL OwnsOperationalSelection(PBOpticalAttempt *a) {
    id c=a.candidate;
    return c && objc_getAssociatedObject(c,&AttemptKey)==a &&
        object_getIvar(c,Target)==a.selectedTarget && object_getIvar(c,Info)==a.selectedInfo &&
        object_getIvar(c,Manager)==a.selectedManager && object_getIvar(c,Peripheral)==a.selectedPeripheral &&
        object_getIvar(a.selectedManager,ManagerCentral)==a.selectedCentral &&
        object_getIvar(a.selectedManager,ManagerTarget)==a.selectedManagerTarget &&
        object_getIvar(a.selectedManager,ManagerCandidates)==a.selectedRegistry &&
        [a.selectedRegistry isKindOfClass:NSDictionary.class] &&
        [a.selectedRegistry objectForKey:a.selectedCandidateUUID]==c &&
        [[a.selectedInfo uuid] isEqual:a.selectedCandidateUUID] &&
        [[a.selectedPeripheral identifier] isEqual:[a.selectedInfo cbUUID]];
}

static BOOL ReadFlag(id object,Ivar field) {
    bool value=false;
    memcpy(&value,(const uint8_t *)(__bridge const void *)object+ivar_getOffset(field),sizeof(value));
    return value;
}
static BOOL DetachedNativeTransport(id candidate) {
    return !object_getIvar(candidate,Pipe) && !object_getIvar(candidate,ControlSession) &&
        !object_getIvar(candidate,PairingSession) && !object_getIvar(candidate,Receiver) &&
        !object_getIvar(candidate,InputSource) && !object_getIvar(candidate,Listener) &&
        !ReadFlag(candidate,ControlConnected) && !ReadFlag(candidate,PairingConnected);
}
static BOOL CameraKeyMatches(id value,NSData *secret) {
    if (![value isKindOfClass:NSData.class] || [value length]!=32 || secret.length!=44) return NO;
    const uint8_t *p=[value bytes],*q=secret.bytes;uint8_t difference=0;
    for (NSUInteger i=0;i<32;i++) difference|=p[i]^q[i];
    return difference==0;
}
static NSString *SelectionRefusal(PBOpticalAttempt *a) {
    if (!a.detachedTransportCaptured || !OwnsSelection(a)) return @"camera selection ownership changed";
    id candidate=a.candidate;
    if (object_getIvar(candidate,Queue)!=a.queue ||
        object_getIvar(a.selectedManager,ManagerTarget)!=a.selectedManagerTarget) return @"native queue or manager target changed";
    id derived=object_getIvar(candidate,Derived);
    if (derived!=a.selectedDerived || !CameraKeyMatches(derived,a.secret)) return @"camera-derived key ownership or value changed";
    return nil;
}
static NSString *ReconnectRefusal(PBOpticalAttempt *a) {
    NSString *refusal=SelectionRefusal(a);
    if (refusal) return refusal;
    return DetachedNativeTransport(a.candidate) ? nil : @"native pipe/session/receiver work is present";
}
static uint64_t PulseNow(void){return (uint64_t)(NSProcessInfo.processInfo.systemUptime*1000);}
static uint64_t PulseAge(uint64_t at){uint64_t now=PulseNow();return now>=at?now-at:0;}
static void PulseStep(PBOpticalAttempt *a,unsigned step){
    PBOpticalPulse *p=a.pulse;if(!p)return;
    atomic_store(&p->phase,(unsigned)a.phase);atomic_store(&p->pending,a.reconnectPending);
    atomic_store(&p->step,step);atomic_store(&p->stepMS,PulseNow());
}
static PBOpticalPulse *StartPulse(PBOpticalAttempt *a,NSTimeInterval interval,unsigned limit){
    if(a.pulse)return a.pulse;
    PBOpticalPulse *p=[PBOpticalPulse new];a.pulse=p;
    atomic_store(&p->ackMS,PulseNow());atomic_store(&p->stepMS,PulseNow());
    dispatch_queue_t queue=a.queue;__weak PBOpticalAttempt *weak=a;
    __block dispatch_source_t timer=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,dispatch_get_global_queue(QOS_CLASS_UTILITY,0));
    dispatch_source_set_timer(timer,dispatch_time(DISPATCH_TIME_NOW,(int64_t)(interval*NSEC_PER_SEC)),(uint64_t)(interval*NSEC_PER_SEC),NSEC_PER_MSEC);
    dispatch_source_set_event_handler(timer,^{
        unsigned tick=atomic_fetch_add(&p->ticks,1)+1;
        if(!atomic_exchange(&p->queued,1))dispatch_async(queue,^{
            PBOpticalAttempt *live=weak;
            atomic_store(&p->phase,live?(unsigned)live.phase:UINT_MAX);
            atomic_store(&p->pending,live?live.reconnectPending:0);
            atomic_store(&p->peer,live?(int)[live.selectedPeripheral state]:-1);
            atomic_store(&p->sa,live.session?(int)[live.session state]:-1);
            unsigned mask=0;id candidate=live.candidate;
            if(candidate){
                if(object_getIvar(candidate,Pipe))mask|=1;
                if(object_getIvar(candidate,ControlSession))mask|=2;
                if(object_getIvar(candidate,PairingSession))mask|=4;
                if(object_getIvar(candidate,Receiver))mask|=8;
                if(object_getIvar(candidate,InputSource))mask|=16;
                if(object_getIvar(candidate,Listener))mask|=32;
            }
            atomic_store(&p->slots,mask);atomic_store(&p->ackMS,PulseNow());
            atomic_fetch_add(&p->acks,1);atomic_store(&p->queued,0);
        });
        if(tick==1 || tick%5==0){
            PBLog([NSString stringWithFormat:@"Optical watchdog: tick=%u queueAckAgeMS=%llu pingPending=%u lastStep=%u stepAgeMS=%llu polls=%u phase=%u cancelPending=%u peerState=%d saState=%d slots=0x%x (cached queue sample)",tick,
                (unsigned long long)PulseAge(atomic_load(&p->ackMS)),atomic_load(&p->queued),atomic_load(&p->step),
                (unsigned long long)PulseAge(atomic_load(&p->stepMS)),atomic_load(&p->polls),atomic_load(&p->phase),atomic_load(&p->pending),
                atomic_load(&p->peer),atomic_load(&p->sa),atomic_load(&p->slots)]);
        }
        if(tick>=limit){dispatch_source_cancel(timer);timer=nil;}
    });
    dispatch_resume(timer);return p;
}

static NSString *APIRefusal(Class cls, SEL selector, const char *type) {
    Method m = class_getInstanceMethod(cls, selector);
    const char *actual = m ? method_getTypeEncoding(m) : "(missing)";
    return m && strcmp(actual,type) == 0 ? nil :
        [NSString stringWithFormat:@"optical API mismatch: %@.%@ actual=%s expected=%s",
            NSStringFromClass(cls),NSStringFromSelector(selector),actual,type];
}
static Ivar Field(Class cls, const char *name, ptrdiff_t offset) {
    Ivar v = class_getInstanceVariable(cls, name);
    return v && ivar_getOffset(v) == offset && ivar_getTypeEncoding(v)[0] == '@' ? v : NULL;
}
static NSString *PhaseName(PBOpticalPhase p) {
    switch (p) {
        case PBOpticalArmed: return @"armed";
        case PBOpticalConstructing: return @"constructing";
        case PBOpticalAuthenticating: return @"authenticating";
        case PBOpticalVerified: return @"verified";
        case PBOpticalSMPPending: return @"smp-pending";
        case PBOpticalSMPVerified: return @"smp-verified";
        case PBOpticalHandedOff: return @"handed-off";
        case PBOpticalStopped: return @"stopped";
        case PBOpticalFailed: return @"failed";
    }
}
static void Stop(PBOpticalAttempt *a, NSString *reason, BOOL failure) {
    if (a.phase == PBOpticalFailed || a.phase == PBOpticalStopped || a.phase==PBOpticalHandedOff) return;
    NSString *previous = PhaseName(a.phase);
    a.phase = failure ? PBOpticalFailed : PBOpticalStopped;
    a.reconnectPending=NO;
    PBLog([NSString stringWithFormat:@"Optical PSK: %@ (previous=%@)", reason, previous]);
    // Undo only this probe's per-peer enable. A newer probe may already own
    // this peripheral; never disable its OOB state or alter global OOB mode.
    [a clearOOB];
    id session = a.session;
    [session invalidate];
    id candidate = a.candidate;
    id current = candidate ? object_getIvar(candidate, ControlSession) : nil;
    if (!SelectionRefusal(a) && (!current || current == session) &&
        !object_getIvar(candidate, PairingSession)) {
        id manager = object_getIvar(candidate, Manager);
        if (object_getClass(manager) == C.manager) {
            id central = object_getIvar(manager, ManagerCentral);
            id peripheral = object_getIvar(candidate, Peripheral);
            if ([central isKindOfClass:C.central] && [peripheral isKindOfClass:C.peripheral] &&
                !objc_getAssociatedObject(peripheral,&OOBKey))
                [central cancelPeripheralConnection:peripheral];
        }
    }
    if (a.secret.length) Wipe(a.secret.mutableBytes, a.secret.length);
    a.secret = nil;
    for (NSData *data in a.notifies.allValues)
        if ([data isKindOfClass:NSMutableData.class]) Wipe(((NSMutableData *)data).mutableBytes,data.length);
    [a.notifies removeAllObjects];
    a.material=nil;
    a.nativeKeys=nil;
}

static void AwaitReconnectDisconnect(PBOpticalAttempt *a,NSUInteger retries) {
    PBOpticalPulse *pulse=a.pulse;if(pulse)atomic_fetch_add(&pulse->polls,1);
    PulseStep(a,1);
    if (!a.reconnectPending || (a.phase!=PBOpticalArmed && a.phase!=PBOpticalAuthenticating)) return;
    PulseStep(a,2);
    NSString *refusal=SelectionRefusal(a);
    PulseStep(a,3);
    if (refusal) {
        a.reconnectPending=NO;
        PulseStep(a,11);PBLog([@"Optical transport retry stopped: " stringByAppendingString:refusal]);return;
    }
    PulseStep(a,4);NSInteger state=[a.selectedPeripheral state];PulseStep(a,5);
    // AWlog0.5.17: a late pipe can create a pre-auth SA after force-cancel
    // has already been queued. Keep observing that cancellation through the
    // phase change; native code alone must detach all transport resources.
    PulseStep(a,6);BOOL detached=DetachedNativeTransport(a.candidate);PulseStep(a,7);
    NSUInteger sessionState=NSUIntegerMax;
    if(state==0 && detached){PulseStep(a,8);sessionState=a.session?[a.session state]:0;PulseStep(a,9);}
    if (state==0 && detached && sessionState==0) {
        if(a.phase==PBOpticalAuthenticating){
            if(a.material || a.nativeKeys || a.oobToken || a.notifies.count || a.localAcknowledged ||
                a.peerComplete || a.checkpointReported || a.smpResponded || a.smpNativeCompleted){
                Stop(a,@"transport retry refused: authenticated exchange/SMP material already exists",YES);return;
            }
            a.session=nil;a.phase=PBOpticalArmed;
            PBLog(@"Optical transport retry: cancelled pre-auth SA disconnected and native transport slots detached; optical attempt rearmed");
        }
        a.reconnectPending=NO;
        PulseStep(a,10);
        PBLog(@"Optical transport retry: selected peripheral disconnected; reconnecting once for a fresh native pairing pipe");
        [a.selectedCentral connectPeripheral:a.selectedPeripheral options:@{}];return;
    }
    if (!retries) {PulseStep(a,12);Stop(a,@"selected transport did not disconnect within retry deadline",YES);return;}
    PulseStep(a,13);
    __weak PBOpticalAttempt *weak=a;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,100*NSEC_PER_MSEC),a.queue,^{
        PBOpticalAttempt *live=weak;if(live) AwaitReconnectDisconnect(live,retries-1);
    });
}

static void ReconnectIfStuck(PBOpticalAttempt *a,NSUInteger retries) {
    if (a.phase!=PBOpticalArmed || a.reconnectRequested) return;
    NSString *refusal=ReconnectRefusal(a);
    if (refusal) {PBLog([@"Optical transport retry refused: " stringByAppendingString:refusal]);return;}
    if ([a.selectedPeripheral state]!=2) {
        if (retries) {
            __weak PBOpticalAttempt *weak=a;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW,250*NSEC_PER_MSEC),a.queue,^{
                PBOpticalAttempt *live=weak;if(live) ReconnectIfStuck(live,retries-1);
            });
        }
        return;
    }
    // Capture proved this same camera-bound candidate was detached. A previous
    // discovery ticket is not required: native teardown can do that cleanup.
    // In particular, the direct native registration caller supplies the camera
    // PSK from _derivedPSKForPairing. Requiring that field to be nil here (0.5.5)
    // rejects the very optical selection we are trying to reconnect.
    a.reconnectRequested=YES;a.reconnectPending=YES;
    PBLog(@"Optical transport retry authorized: same native-registry camera selection and detached-start snapshot verified; camera-derived key retained");
    PBLog(@"Optical transport retry: selected camera-bound peer is connected without a pairing pipe; requesting one forced transport disconnect; stored bond preserved");
    [a.selectedCentral cancelPeripheralConnection:a.selectedPeripheral force:YES];
    AwaitReconnectDisconnect(a,20);
}
static void Expire(PBOpticalAttempt *a) {
    if (a.phase == PBOpticalSMPPending) {
        Stop(a,@"native SMP deadline reached; Watch registration not emitted",YES);return;
    }
    if (a.phase == PBOpticalSMPVerified) {
        Stop(a,@"native SMP verified; Bluetooth bond kept; Watch registration not implemented",NO);return;
    }
    if (a.phase == PBOpticalVerified) {
        NSUInteger required=0;
        for (NSNumber *type in a.notifies) required+=PBOpticalNotifyIsRequired(type.unsignedShortValue);
        PBLog([NSString stringWithFormat:@"Optical exchange deadline: localACK=%u requiredPeerFields=%lu/9",
               a.localAcknowledged,(unsigned long)required]);
        Stop(a, @"private-notify exchange deadline reached after successful PSK AUTH; registration deferred", YES);
    } else Stop(a, @"probe timeout before authenticated PSK SA; registration remains deferred", YES);
}

static BOOL Capture(id candidate, NSData *key,id properties) {
    if (!C.candidate || object_getClass(candidate) != C.candidate) return NO;
    PBOpticalAttempt *old = objc_getAssociatedObject(candidate, &AttemptKey);
    if (old && old.phase != PBOpticalFailed && old.phase != PBOpticalStopped && old.phase!=PBOpticalHandedOff) {
        PBLog(@"Optical PSK refused: an attempt already exists for this candidate"); return NO;
    }
    id target = object_getIvar(candidate, Target);
    id info = object_getIvar(candidate, Info);
    id device = object_getIvar(candidate, Device);
    id peripheral = object_getIvar(candidate, Peripheral);
    id manager = object_getIvar(candidate, Manager);
    id queue = object_getIvar(candidate, Queue);
    if (object_getClass(target) != C.target || object_getClass(info) != C.info ||
        ![device isKindOfClass:C.device] || ![peripheral isKindOfClass:C.peripheral] ||
        object_getClass(manager) != C.manager || ![queue isKindOfClass:objc_getClass("OS_dispatch_queue")]) {
        PBLog(@"Optical PSK refused: candidate object graph differs"); return NO;
    }
    id selected = [target candidate];
    if ([target authMethod] != 1 || object_getClass(selected) != C.info || ![selected isEqual:info] ||
        ![[selected identifier] isEqual:[info identifier]] || ![[selected metadata] isEqual:[info metadata]] ||
        ![[target authData] isKindOfClass:NSData.class] || ![[target authData] isEqual:key] ||
        ![[info cbUUID] isKindOfClass:NSUUID.class] || ![[info cbUUID] isEqual:[peripheral identifier]]) {
        PBLog(@"Optical PSK refused: optical target/key/peripheral binding differs"); return NO;
    }
    if ([peripheral pairingState]!=0 && [peripheral pairingState]!=1) {
        PBLog(@"Optical PSK refused: unsupported existing Bluetooth pairing state");return NO;
    }
    // The native direct caller selects from this registry by info.uuid. Its
    // runtime selection can reach us with _active==false. This discovery
    // flag is not evidence that the selected camera transaction lost ownership.
    id registry=object_getIvar(manager,ManagerCandidates),candidateUUID=[info uuid];
    if (![registry isKindOfClass:NSDictionary.class] || ![candidateUUID isKindOfClass:NSUUID.class] ||
        [registry objectForKey:candidateUUID]!=candidate) {
        PBLog(@"Optical PSK refused: selected candidate is not owned by its native manager registry");return NO;
    }
    NSInteger entryState=[peripheral state];
    if(entryState!=0 && entryState!=2) {
        PBLog([NSString stringWithFormat:@"Optical PSK refused: peripheral is transitioning (state=%ld)",(long)entryState]);return NO;
    }
    if (!DetachedNativeTransport(candidate)) {
        PBLog([NSString stringWithFormat:@"Optical PSK refused: native transport work is present (peripheralState=%ld pipe=%u control=%u pairing=%u receiver=%u input=%u listener=%u controlConnected=%u pairingConnected=%u)",
            (long)[peripheral state],object_getIvar(candidate,Pipe)!=nil,
            object_getIvar(candidate,ControlSession)!=nil,object_getIvar(candidate,PairingSession)!=nil,
            object_getIvar(candidate,Receiver)!=nil,object_getIvar(candidate,InputSource)!=nil,
            object_getIvar(candidate,Listener)!=nil,ReadFlag(candidate,ControlConnected),ReadFlag(candidate,PairingConnected)]); return NO;
    }
    id central = object_getIvar(manager, ManagerCentral);
    if(![central isKindOfClass:C.central]) {PBLog(@"Optical PSK refused: native central manager class differs");return NO;}
    NSData *candidateAd=[device watchSetupData];
    NSMutableData *secret=PBOpticalBindSecret(key,candidateAd,[info identifier],[info metadata]);
    if(!secret) {
        NSData *fresh=FreshAdvertisement(candidate,manager,registry,info,device);
        secret=PBOpticalBindSecret(key,fresh,[info identifier],[info metadata]);
        if(!secret) {
            PBLog([NSString stringWithFormat:@"Optical PSK refused: advertisement binding failed; candidateAdLength=%lu freshReceipt=%u identifierLength=%lu metadataLength=%lu; no key bytes logged",
                (unsigned long)([candidateAd isKindOfClass:NSData.class] ? candidateAd.length : 0),fresh!=nil,
                (unsigned long)[[info identifier] length],(unsigned long)[[info metadata] length]]);return NO;
        }
        PBLog(@"Optical advertisement: using fresh native discovery receipt for the same manager registry, candidate UUID and Bluetooth UUID; full identifier/metadata binding verified");
    }
    if (!PBNativeKeysQueueMatches(queue)) {PBLog(@"Optical PSK refused: candidate queue differs from native key queue");return NO;}
    id derived=object_getIvar(candidate,Derived),managerTarget=object_getIvar(manager,ManagerTarget);
    if (!CameraKeyMatches(derived,secret) || (managerTarget && managerTarget!=target)) {
        PBLog(@"Optical PSK refused: native camera-derived key or manager target differs");return NO;
    }
    PBOpticalAttempt *a = [PBOpticalAttempt new];
    a.candidate = candidate; a.selectedTarget=target; a.queue = queue; a.secret = secret;
    a.selectedInfo=info;a.selectedManager=manager;a.selectedCentral=central;a.selectedPeripheral=peripheral;
    a.selectedDerived=derived;a.selectedManagerTarget=managerTarget;a.detachedTransportCaptured=YES;
    a.selectedRegistry=registry;a.selectedCandidateUUID=candidateUUID;
    a.operationalProperties=properties;
    a.notifies = [NSMutableDictionary new]; a.phase = PBOpticalArmed;
    objc_setAssociatedObject(candidate, &AttemptKey, a, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
#ifndef PB_OPTICAL_TESTING
    StartPulse(a,1.0,65);
#endif
    PBLog([NSString stringWithFormat:@"Optical ownership: native manager registry verified; discoveryActive=%u (preserved)",ReadFlag(candidate,Active)]);
    PBLog(@"Optical PSK: armed key[32] + bound advertisement[12]; legacy OOBK registration deferred");
    if(entryState==2)PBLog(@"Optical capture: selected peer already connected with empty native transport slots; bounded pre-optical retry armed");
    // The old Device_Register call used to trigger this connection as a side
    // effect. Explicitly request it without writing an unpaired keychain entry.
    __weak PBOpticalAttempt *weak = a;
    dispatch_async(a.queue, ^{
        PBOpticalAttempt *live = weak;
        if (!live || live.phase != PBOpticalArmed || !live.candidate) return;
        NSString *refusal=SelectionRefusal(live);
        if (refusal) {Stop(live,refusal,YES);return;}
        if(entryState==0) [central connectPeripheral:peripheral options:@{}];
        else {
            NSString *transport=ReconnectRefusal(live);
            if(transport){PBLog([@"Optical connected-entry action refused: " stringByAppendingString:transport]);return;}
            // Native code may have completed a disconnect since Capture.
            // Never duplicate its Connecting request or reconnect an active pipe.
            if([peripheral state]==0)[central connectPeripheral:peripheral options:@{}];
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,500*NSEC_PER_MSEC),live.queue,^{
            PBOpticalAttempt *pending=weak;if(pending) ReconnectIfStuck(pending,8);
        });
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_SEC), a.queue, ^{
        PBOpticalAttempt *live = weak;
        if (live) Expire(live);
    });
    return YES;
}

static BOOL Register(id candidate, NSData *key, id properties) {
    // Other auth methods and object types keep the native implementation.
    id target = object_getClass(candidate) == C.candidate ? object_getIvar(candidate, Target) : nil;
    if (object_getClass(target) != C.target || [target authMethod] != 1)
        return OriginalRegister ? OriginalRegister(candidate, key, properties) : NO;
    // Limit this first device probe to the exact extended metadata seen in
    // the supplied Series 8 / 23U67 captures. Other profiles keep native pairing.
    id info = object_getIvar(candidate, Info);
    NSData *metadata = object_getClass(info) == C.info ? [info metadata] : nil;
    if (![metadata isKindOfClass:NSData.class] || metadata.length != sizeof(OpticalProfile) ||
        memcmp(metadata.bytes,OpticalProfile,sizeof(OpticalProfile)))
        return OriginalRegister ? OriginalRegister(candidate, key, properties) : NO;
    // YES acknowledges that the start request was accepted; it is not the
    // pairing-complete callback. The probe never emits pairing completion.
    return Capture(candidate, key,properties);
}

id PBOpticalCopyConfiguration(id candidate, id configuration) {
    PBOpticalAttempt *a = objc_getAssociatedObject(candidate, &AttemptKey);
    if (!a || a.phase != PBOpticalArmed) return nil;
    NSString *ownership=SelectionRefusal(a);
    if (ownership) {Stop(a,ownership,YES);return nil;}
    if (object_getClass(configuration) != C.config ||
        ![[configuration localIdentifier] isKindOfClass:C.nullID]) {
        Stop(a, @"session configuration/physical initiator identity differs", YES); return nil;
    }
    id config = [configuration copy];
    id auth = [[C.auth alloc] initWithMethod:2];
    id remote = [[C.keyID alloc] initWithKeyIDString:@"com.apple.networkrelay.companionlink.pairing.auth.randomKey"];
    if (!config || config == configuration || !auth || [auth method] != 2 || !remote || a.secret.length != 44) {
        Stop(a, @"failed to prepare independent native PSK configuration", YES); return nil;
    }
    [config setSharedSecretReference:nil];
    [config setSharedSecret:a.secret];
    [config setAuthenticationProtocol:auth];
    [config setRemoteAuthentication:auth];
    [config setRemoteIdentifier:remote];
    a.phase = PBOpticalConstructing;
    PBLog(@"Optical PSK: creating separate SA with native PSK AUTH method 2 and randomKey identity");
    return config;
}

void PBOpticalDidCreateSession(id candidate, id session) {
    PBOpticalAttempt *a = objc_getAssociatedObject(candidate, &AttemptKey);
    if (!a || a.phase != PBOpticalConstructing) return;
    if (![session isKindOfClass:C.session]) { Stop(a, @"native session creation failed", YES); return; }
    a.session = session; a.phase = PBOpticalAuthenticating;
    // Native 22B91 stores this new SA in its control slot and installs control
    // callbacks afterwards. Replace those two callbacks for this SA only.
    objc_setAssociatedObject(session, &SessionKey, a, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static BOOL SelectedPeer(PBOpticalAttempt *a,id peer) {
    return [peer isKindOfClass:C.peripheral] && [[peer identifier] isKindOfClass:NSUUID.class] &&
        [[peer identifier] isEqual:[a.oobPeer identifier]];
}
static BOOL OwnsPairingAgent(PBOpticalAttempt *a,id source) {
    id candidate=a.candidate;
    return OwnsSelection(a) && candidate && objc_getAssociatedObject(candidate,&AttemptKey)==a &&
        object_getIvar(candidate,Peripheral)==a.oobPeer && object_getIvar(candidate,Target)==a.selectedTarget &&
        object_getClass(a.selectedTarget)==C.target &&
        a.pairingDelegate && source==a.oobAgent && [a.oobAgent delegate]==a.pairingDelegate &&
        a.oobToken && objc_getAssociatedObject(a.oobPeer,&OOBKey)==a.oobToken;
}
// -1 malformed/unavailable, 0 no bond, 1 current encrypted LE bond, 2 bond without
// confirmed encryption. CBPeripheral.isLinkEncrypted can remain stale on 22B91;
// the synchronous daemon receipt is authoritative and contains no key bytes.
static NSInteger ParseBondReceipt(id reply,NSUUID *selectedUUID) {
    if (![selectedUUID isKindOfClass:NSUUID.class]) return -1;
    id records=[reply isKindOfClass:NSDictionary.class] ? reply[@"kCBMsgArgDevices"] : nil;
    if (![records isKindOfClass:NSArray.class] || [records count]>1024) return -1;
    NSInteger found=0,result=0;
    for (id row in records) {
        if (![row isKindOfClass:NSDictionary.class]) return -1;
        id raw=row[@"kCBMsgArgDeviceUUID"];
        NSUUID *uuid=[raw isKindOfClass:NSUUID.class] ? raw : [raw isKindOfClass:NSString.class] ? [[NSUUID alloc] initWithUUIDString:raw] : nil;
        if (![uuid isEqual:selectedUUID]) continue;
        if (++found>1) return -1;
        id bond=row[@"kCBMsgArgPairingState"], encrypted=row[@"kCBMsgArgIsLinkEncrypted"], transport=row[@"kCBMsgArgConnectionTransport"];
        if (![bond isKindOfClass:NSNumber.class] || ![encrypted isKindOfClass:NSNumber.class] || ![transport isKindOfClass:NSNumber.class]) return -1;
        result=[bond integerValue]==1 && [encrypted boolValue] && [transport integerValue]==2 ? 1 : 2;
    }
    return result;
}
static NSInteger BondReceiptForCentral(id central,NSUUID *selectedUUID) {
    if (![central isKindOfClass:C.central] || ![selectedUUID isKindOfClass:NSUUID.class]) return -1;
    return ParseBondReceipt([central sendSyncMsg:10 args:nil],selectedUUID);
}
// The post-SMP query in AWlog0.5.16 never returned. Do not block the native
// pairing queue on that synchronous daemon transaction. Both reply and deadline
// resolve on the attempt queue; a late/duplicate reply cannot revive an attempt.
static NSTimeInterval BondReplyTimeout=2.0;
static void RequestBondReceipt(PBOpticalAttempt *a,void (^completion)(NSInteger)) {
    __weak PBOpticalAttempt *weak=a;
    NSUUID *uuid=[a.selectedPeripheral identifier];id central=a.selectedCentral;
    dispatch_queue_t queue=a.queue;__weak id weakCentral=central;
    NSTimeInterval started=NSProcessInfo.processInfo.systemUptime;
    __block BOOL resolved=NO;
    void (^finish)(id,NSError *,BOOL)=^(id reply,NSError *error,BOOL timedOut){
        PBOpticalAttempt *live=weak;
        if(resolved || !live)return;
        resolved=YES;
        NSTimeInterval elapsed=NSProcessInfo.processInfo.systemUptime-started;
        NSInteger receipt=(!error && !timedOut && elapsed>=0 && elapsed<=BondReplyTimeout &&
            live.selectedCentral==weakCentral && [[live.selectedPeripheral identifier] isEqual:uuid]) ? ParseBondReceipt(reply,uuid):-1;
        live.bondReceipt=receipt;live.bondReceiptTime=receipt>=0?started:0;
        if(timedOut)PBLog(@"Optical bond receipt: asynchronous daemon reply deadline reached; pairing queue remains responsive");
        completion(receipt);
    };
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)(BondReplyTimeout*NSEC_PER_SEC)),a.queue,^{finish(nil,nil,YES);});
    BOOL accepted=[central isKindOfClass:C.central] && [uuid isKindOfClass:NSUUID.class] &&
        [central sendMsg:10 args:nil withReply:^(id reply,NSError *error){
            dispatch_async(queue,^{finish(reply,error,NO);});
        }];
    if(!accepted)dispatch_async(a.queue,^{finish(nil,[NSError errorWithDomain:@"PairingFraming.BondReceipt" code:1 userInfo:nil],NO);});
}
static NSInteger CachedBondReceipt(PBOpticalAttempt *a) {
    NSTimeInterval age=NSProcessInfo.processInfo.systemUptime-a.bondReceiptTime;
    return a.bondReceiptTime>0 && age>=0 && age<=3 && [a.selectedPeripheral state]==2 ? a.bondReceipt:-1;
}
static void RefreshOperationalBond(PBOpticalAttempt *a) {
    if(a.phase!=PBOpticalHandedOff || !OwnsOperationalSelection(a) ||
        NSProcessInfo.processInfo.systemUptime>a.bondMonitorDeadline)return;
    __weak PBOpticalAttempt *weak=a;
    RequestBondReceipt(a,^(NSInteger receipt){
        PBOpticalAttempt *live=weak;
        if(!live || live.phase!=PBOpticalHandedOff)return;
        if(receipt!=1){PBLog(@"Optical operational bond receipt unavailable/not encrypted; modern adapter authorization withheld");return;}
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,500*NSEC_PER_MSEC),live.queue,^{
            PBOpticalAttempt *next=weak;if(next)RefreshOperationalBond(next);
        });
    });
}
static NSInteger BondReceipt(PBOpticalAttempt *a) {
    id candidate=a.candidate,manager=candidate ? object_getIvar(candidate,Manager) : nil;
    id central=object_getClass(manager)==C.manager ? object_getIvar(manager,ManagerCentral) : nil;
    if ([a.oobPeer state]!=2) return -1;
    return BondReceiptForCentral(central,[a.oobPeer identifier]);
}
static void Handoff(PBOpticalAttempt *a) {
    if (!OwnsPairingAgent(a,a.oobAgent) || !a.nativeKeys || !OriginalRegister || a.secret.length!=44 || CachedBondReceipt(a)!=1) {
        Stop(a,@"native registration refused: encrypted bond, key source or registration entry unavailable",YES);return;
    }
    NSString *error=nil;
    if (![a.nativeKeys prepareRegistrationWithNotifies:a.material.entries peer:a.notifies error:&error]) {
        PBLog([@"Optical native registration refused: " stringByAppendingString:error ?: @"unknown"]);
        Stop(a,@"native registration key/metadata gate failed",YES);return;
    }
    PBLog(@"Optical SMP verified by native CoreBluetooth and Bluetooth daemon; selected OOB type 5 exchange and encrypted bond confirmed");
    NSData *key=[a.secret subdataWithRange:NSMakeRange(0,32)];
    id candidate=a.candidate;
    a.phase=PBOpticalHandedOff;
    [a clearOOB];[a.session invalidate];
    PBNativeKeys *modernKeys=a.nativeKeys;
    __weak PBOpticalAttempt *modernAttempt=a;
    id modernToken=PBArmModernNormal([a.selectedPeripheral identifier],modernKeys.nativeUUID,a.queue,^BOOL{
        PBOpticalAttempt *live=modernAttempt;
        return live && live.phase==PBOpticalHandedOff && OwnsOperationalSelection(live) &&
            [modernKeys isPendingOperationalSource] &&
            CachedBondReceipt(live)==1;
    });
    PBLog(@"Optical native registration: invoking native entry with prepared disabled source; authenticated material retained for verification");
    a.bondMonitorDeadline=NSProcessInfo.processInfo.systemUptime+90;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,500*NSEC_PER_MSEC),a.queue,^{
        PBOpticalAttempt *live=modernAttempt;if(live)RefreshOperationalBond(live);
    });
    BOOL accepted=OriginalRegister(candidate,key,a.operationalProperties);
    if (!accepted) {
        PBDisarmModernNormal(modernToken);
        a.phase=PBOpticalVerified;
        Stop(a,@"native registration entry refused the handoff",YES);return;
    }
    PBLog(@"Optical native registration entry accepted; verifying authenticated material after native handoff; completion remains native");
    PBNativeKeys *keys=a.nativeKeys;
    if (a.secret.length) Wipe(a.secret.mutableBytes,a.secret.length);
    a.secret=nil;a.material=nil;a.nativeKeys=nil;
    [keys verifyRegistrationMaterial:^(BOOL preserved,NSString *why){
        if (preserved) {
            PBLog(@"Optical native registration material preserved: Class D/C public keys, identity and shared secrets match the authenticated exchange; pairing completion remains native");
            PBArmNormalRecovery([a.selectedPeripheral identifier],keys.nativeUUID,a.queue,^BOOL{
                return a.phase==PBOpticalHandedOff && OwnsOperationalSelection(a) &&
                    DetachedNativeTransport(a.candidate) && [keys isPendingOperationalSource];
            },^BOOL{
                if(!OwnsOperationalSelection(a))return NO;
                NSInteger receipt=CachedBondReceipt(a);
                PBLog([NSString stringWithFormat:@"Normal recovery: fresh pairing-client bond receipt=%ld (1=paired encrypted LE)",(long)receipt]);
                return receipt==1;
            });
        }
        else {
            PBDisarmModernNormal(modernToken);
            PBLog([@"Optical native registration material changed/unavailable after native handoff: " stringByAppendingString:why ?: @"unknown"]);
        }
        // Native registration already owns this operation. This diagnostic
        // must not fabricate completion or cancel a new operational link.
    }];
}
static void CheckSMP(PBOpticalAttempt *a,id peer,NSUInteger retries) {
    if (a.phase!=PBOpticalSMPPending || !a.smpNativeCompleted || !OwnsPairingAgent(a,a.oobAgent)) return;
    if (!SelectedPeer(a,peer) || !a.smpResponded) {
        Stop(a,@"native SMP completion lacks selected OOB request",YES);return;
    }
    __weak PBOpticalAttempt *weak=a;
    RequestBondReceipt(a,^(NSInteger receipt){
        PBOpticalAttempt *live=weak;
        if(!live || live.phase!=PBOpticalSMPPending || !OwnsPairingAgent(live,live.oobAgent) || !SelectedPeer(live,peer))return;
        NSInteger bond=[peer pairingState];BOOL encrypted=receipt==1;
        if(bond==1 && encrypted && [peer state]==2){
            live.phase=PBOpticalSMPVerified;Handoff(live);
        }else if(receipt<0){
            Stop(live,@"post-SMP asynchronous bond receipt unavailable; registration withheld",YES);
        }else if(retries){
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW,200*NSEC_PER_MSEC),live.queue,^{
                PBOpticalAttempt *next=weak;if(next)CheckSMP(next,peer,retries-1);
            });
        }else{
            PBLog([NSString stringWithFormat:@"Optical SMP native completion not confirmed: pairingState=%ld linkEncrypted=%u connectionState=%ld",(long)bond,encrypted,(long)[peer state]]);
            Stop(live,@"native SMP callback did not yield a connected encrypted bond",YES);
        }
    });
}
static void BeginSMP(PBOpticalAttempt *a) {
    if (!OwnsPairingAgent(a,a.oobAgent) || !a.material ||
        PBOpticalPrivateNotifyRefusal(0xc547,a.notifies[@(0xc547)])) {
        Stop(a,@"SMP refused: scoped handler or authenticated peer OOB unavailable",YES);return;
    }
    id peer=a.oobPeer;
    NSInteger receipt=BondReceipt(a);
    BOOL existing=receipt==1;
    if ([peer state]!=2 || (existing ? ([peer pairingState]!=0 && [peer pairingState]!=1) :
        (receipt!=0 || [peer pairingState]!=0 || [peer isLinkEncrypted]))) {
        PBLog([NSString stringWithFormat:@"Optical SMP refused: pairingState=%ld linkEncrypted=%u connectionState=%ld",
               (long)[peer pairingState],[peer isLinkEncrypted],(long)[peer state]]);
        Stop(a,@"SMP probe requires a connected selected peer with no bond or a daemon-confirmed encrypted LE bond",YES);return;
    }
    a.phase=PBOpticalSMPPending;
    if (existing)
        PBLog(@"Optical existing bond verified: requesting fresh native OOB SMP for this authenticated optical attempt; automatic unpair disabled");
    PBLog(@"Optical SMP: starting native pairing with MITM required; peer OOB[34] bound to authenticated exchange; Watch registration deferred");
    [a.oobAgent pairPeer:peer useMITM:YES];
    // Like the successful modern trace, retire only the PSK SA, keeping the
    // Bluetooth connection and generated local OOB bundle for native SMP.
    [a.session invalidate];
}
static void CheckExchange(PBOpticalAttempt *a) {
    if (a.phase != PBOpticalVerified || !a.localAcknowledged || !a.peerComplete || a.checkpointReported) return;
    a.checkpointReported=YES;
    PBLog(@"Optical private-notify exchange verified: local batch ACKed; required peer key/OOB schemas validated; importing peer material into native key context");
    if (!a.nativeKeys || a.importing) {Stop(a,@"native key context unavailable or duplicate import",YES);return;}
    a.importing=YES;
    __weak PBOpticalAttempt *weak=a;
    [a.nativeKeys ingestPeer:a.notifies completion:^(BOOL ok,NSString *error){
        PBOpticalAttempt *live=weak;
        if (!live || live.phase!=PBOpticalVerified || !OwnsPairingAgent(live,live.oobAgent)) return;
        if (!ok) {
            PBLog([@"Optical native peer import refused: " stringByAppendingString:error ?: @"unknown"]);
            Stop(live,@"native peer key import failed",YES);return;
        }
        PBLog(@"Optical native peer keys imported: identity and Class D/C shared secrets ready; advertised local keys unchanged");
        BeginSMP(live);
    }];
}
static BOOL PreparePairingAgent(PBOpticalAttempt *a, id<PBOpticalPairingAgentAPI> agent) {
    id previous=[agent delegate];
    if (previous) {
        Stop(a,@"native pairing agent already has an owner; handler was preserved",YES);return NO;
    }
    PBOpticalPairingDelegate *handler=[PBOpticalPairingDelegate new];
    __weak PBOpticalAttempt *weak=a;
    handler.requested=^(id source,id peer,NSInteger type) {
        PBOpticalAttempt *live=weak;
        if (!live) return;
        // Native callbacks can arrive on a different queue. Keep all attempt
        // changes on its queue, then recheck ownership before responding.
        dispatch_async(live.queue,^{
            PBOpticalAttempt *current=weak;
            if (!current || (current.phase!=PBOpticalVerified && current.phase!=PBOpticalSMPPending) ||
                !OwnsPairingAgent(current,source)) return;
            BOOL selected=SelectedPeer(current,peer);
            NSData *oob=current.notifies[@(0xc547)];
            if (current.phase==PBOpticalSMPPending && selected && type==5 && !current.smpResponded &&
                !PBOpticalPrivateNotifyRefusal(0xc547,oob)) {
                current.smpResponded=YES;
                // Verified value of CBPairingAgentPairingDataOOBTKKey in 22B91.
                [current.oobAgent respondToPairingRequest:peer type:5 accept:YES data:@{@"kCBMsgArgPairingData":[oob copy]}];
                PBLog(@"Optical SMP: selected native OOB type 5 request accepted with authenticated peer OOB[34]");
            } else {
                [current.oobAgent respondToPairingRequest:peer type:type accept:NO data:nil];
                PBLog(@"Optical SMP: request declined (wrong peer/type, incomplete exchange or duplicate); no JustWorks fallback");
                if (selected) Stop(current,@"native SMP request outside the authenticated type-5 path",YES);
            }
        });
    };
    handler.completed=^(id source,id peer,NSError *error) {
        PBOpticalAttempt *live=weak;if (!live) return;
        dispatch_async(live.queue,^{
            PBOpticalAttempt *current=weak;
            if (!current || current.phase!=PBOpticalSMPPending || !OwnsPairingAgent(current,source) || !SelectedPeer(current,peer)) return;
            if (error) {
                PBLog([NSString stringWithFormat:@"Optical SMP: native failure domain=%@ code=%ld",error.domain,(long)error.code]);
                Stop(current,@"native SMP failed",YES);return;
            }
            if (current.smpNativeCompleted) return;
            current.smpNativeCompleted=YES;
            current.bondReceiptTime=0;
            PBLog(@"Optical SMP: native completion received; querying encrypted bond asynchronously");
            CheckSMP(current,peer,10);
        });
    };
    a.oobAgent=agent; a.pairingDelegate=handler;
    [agent setDelegate:handler];
    if ([agent delegate]!=handler) {
        Stop(a,@"native pairing agent did not select the request handler",YES);return NO;
    }
    PBLog(@"Optical pairing agent: scoped request handler installed; native programmatic registration requested");
    return YES;
}
static void SendPreparedMaterial(PBOpticalAttempt *a) {
    id session=a.session;
    if (!session || a.phase!=PBOpticalVerified || !a.material) return;
    NSMutableArray *notifies=[NSMutableArray new];
    for (NSDictionary *entry in a.material.entries) {
        id notify=[[C.notify alloc] initWithNotifyStatus:[entry[@"type"] unsignedShortValue] notifyData:entry[@"data"]];
        if (!notify) { Stop(a,@"failed to construct native private notify",YES); return; }
        [notifies addObject:notify];
    }
    PBLog([NSString stringWithFormat:@"Optical local key batch: %lu notifies; native Class D/C keys and identity, controller OOB[34]",(unsigned long)notifies.count]);
    __weak PBOpticalAttempt *weak=a;
    [session sendPrivateNotifies:notifies maxRetries:1 retryIntervalInMilliseconds:1500 callbackQueue:a.queue callback:^(BOOL acknowledged) {
        PBOpticalAttempt *live=weak;
        if (!live || live.phase!=PBOpticalVerified) return;
        live.localAcknowledged=acknowledged;
        if (!acknowledged) { Stop(live,@"local key batch was not ACKed",YES); return; }
        PBLog(@"Optical local key batch ACKed by native IKE");CheckExchange(live);
    }];
}
static void SendLocal(PBOpticalAttempt *a) {
    id candidate=a.candidate, session=a.session;
    if (!candidate || !session || a.phase!=PBOpticalVerified) return;
    id manager=object_getIvar(candidate,Manager);
    id central=object_getClass(manager)==C.manager ? object_getIvar(manager,ManagerCentral) : nil;
    id peripheral=object_getIvar(candidate,Peripheral);
    id<PBOpticalPairingAgentAPI> agent=[central isKindOfClass:C.central] ? [central sharedPairingAgent] : nil;
    if (![agent isKindOfClass:C.pairingAgent] || ![peripheral isKindOfClass:C.peripheral]) {
        Stop(a,@"local OOB pairing agent/peripheral unavailable",YES); return;
    }
    if (a.oobToken) return; // duplicate Connected callbacks must not regenerate OOB
    if (objc_getAssociatedObject(peripheral,&OOBKey)) {
        Stop(a,@"another probe owns this peer's OOB preparation",YES); return;
    }
    if (!PreparePairingAgent(a,agent)) return;
    // The successful modern capture enables OOB for this peer before GetOOBData.
    // 0.4.1 omitted that preparation and the daemon replied with an empty dict.
    a.oobAgent=agent; a.oobPeer=peripheral; a.oobToken=[NSObject new];
    objc_setAssociatedObject(peripheral,&OOBKey,a.oobToken,OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    [agent setOOBPairingEnabled:YES forPeer:peripheral];
    PBLog(@"Optical local OOB: peer enable requested before native retrieval");
    NSData *oob=[agent retrieveOOBDataForPeer:peripheral];
    NSString *reason=PBOpticalPrivateNotifyRefusal(0xc547,oob);
    if (reason) {
        NSUInteger length=[oob isKindOfClass:NSData.class] ? oob.length : 0;
        PBLog([NSString stringWithFormat:@"Optical local OOB refused: length=%lu reason=%@",(unsigned long)length,reason]);
        Stop(a,length ? @"controller OOB format differs; no local key batch sent" :
             @"controller returned no OOB data after peer enable; no local key batch sent",YES); return;
    }
    __weak PBOpticalAttempt *weak=a;
    [PBNativeKeys prepareForBluetoothUUID:[peripheral identifier] completion:^(PBNativeKeys *context,NSString *error){
        PBOpticalAttempt *live=weak;
        if (!live || live.phase!=PBOpticalVerified || !OwnsPairingAgent(live,live.oobAgent)) return;
        if (!context) {
            PBLog([@"Optical native key source refused: " stringByAppendingString:error ?: @"unknown"]);
            Stop(live,@"native local key source unavailable",YES);return;
        }
        live.nativeKeys=context;
        NSString *why=nil;
        live.material=[PBOpticalMaterial createWithOOB:oob publicD:context.publicD publicC:context.publicC identity:context.identity owner:context error:&why];
        if (!live.material) {Stop(live,@"native public material encoding failed",YES);return;}
        PBLog(@"Optical native key source ready: private keys remain in native owners; identity[48], Class D/C public[64] wrapped for wire");
        SendPreparedMaterial(live);
    }];
}

static void State(id self, SEL selector, id block) {
    PBOpticalAttempt *a = objc_getAssociatedObject(self, &SessionKey);
    if (!a || !block) { OriginalStateSetter(self, selector, block); return; }
    __weak PBOpticalAttempt *weak = a;
    __weak id sourceSession=self;
    void (^replacement)(NSUInteger, NSError *) = ^(NSUInteger state, NSError *error) {
        PBOpticalAttempt *live = weak;
        id source=sourceSession;
        if (!live || !source || live.session!=source || live.phase != PBOpticalAuthenticating) return;
        if (state == 2 && !error) {
            if(live.reconnectPending){
                Stop(live,@"native optical AUTH completed while force disconnect is pending; replay refused",YES);return;
            }
            live.phase = PBOpticalVerified;
            PBLog(@"Optical PSK AUTH verified by native IKE; waiting for peer private notifies; pairing is NOT complete");
            SendLocal(live);
        } else if (error || state == 0) {
            if(live.reconnectPending && state==0 &&
                (!error || ([error.domain isEqual:@"NEIKEv2ErrorDomain"] && error.code==6))){
                PBLog(@"Optical transport retry: pre-auth SA disconnected during pending force cancel; awaiting native teardown");
                return;
            }
            // Never print userInfo/description: the error may contain key material.
            PBLog([NSString stringWithFormat:@"Optical PSK: native state=%lu errorDomain=%@ code=%ld",
                   (unsigned long)state, error.domain ?: @"none", (long)error.code]);
            Stop(live, @"native PSK authentication did not complete", YES);
        }
    };
    OriginalStateSetter(self, selector, replacement);
}
static void Notifies(id self, SEL selector, id block) {
    PBOpticalAttempt *a = objc_getAssociatedObject(self, &SessionKey);
    if (!a || !block) { OriginalNotifySetter(self, selector, block); return; }
    __weak PBOpticalAttempt *weak = a;
    __weak id sourceSession=self;
    void (^replacement)(NSArray *) = ^(NSArray *batch) {
        PBOpticalAttempt *live = weak;
        id source=sourceSession;
        if (!live || !source || live.session!=source || live.phase != PBOpticalVerified) return;
        if (![batch isKindOfClass:NSArray.class] || batch.count > 32) {
            Stop(live, @"invalid peer private-notify batch", YES); return;
        }
        for (id notify in batch) {
            if (![notify isKindOfClass:C.notify]) { Stop(live, @"private-notify class differs", YES); return; }
            uint16_t type = [notify notifyStatus];
            NSData *data = [notify notifyData];
            if (!PBOpticalNotifyIsKnown(type) && [data isKindOfClass:NSData.class] && data.length<=1024) {
                PBLog([NSString stringWithFormat:@"Optical PSK: optional unknown notify 0x%04x length=%lu ignored",type,(unsigned long)data.length]);
                continue;
            }
            NSString *refusal = PBOpticalPrivateNotifyRefusal(type, data);
            if (refusal) {
                PBLog([NSString stringWithFormat:@"Optical PSK: notify 0x%04x rejected: %@", type, refusal]);
                Stop(live, @"peer notification schema differs", YES); return;
            }
            NSData *old = live.notifies[@(type)];
            if (old && ![old isEqual:data]) { Stop(live, @"conflicting duplicate peer notify", YES); return; }
            live.notifies[@(type)] = [data mutableCopy];
            PBLog([NSString stringWithFormat:@"Optical PSK: peer notify 0x%04x length=%lu validated", type, (unsigned long)data.length]);
        }
        NSUInteger required = 0;
        for (NSNumber *type in live.notifies) required += PBOpticalNotifyIsRequired(type.unsignedShortValue);
        if (required == 9) {
            live.peerComplete=YES;
            PBLog(@"Optical PSK: required peer key/identity schema validated");
            CheckExchange(live);
        }
    };
    OriginalNotifySetter(self, selector, replacement);
}

static NSString *Prepare(PBOpticalClasses classes) {
    if (C.candidate) return @"optical probe already configured";
    Class all[] = {classes.candidate,classes.manager,classes.info,classes.target,classes.device,classes.central,
        classes.peripheral,classes.session,classes.config,classes.auth,classes.keyID,classes.nullID,classes.notify,classes.pairingAgent};
    for (NSUInteger i=0;i<sizeof(all)/sizeof(*all);i++) if (!all[i]) return @"optical native class missing";
    if (class_getInstanceSize(classes.candidate) != 192 || class_getInstanceSize(classes.manager) != 96)
        return @"optical candidate/manager layout differs";
#define F(var, cls, name, offset) var = Field(classes.cls, name, offset); if (!var) return @"optical ivar mismatch: " @name
    F(Info,candidate,"_candidateInfo",32); F(Target,candidate,"_pairingTarget",40);
    F(Device,candidate,"_cbDevice",48); F(Manager,candidate,"_pairingManager",16);
    F(Queue,candidate,"_queue",24); F(Peripheral,candidate,"_peripheral",64);
    F(ControlSession,candidate,"_ikeSessionControl",120); F(PairingSession,candidate,"_ikeSessionPairing",128);
    F(Pipe,candidate,"_pipe",72); F(Derived,candidate,"_derivedPSKForPairing",176);
    F(Receiver,candidate,"_ikePacketReceiver",136);F(InputSource,candidate,"_pipeInputSource",104);
    F(Listener,candidate,"_ikeListener",112);F(ManagerTarget,manager,"_pairingTarget",32);
    F(ManagerCandidates,manager,"_pairingCandidates",40);
    F(ManagerMappings,manager,"_cbUUIDCandidateMappings",48);
    F(ManagerCentral,manager,"_centralManager",72);
#undef F
#define B(var, name, offset) do { var=class_getInstanceVariable(classes.candidate,name); \
    if (!var || ivar_getOffset(var)!=offset || strcmp(ivar_getTypeEncoding(var),"B")) return @"optical flag layout mismatch: " @name; } while(0)
    B(Active,"_active",8);B(ControlConnected,"_ikeSessionControlConnected",9);B(PairingConnected,"_ikeSessionPairingConnected",10);
#undef B
#define M(cls, sel, type) do { NSString *r = APIRefusal(classes.cls,@selector(sel),type); if (r) return r; } while (0)
    M(info,uuid,"@16@0:8"); M(info,cbUUID,"@16@0:8"); M(info,identifier,"@16@0:8"); M(info,metadata,"@16@0:8");
    M(target,candidate,"@16@0:8"); M(target,authMethod,"Q16@0:8"); M(target,authData,"@16@0:8");
    M(device,watchSetupData,"@16@0:8");M(device,identifier,"@16@0:8"); M(peripheral,state,"q16@0:8"); M(peripheral,identifier,"@16@0:8");
    M(peripheral,pairingState,"q16@0:8");M(peripheral,isLinkEncrypted,"B16@0:8");
    M(central,connectPeripheral:options:,"v32@0:8@16@24");
    M(central,cancelPeripheralConnection:,"v24@0:8@16");
    M(central,cancelPeripheralConnection:force:,"v28@0:8@16B24");
    M(central,sharedPairingAgent,"@16@0:8");
    M(central,sendSyncMsg:args:,"@28@0:8S16@20");
    M(central,sendMsg:args:withReply:,"B36@0:8S16@20@?28");
    M(pairingAgent,delegate,"@16@0:8");
    M(pairingAgent,setDelegate:,"v24@0:8@16");
    M(pairingAgent,respondToPairingRequest:type:accept:data:,"v44@0:8@16q24B32@36");
    M(pairingAgent,pairPeer:useMITM:,"v28@0:8@16B24");
    M(pairingAgent,setOOBPairingEnabled:forPeer:,"v28@0:8B16@20");
    M(pairingAgent,retrieveOOBDataForPeer:,"@24@0:8@16");
    M(config,copyWithZone:,"@24@0:8^{_NSZone=}16"); M(config,localIdentifier,"@16@0:8");
    M(config,setSharedSecret:,"v24@0:8@16"); M(config,setSharedSecretReference:,"v24@0:8@16");
    M(config,setAuthenticationProtocol:,"v24@0:8@16"); M(config,setRemoteAuthentication:,"v24@0:8@16");
    M(config,setRemoteIdentifier:,"v24@0:8@16");
    M(auth,initWithMethod:,"@24@0:8Q16"); M(auth,method,"Q16@0:8");
    M(keyID,initWithKeyIDString:,"@24@0:8@16");
    M(session,setStateUpdateBlock:,"v24@0:8@?16"); M(session,setPrivateNotifyStatusEvent:,"v24@0:8@?16");
    M(session,invalidate,"v16@0:8"); M(session,state,"Q16@0:8");
    M(notify,notifyStatus,"S16@0:8"); M(notify,notifyData,"@16@0:8");
    M(notify,initWithNotifyStatus:notifyData:,"@28@0:8S16@20");
    M(session,sendPrivateNotifies:maxRetries:retryIntervalInMilliseconds:callbackQueue:callback:,"v52@0:8@16I24Q28@36@?44");
#undef M
    C = classes;
    Method state = class_getInstanceMethod(C.session, @selector(setStateUpdateBlock:));
    Method notifies = class_getInstanceMethod(C.session, @selector(setPrivateNotifyStatusEvent:));
    OriginalStateSetter = (void (*)(id,SEL,id))method_getImplementation(state);
    OriginalNotifySetter = (void (*)(id,SEL,id))method_getImplementation(notifies);
    method_setImplementation(state, (IMP)State);
    method_setImplementation(notifies, (IMP)Notifies);
    return nil;
}

NSString *PBInstallOpticalProbe(PBOpticalClasses classes, const struct mach_header_64 *owner) {
    const size_t rva = 0x109b80, length = 1704;
    uintptr_t address = (uintptr_t)owner+rva;
    if (!owner || !PBCodeRangeIsMapped(owner,address,length)) return @"optical registration function outside TEXT";
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    CC_SHA256((const void *)address,(CC_LONG)length,digest);
#pragma clang diagnostic pop
    const uint8_t expected[] = {0xc4,0x18,0xbc,0x1b,0x58,0x8e,0xc9,0x1f,0xb4,0x28,0xe7,0x05,0xbf,0x72,0x19,0x4e,
        0x13,0x0e,0xa7,0x1a,0xf9,0x8f,0x95,0x1a,0x58,0x24,0xc2,0x50,0x57,0x49,0x3e,0x7f};
    if (memcmp(digest,expected,sizeof(expected))) {
        NSMutableString *actual = [NSMutableString new];
        for (NSUInteger i=0;i<sizeof(digest);i++) [actual appendFormat:@"%02x",digest[i]];
        return [@"optical registration function fingerprint differs: actual=" stringByAppendingString:actual];
    }
    const size_t foundRVA=0x10e378,foundLength=2756;
    uintptr_t foundAddress=(uintptr_t)owner+foundRVA;
    if(!PBCodeRangeIsMapped(owner,foundAddress,foundLength))return @"native discovery callback outside TEXT";
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    CC_SHA256((const void *)foundAddress,(CC_LONG)foundLength,digest);
#pragma clang diagnostic pop
    char foundHash[65];for(NSUInteger i=0;i<32;i++)snprintf(foundHash+2*i,3,"%02x",digest[i]);
    if(strcmp(foundHash,"f7d7370ec1b4454c55ab1ac22a4a2ac60fc6cfcc5b785778ebe08534cf636765"))return @"native discovery callback fingerprint differs";
    NSString *refusal = PBResolveHookProvider(@[@"/var/jb/usr/lib/libsubstrate.dylib",@"/var/jb/usr/lib/libellekit.dylib",
        @"/var/jb/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate"], &Provider, NULL);
    if (refusal) return refusal;
    refusal=PBPrepareNativeKeys(owner);
    if (refusal) return refusal;
    refusal=PBPrepareNormalRecovery(owner);
    if (refusal) return refusal;
    refusal=PBPrepareModernNormal(owner,Provider);
    if (refusal) return refusal;
    PBDisableNormalRefresh();
    refusal = Prepare(classes);
    if (refusal) return refusal;
    void *foundReplacement=(void *)Found;
#if __has_feature(ptrauth_calls)
    foundReplacement=ptrauth_strip(foundReplacement,ptrauth_key_function_pointer);
#endif
    Provider.hook((void *)foundAddress,foundReplacement,(void **)&OriginalFound);
    if(!OriginalFound)return @"native discovery hook returned no original stub";
#if __has_feature(ptrauth_calls)
    OriginalFound=ptrauth_sign_unauthenticated(ptrauth_strip(OriginalFound,ptrauth_key_function_pointer),ptrauth_key_function_pointer,0);
#endif
    void *replacement = (void *)Register;
#if __has_feature(ptrauth_calls)
    replacement = ptrauth_strip(replacement,ptrauth_key_function_pointer);
#endif
    Provider.hook((void *)address,replacement,(void **)&OriginalRegister);
    if (!OriginalRegister) return @"optical direct hook returned no original stub";
#if __has_feature(ptrauth_calls)
    OriginalRegister = ptrauth_sign_unauthenticated(ptrauth_strip(OriginalRegister,ptrauth_key_function_pointer),ptrauth_key_function_pointer,0);
#endif
    PBLog(@"Optical native-key/registration adapter installed: native API/fingerprints verified; registration completion remains native");
    return nil;
}
#ifdef PB_OPTICAL_TESTING
NSString *PBOpticalPrepareForTesting(PBOpticalClasses classes) { return Prepare(classes); }
BOOL PBOpticalCaptureForTesting(id candidate, NSData *key) { return Capture(candidate,key,nil); }
void PBOpticalSetRegisterForTesting(BOOL (*function)(id,NSData *,id)) {OriginalRegister=function;}
void PBOpticalReconnectForTesting(id candidate) {
    PBOpticalAttempt *a=objc_getAssociatedObject(candidate,&AttemptKey);
    if (a) ReconnectIfStuck(a,0);
}
void PBOpticalPollReconnectForTesting(id candidate) {
    PBOpticalAttempt *a=objc_getAssociatedObject(candidate,&AttemptKey);
    if (a) AwaitReconnectDisconnect(a,0);
}
NSString *PBOpticalPhaseForTesting(id candidate) {
    PBOpticalAttempt *a = objc_getAssociatedObject(candidate,&AttemptKey);
    return a ? PhaseName(a.phase) : @"absent";
}
void PBOpticalExpireForTesting(id candidate) { Expire(objc_getAssociatedObject(candidate,&AttemptKey)); }
BOOL PBOpticalOperationalSelectionForTesting(id candidate) {
    PBOpticalAttempt *a=objc_getAssociatedObject(candidate,&AttemptKey);
    return a && OwnsOperationalSelection(a);
}
NSInteger PBOpticalBondReceiptForTesting(id central,NSUUID *uuid){return BondReceiptForCentral(central,uuid);}
id PBOpticalStartPulseForTesting(id candidate,NSTimeInterval interval,unsigned limit){
    return StartPulse(objc_getAssociatedObject(candidate,&AttemptKey),interval,limit);
}
NSDictionary *PBOpticalPulseSnapshotForTesting(id token){
    PBOpticalPulse *p=token;return @{@"ticks":@(atomic_load(&p->ticks)),@"acks":@(atomic_load(&p->acks)),
        @"queued":@(atomic_load(&p->queued)),@"age":@(PulseAge(atomic_load(&p->ackMS)))};
}
void PBOpticalBondTimeoutForTesting(NSTimeInterval timeout){BondReplyTimeout=timeout;}
NSInteger PBOpticalCachedBondForTesting(id candidate,NSTimeInterval age){
    PBOpticalAttempt *a=objc_getAssociatedObject(candidate,&AttemptKey);
    if(age>=0)a.bondReceiptTime=NSProcessInfo.processInfo.systemUptime-age;
    return CachedBondReceipt(a);
}
void PBOpticalObserveForTesting(id manager,id device,NSTimeInterval age) {
    RememberAdvertisement(manager,device,NSProcessInfo.processInfo.systemUptime-age);
}
void PBOpticalFoundForTesting(id block,id device,void (*original)(id,id)) {
    OriginalFound=original;Found(block,device);
}
#endif
