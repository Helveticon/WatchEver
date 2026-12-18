#import "ControlRelease.h"
#import "Guard.h"
#import <objc/runtime.h>
#include <CommonCrypto/CommonDigest.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#endif

extern void PBLog(NSString *message);

@protocol PBControlPeripheralAPI <NSObject>
- (NSInteger)state;
- (NSUUID *)identifier;
@end
@protocol PBControlIKEAPI <NSObject>
- (NSUInteger)state;
- (void)invalidateWithCompletionHandler:(BOOL)flush completionHandler:(void (^)(id))completion;
@end
@interface NSObject (PBControlBluetoothAPI)
- (void)cancelPeripheralConnection:(id)peripheral;
@end

static Class CandidateClass, ManagerClass, CentralClass, PeripheralClass, SessionClass, IKESAClass;
static Ivar Active, ControlConnected, PairingConnected, PendingClient;
static Ivar Manager, Queue, Target, Peripheral, ControlSession, PairingSession;
static Ivar PendingMethod, RequestedMethod, CurrentMethod, DerivedPSK;
static Ivar ManagerTarget, Central;
static Ivar SessionSA, SAState, SessionQueue;
static Ivar Pipe, Receiver, Listener, InputSource;
static char TicketKey;
static void (*NativePipeCleanup)(id);

#if defined(PB_CONTROL_RELEASE_TESTING)
void PBControlReleaseSetPipeCleanupForTesting(void (*cleanup)(id)) { NativePipeCleanup=cleanup; }
#else
NSString *PBPrepareControlReleaseNative(const struct mach_header_64 *owner) {
    const size_t rva=0x106d00,length=188;
    const char *expected="27fe7a448b1005da6e6e270827f45fcc157336cc3f7ad7fbea8a302dd104e06e";
    uintptr_t address=(uintptr_t)owner+rva;
    if (!owner || !PBCodeRangeIsMapped(owner,address,length)) return @"native pipe cleanup outside executable TEXT";
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    CC_SHA256((const void *)address,(CC_LONG)length,digest);
#pragma clang diagnostic pop
    char actual[65];for (NSUInteger i=0;i<32;i++) snprintf(actual+i*2,3,"%02x",digest[i]);
    if (strcmp(actual,expected)) return @"native pipe cleanup fingerprint differs";
    void *function=(void *)address;
#if __has_feature(ptrauth_calls)
    function=ptrauth_sign_unauthenticated(function,ptrauth_key_function_pointer,0);
#endif
    NativePipeCleanup=(void (*)(id))function;
    return nil;
}
#endif

@interface PBControlReleaseTicket : NSObject
@property(nonatomic, weak) id candidate;
@property(nonatomic) BOOL scheduled;
@property(nonatomic) BOOL finished;
@property(nonatomic) NSUInteger attempts;
@property(nonatomic) BOOL closing;
@property(nonatomic) BOOL released;
@property(nonatomic) BOOL reconnectClaimed;
@property(nonatomic, weak) id session;
@property(nonatomic, weak) id ikeSA;
@property(nonatomic, weak) id pipe;
@property(nonatomic, weak) id receiver;
@property(nonatomic, weak) id manager;
@property(nonatomic, weak) id peripheral;
@property(nonatomic, weak) id central;
@property(nonatomic) NSUUID *peripheralUUID;
@property(nonatomic) dispatch_queue_t queue;
@end
@implementation PBControlReleaseTicket @end

static BOOL ReadBool(id object, Ivar ivar) {
    bool value = false;
    memcpy(&value, (const uint8_t *)(__bridge const void *)object + ivar_getOffset(ivar), sizeof(value));
    return value;
}
static NSUInteger ReadNumber(id object, Ivar ivar) {
    NSUInteger value = 0;
    memcpy(&value, (const uint8_t *)(__bridge const void *)object + ivar_getOffset(ivar), sizeof(value));
    return value;
}

static Ivar CheckedIvar(Class cls, const char *name, ptrdiff_t offset, char type) {
    Ivar ivar = class_getInstanceVariable(cls, name);
    return ivar && ivar_getOffset(ivar) == offset && ivar_getTypeEncoding(ivar)[0] == type ? ivar : NULL;
}

NSString *PBInstallControlRelease(Class candidate, Class manager, Class central, Class peripheral, Class session, Class ikeSA) {
    if (CandidateClass) return @"control release already configured";
    if (!NativePipeCleanup) return @"native pipe cleanup not verified";
    if (!candidate || !manager || !central || !peripheral || !session || !ikeSA)
        return @"control release classes unavailable";
    if (!objc_getClass("OS_dispatch_queue")) return @"control release native queue class unavailable";
    if (class_getInstanceSize(candidate) != 192 || class_getInstanceSize(manager) != 96)
        return @"control release class size differs from 22B91";
    if (class_getInstanceSize(session)!=400 || class_getInstanceSize(ikeSA)!=592)
        return @"control release native IKE layout size differs from 22B91";
#define FIELD(variable, cls, name, offset, type) \
    variable = CheckedIvar(cls, name, offset, type); \
    if (!variable) return [NSString stringWithFormat:@"control release ivar mismatch: %s", name]
    FIELD(Active, candidate, "_active", 8, 'B');
    FIELD(ControlConnected, candidate, "_ikeSessionControlConnected", 9, 'B');
    FIELD(PairingConnected, candidate, "_ikeSessionPairingConnected", 10, 'B');
    FIELD(PendingClient, candidate, "_pendingClientAuthRequest", 11, 'B');
    FIELD(Manager, candidate, "_pairingManager", 16, '@');
    FIELD(Queue, candidate, "_queue", 24, '@');
    FIELD(Target, candidate, "_pairingTarget", 40, '@');
    FIELD(Peripheral, candidate, "_peripheral", 64, '@');
    FIELD(Pipe, candidate, "_pipe", 72, '@');
    FIELD(InputSource, candidate, "_pipeInputSource", 104, '@');
    FIELD(Listener, candidate, "_ikeListener", 112, '@');
    FIELD(ControlSession, candidate, "_ikeSessionControl", 120, '@');
    FIELD(PairingSession, candidate, "_ikeSessionPairing", 128, '@');
    FIELD(Receiver, candidate, "_ikePacketReceiver", 136, '@');
    FIELD(PendingMethod, candidate, "_pendingAuthMethod", 144, 'Q');
    FIELD(RequestedMethod, candidate, "_requestedAuthMethod", 152, 'Q');
    FIELD(CurrentMethod, candidate, "_currentAuthMethod", 160, 'Q');
    FIELD(DerivedPSK, candidate, "_derivedPSKForPairing", 176, '@');
    FIELD(ManagerTarget, manager, "_pairingTarget", 32, '@');
    FIELD(Central, manager, "_centralManager", 72, '@');
    FIELD(SessionSA, session, "_ikeSA", 336, '@');
    FIELD(SessionQueue, session, "_queue", 368, '@');
    FIELD(SAState, ikeSA, "_state", 48, 'Q');
#undef FIELD
    Method cancel = class_getInstanceMethod(central, @selector(cancelPeripheralConnection:));
    Method state = class_getInstanceMethod(peripheral, @selector(state));
    Method identifier = class_getInstanceMethod(peripheral, @selector(identifier));
    Method sessionState = class_getInstanceMethod(session, @selector(state));
    Method close = class_getInstanceMethod(session, @selector(invalidateWithCompletionHandler:completionHandler:));
    if (!cancel || strcmp(method_getTypeEncoding(cancel), "v24@0:8@16") ||
        !state || strcmp(method_getTypeEncoding(state), "q16@0:8") ||
        !identifier || strcmp(method_getTypeEncoding(identifier), "@16@0:8"))
        return @"control release Bluetooth API signature mismatch";
    if (!sessionState || strcmp(method_getTypeEncoding(sessionState), "Q16@0:8"))
        return @"control release native IKE state API signature mismatch";
    if (!close || strcmp(method_getTypeEncoding(close), "v28@0:8B16@?20"))
        return @"control release native IKE teardown API signature mismatch";
    CandidateClass = candidate; ManagerClass = manager;
    CentralClass = central; PeripheralClass = peripheral;
    SessionClass = session;
    IKESAClass = ikeSA;
    return nil;
}

static NSUInteger NativeControlState(id candidate) {
    id session = object_getIvar(candidate, ControlSession);
    return [session isKindOfClass:SessionClass] ? [(id<PBControlIKEAPI>)session state] : NSUIntegerMax;
}

static id NativeSA(id session,id queue) {
    if (!queue || ![session isKindOfClass:SessionClass] || class_getInstanceSize(object_getClass(session))!=400 ||
        object_getIvar(session,SessionQueue)!=queue) return nil;
    id sa=object_getIvar(session,SessionSA);
    return [sa isKindOfClass:IKESAClass] && class_getInstanceSize(object_getClass(sa))==592 ? sa : nil;
}

static NSUInteger NativeSAState(id session,id queue) {
    id sa=NativeSA(session,queue);
    return sa ? ReadNumber(sa,SAState) : NSUIntegerMax;
}

static NSString *StateSnapshot(id candidate) {
    NSUInteger state = NativeControlState(candidate);
    NSString *description = state == NSUIntegerMax ? @"unavailable" :
        [NSString stringWithFormat:@"%lu", (unsigned long)state];
    return [NSString stringWithFormat:@"ikeState=%@ controlFlag=%u auth=%lu pending=%lu requested=%lu pendingClient=%u",
        description, ReadBool(candidate, ControlConnected),
        (unsigned long)ReadNumber(candidate, CurrentMethod),
        (unsigned long)ReadNumber(candidate, PendingMethod),
        (unsigned long)ReadNumber(candidate, RequestedMethod), ReadBool(candidate, PendingClient)];
}

void PBArmControlRelease(id candidate) {
    if (!CandidateClass || object_getClass(candidate) != CandidateClass) return;
    @synchronized(candidate) {
        PBControlReleaseTicket *old = objc_getAssociatedObject(candidate, &TicketKey);
        old.finished = YES;
        PBControlReleaseTicket *ticket = [PBControlReleaseTicket new];
        ticket.candidate = candidate;
        objc_setAssociatedObject(candidate, &TicketKey, ticket, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
}

// All checks and mutations run on the candidate's native serial queue.
static BOOL PairingIdle(id candidate) {
    if (!ReadBool(candidate, Active)) {
        PBLog(@"Control release skipped: candidate is inactive");
        return NO;
    }
    if (object_getIvar(candidate, Target) ||
        object_getIvar(candidate, PairingSession) || object_getIvar(candidate, DerivedPSK) ||
        ReadBool(candidate, PairingConnected)) {
        PBLog(@"Control release skipped: candidate pairing is already in flight");
        return NO;
    }
    id manager = object_getIvar(candidate, Manager);
    if (object_getClass(manager) != ManagerClass || object_getIvar(manager, ManagerTarget)) {
        PBLog(@"Control release skipped: manager missing or pairing target already assigned");
        return NO;
    }
    return YES;
}

// The native API's completion receives the finished session, not an NSError.
// It runs after Delete processing/reset. It can also follow a native timeout,
// so this message must never claim a peer ACK or successful Watch pairing.
static void FinishClose(PBControlReleaseTicket *ticket,id completed) {
    id candidate=ticket.candidate;
    if (!candidate) return;
    @synchronized(candidate) {
        if (ticket.finished || !ticket.closing || objc_getAssociatedObject(candidate,&TicketKey)!=ticket) return;
        ticket.finished=YES;
        id session=ticket.session,manager=ticket.manager,peripheral=ticket.peripheral;
        id pipe=ticket.pipe;
        if (!session || completed!=session || object_getIvar(candidate,ControlSession)!=session ||
            !pipe || object_getIvar(candidate,Pipe)!=pipe || object_getIvar(candidate,Receiver)!=ticket.receiver ||
            object_getIvar(candidate,Manager)!=manager || object_getIvar(candidate,Peripheral)!=peripheral ||
            !manager || !peripheral || object_getIvar(candidate,Queue)!=ticket.queue || !PairingIdle(candidate) ||
            ReadBool(candidate,PendingClient) || ReadNumber(candidate,CurrentMethod)!=1 ||
            ReadNumber(candidate,PendingMethod) || ReadNumber(candidate,RequestedMethod)) {
            PBLog(@"Control release skipped: native teardown ownership changed; Bluetooth connection preserved");
            return;
        }
        // invalidate completion changes IKESA._state without reportState().
        // Session.state is just the cached last-reported value on 22B91 and
        // normally remains Connected here. Never use that cache as closure proof.
        NSUInteger cached=[(id<PBControlIKEAPI>)session state],native=NativeSAState(session,ticket.queue);
        BOOL sameSA=ticket.ikeSA && NativeSA(session,ticket.queue)==ticket.ikeSA;
        id central=object_getIvar(manager,Central);
        BOOL validPeripheral=[peripheral isKindOfClass:PeripheralClass];
        NSInteger peripheralState=validPeripheral ? [(id<PBControlPeripheralAPI>)peripheral state] : -1;
        BOOL uuidMatches=validPeripheral && [[(id<PBControlPeripheralAPI>)peripheral identifier] isEqual:ticket.peripheralUUID];
        if (!sameSA || native!=3 || central!=ticket.central || ![central isKindOfClass:CentralClass] ||
            peripheralState!=2 || !uuidMatches) {
            PBLog([NSString stringWithFormat:@"Control release skipped: native teardown state/binding mismatch (cachedState=%lu nativeSAState=%lu sameSA=%u centralSame=%u peripheralState=%ld UUIDMatches=%u); no cancellation",
                (unsigned long)cached,(unsigned long)native,sameSA,central==ticket.central,
                (long)peripheralState,uuidMatches]);
            return;
        }
        // Same native cleanup used by the genuine pipeDidDisconnect handler.
        // CancelPeripheralConnection alone does not guarantee a pipe event when
        // another Bluetooth client still owns the encrypted physical link.
        NativePipeCleanup(candidate);
        if (object_getIvar(candidate,Pipe) || object_getIvar(candidate,ControlSession) ||
            object_getIvar(candidate,PairingSession) || object_getIvar(candidate,Receiver) ||
            object_getIvar(candidate,Listener) || object_getIvar(candidate,InputSource) ||
            object_getIvar(candidate,Peripheral)!=peripheral || object_getIvar(candidate,Manager)!=manager ||
            object_getIvar(manager,Central)!=central || !ReadBool(candidate,Active) ||
            object_getIvar(candidate,Target) || object_getIvar(manager,ManagerTarget)) {
            PBLog(@"Control release skipped: native pipe cleanup postconditions differ; no peripheral cancellation");return;
        }
        PBLog([NSString stringWithFormat:@"Control release: native IKE teardown completed (nativeSAState=3 cachedState=%lu); native candidate pipe cleanup completed; cancelling selected control peripheral",(unsigned long)cached]);
        ticket.released=YES;
        [central cancelPeripheralConnection:peripheral];
    }
}

BOOL PBClaimReleasedControlReconnect(id candidate,id peripheral) {
    if (!CandidateClass || object_getClass(candidate)!=CandidateClass || ![peripheral isKindOfClass:PeripheralClass]) return NO;
    @synchronized(candidate) {
        PBControlReleaseTicket *ticket=objc_getAssociatedObject(candidate,&TicketKey);
        id manager=object_getIvar(candidate,Manager);
        if (!ticket.finished || !ticket.released || ticket.reconnectClaimed || ticket.candidate!=candidate ||
            !ReadBool(candidate,Active) || manager!=ticket.manager || object_getClass(manager)!=ManagerClass ||
            object_getIvar(manager,Central)!=ticket.central || object_getIvar(candidate,Queue)!=ticket.queue ||
            object_getIvar(candidate,Peripheral)!=peripheral || peripheral!=ticket.peripheral ||
            ![[(id<PBControlPeripheralAPI>)peripheral identifier] isEqual:ticket.peripheralUUID] ||
            [(id<PBControlPeripheralAPI>)peripheral state]!=2 || object_getIvar(candidate,Pipe) ||
            object_getIvar(candidate,ControlSession) || object_getIvar(candidate,PairingSession) ||
            object_getIvar(candidate,Receiver) || object_getIvar(candidate,DerivedPSK)) return NO;
        ticket.reconnectClaimed=YES;return YES;
    }
}

static BOOL ReleaseIfReady(id candidate,PBControlReleaseTicket *ticket,dispatch_queue_t queue) {
    if (!PairingIdle(candidate)) return YES;
    id manager=object_getIvar(candidate,Manager);
    // 22B91's initiator callback tests NEIKEv2Session.state directly. Its
    // _ikeSessionControlConnected ivar is not set on that successful path.
    // A clear legacy flag therefore cannot disprove an authenticated live SA.
    if (NativeControlState(candidate) != 2 || NativeSAState(object_getIvar(candidate,ControlSession),queue)!=2 ||
        ReadBool(candidate, PendingClient) || ReadNumber(candidate, CurrentMethod) != 1 ||
        ReadNumber(candidate, PendingMethod) || ReadNumber(candidate, RequestedMethod)) return NO;
    id central = object_getIvar(manager, Central);
    id<PBControlPeripheralAPI> peripheral = object_getIvar(candidate, Peripheral);
    if (![central isKindOfClass:CentralClass] || ![peripheral isKindOfClass:PeripheralClass]) {
        PBLog(@"Control release skipped: native Bluetooth object classes differ");
        return YES;
    }
    // CBPeripheralStateConnected is 2 in the SDK. A connecting/disconnected
    // peripheral must never be cancelled by this experiment.
    if ([peripheral state] != 2 || ![[peripheral identifier] isKindOfClass:NSUUID.class]) {
        PBLog([NSString stringWithFormat:@"Control release skipped: peripheral state %ld", (long)[peripheral state]]);
        return YES;
    }
    id<PBControlIKEAPI> session=object_getIvar(candidate,ControlSession);
    id pipe=object_getIvar(candidate,Pipe);
    if (!pipe) {PBLog(@"Control release skipped: authenticated control pipe missing");return YES;}
    ticket.closing=YES;ticket.session=session;ticket.manager=manager;ticket.peripheral=peripheral;
    ticket.pipe=pipe;ticket.receiver=object_getIvar(candidate,Receiver);
    ticket.queue=queue;ticket.ikeSA=NativeSA(session,queue);
    ticket.central=central;ticket.peripheralUUID=[[peripheral identifier] copy];
    PBLog([NSString stringWithFormat:@"Control release: native auth method 1 completed; closing IKE before cancelling control peripheral %@",
                                     [peripheral identifier]]);
    // 22B91 invalidate(false, callback) creates a Delete context with response=YES.
    // Keeping the pipe alive allows authenticated Delete/ACK traffic to finish.
    // The former cancel-first order stranded the watch on the control SPI.
    [session invalidateWithCompletionHandler:NO completionHandler:^(id completed) {
        dispatch_async(queue,^{ FinishClose(ticket,completed); });
    }];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,5*NSEC_PER_SEC),queue,^{
        id live=ticket.candidate;
        if (!live) return;
        @synchronized(live) {
            if (ticket.finished || objc_getAssociatedObject(live,&TicketKey)!=ticket) return;
            ticket.finished=YES;
            PBLog(@"Control release skipped: native IKE teardown deadline reached; Bluetooth connection preserved");
        }
    });
    return YES;
}

static void Poll(PBControlReleaseTicket *ticket, dispatch_queue_t queue) {
    id candidate = ticket.candidate;
    if (!candidate) return;
    @synchronized(candidate) {
        if (ticket.finished || objc_getAssociatedObject(candidate, &TicketKey) != ticket) return;
        if (ReleaseIfReady(candidate,ticket,queue)) {
            if (!ticket.closing) ticket.finished=YES;
            return;
        }
        if (++ticket.attempts >= 5) {
            ticket.finished = YES;
            PBLog([@"Control release skipped: native successful idle-control state was not observed; "
                    stringByAppendingString:StateSnapshot(candidate)]);
            return;
        }
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 100 * NSEC_PER_MSEC), queue, ^{ Poll(ticket, queue); });
}

void PBConsiderControlRelease(id candidate) {
    if (!CandidateClass || object_getClass(candidate) != CandidateClass) return;
    id nativeQueue = object_getIvar(candidate, Queue);
    Class queueClass = objc_getClass("OS_dispatch_queue");
    if (!queueClass || ![nativeQueue isKindOfClass:queueClass]) {
        PBLog(@"Control release skipped: candidate native queue is unavailable");
        return;
    }
    PBControlReleaseTicket *ticket;
    @synchronized(candidate) {
        ticket = objc_getAssociatedObject(candidate, &TicketKey);
        if (!ticket || ticket.finished || ticket.scheduled) return;
        ticket.scheduled = YES;
    }
    dispatch_queue_t queue = (dispatch_queue_t)nativeQueue;
    // receivePacketData enqueues native IKE handling. Check its result later on
    // the native candidate queue rather than assuming delivery implies success.
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 100 * NSEC_PER_MSEC), queue, ^{ Poll(ticket, queue); });
}
