#import <Foundation/Foundation.h>
#import "ControlRelease.h"
#import <objc/runtime.h>
#include <stdbool.h>

static NSUInteger checks;
#define Check(x) do { checks++; if (!(x)) { fprintf(stderr,"control-release FAIL %d: %s\n",__LINE__,#x); exit(1); } } while (0)
static void *QueueKey = &QueueKey;
void PBLog(NSString *message) { (void)message; }

@interface ReleasePeripheral : NSObject
@property(nonatomic) NSInteger state;
@property(nonatomic, strong) NSUUID *identifier;
@end
@implementation ReleasePeripheral @end
// Exact 22B91 layouts. Instrumentation lives in an associated record so it
// cannot accidentally move the fields being validated by production code.
@interface ReleaseSA : NSObject {
@public
    uint8_t _prefix[40];
    NSUInteger _state;
    uint8_t _tail[536];
}
@property(nonatomic) NSUInteger state;
@end
@implementation ReleaseSA
@synthesize state=_state;
@end
@interface ReleaseSessionRecord : NSObject
@property(nonatomic) NSUInteger closeCalls;
@property(nonatomic) BOOL flush;
@property(nonatomic) BOOL ranOnNativeQueue;
@property(nonatomic) BOOL automatic;
@property(nonatomic) NSUInteger cleanups;
@property(nonatomic) BOOL cleanupOnNativeQueue;
@property(nonatomic) BOOL cleanupSawClosedSA;
@property(nonatomic) BOOL cleanupIncomplete;
@property(nonatomic,copy) void (^completion)(id);
@end
@implementation ReleaseSessionRecord @end
static char SessionRecordKey;
static ReleaseSessionRecord *Record(id session) {
    ReleaseSessionRecord *record=objc_getAssociatedObject(session,&SessionRecordKey);
    if (!record) {
        record=[ReleaseSessionRecord new];
        objc_setAssociatedObject(session,&SessionRecordKey,record,OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    return record;
}
@interface ReleaseSession : NSObject {
@public
    uint8_t _prefix[32];
    NSUInteger _state;
    uint8_t _middle[288];
    id _ikeSA;
    uint8_t _reserved[24];
    id _queue;
    uint8_t _tail[24];
}
@property(nonatomic) NSUInteger state;
@property(nonatomic) NSUInteger closeCalls;
@property(nonatomic) BOOL flush;
@property(nonatomic) BOOL ranOnNativeQueue;
@property(nonatomic) BOOL automatic;
@property(nonatomic) NSUInteger cleanups;
@property(nonatomic) BOOL cleanupOnNativeQueue;
@property(nonatomic) BOOL cleanupSawClosedSA;
@property(nonatomic) BOOL cleanupIncomplete;
@property(nonatomic, copy) void (^completion)(id);
- (void)invalidateWithCompletionHandler:(_Bool)flush completionHandler:(void (^)(id))completion;
@end
@implementation ReleaseSession
@synthesize state=_state;
#define RPROP(type,name,Name) \
- (type)name {return Record(self).name;} \
- (void)set##Name:(type)value {Record(self).name=value;}
RPROP(NSUInteger,closeCalls,CloseCalls)
RPROP(BOOL,flush,Flush)
RPROP(BOOL,ranOnNativeQueue,RanOnNativeQueue)
RPROP(BOOL,automatic,Automatic)
RPROP(NSUInteger,cleanups,Cleanups)
RPROP(BOOL,cleanupOnNativeQueue,CleanupOnNativeQueue)
RPROP(BOOL,cleanupSawClosedSA,CleanupSawClosedSA)
RPROP(BOOL,cleanupIncomplete,CleanupIncomplete)
#undef RPROP
- (void (^)(id))completion {return Record(self).completion;}
- (void)setCompletion:(void (^)(id))block {Record(self).completion=block;}
- (void)invalidateWithCompletionHandler:(_Bool)flush completionHandler:(void (^)(id))completion {
    self.closeCalls++;self.flush=flush;
    self.ranOnNativeQueue=dispatch_get_specific(QueueKey)!=NULL;
    self.completion=completion;
    if (self.automatic) dispatch_after(dispatch_time(DISPATCH_TIME_NOW,50*NSEC_PER_MSEC),
        dispatch_get_global_queue(QOS_CLASS_DEFAULT,0),^{
            ((ReleaseSA *)self->_ikeSA).state=3;
            // Real native completion does NOT update the cached Session.state.
            completion(self);
        });
}
@end
@interface ReleaseBadPeripheral : NSObject
- (NSUInteger)state;
- (NSUUID *)identifier;
@end
@implementation ReleaseBadPeripheral
- (NSUInteger)state { return 2; }
- (NSUUID *)identifier { return nil; }
@end
@interface ReleaseCentral : NSObject
@property(nonatomic) NSUInteger cancellations;
@property(nonatomic) BOOL ranOnNativeQueue;
- (void)cancelPeripheralConnection:(id)peripheral;
@end
@implementation ReleaseCentral
- (void)cancelPeripheralConnection:(ReleasePeripheral *)peripheral {
    self.cancellations++;
    self.ranOnNativeQueue = dispatch_get_specific(QueueKey) != NULL;
    peripheral.state = 0;
}
@end

// Same field positions/types as the inspected 22B91 classes. No device APIs.
@interface ReleaseManager : NSObject {
@public
    id _managerConnection, _queue, _info, _pairingTarget, _pairingCandidates;
    id _cbUUIDCandidateMappings, _cbDiscovery, _cbAdvertiser, _centralManager;
    id _pipeManager, _discoveryClient;
}
@end
@implementation ReleaseManager @end
@interface ReleaseCandidate : NSObject {
@public
    bool _active, _ikeSessionControlConnected, _ikeSessionPairingConnected, _pendingClientAuthRequest;
    id _pairingManager, _queue, _candidateInfo, _pairingTarget, _cbDevice;
    id _deviceEndpoint, _peripheral, _pipe;
    void *_pipeChannel, *_pipeInputRing, *_pipeOutputRing;
    id _pipeInputSource, _ikeListener, _ikeSessionControl, _ikeSessionPairing, _ikePacketReceiver;
    NSUInteger _pendingAuthMethod, _requestedAuthMethod, _currentAuthMethod;
    id _pinSalt, _derivedPSKForPairing, _pbkdf2Group;
}
@end
@implementation ReleaseCandidate @end

static void CleanupPipe(id object) {
    ReleaseCandidate *candidate=object;
    ReleaseSession *session=candidate->_ikeSessionControl;
    session.cleanups++;
    session.cleanupOnNativeQueue=dispatch_get_specific(QueueKey)!=NULL;
    session.cleanupSawClosedSA=((ReleaseSA *)session->_ikeSA).state==3;
    candidate->_pipe=nil;candidate->_pipeChannel=NULL;
    candidate->_pipeInputRing=NULL;candidate->_pipeOutputRing=NULL;candidate->_pipeInputSource=nil;
    candidate->_ikeListener=nil;candidate->_ikeSessionControl=nil;candidate->_ikeSessionPairing=nil;
    candidate->_ikeSessionControlConnected=false;candidate->_ikeSessionPairingConnected=false;
    if (!session.cleanupIncomplete) candidate->_ikePacketReceiver=nil;
    candidate->_requestedAuthMethod=0;candidate->_currentAuthMethod=0;
}

static ReleaseCandidate *Ready(void) {
    ReleaseCandidate *candidate = [ReleaseCandidate new];
    ReleaseManager *manager = [ReleaseManager new];
    ReleasePeripheral *peripheral = [ReleasePeripheral new];
    peripheral.state = 2; peripheral.identifier = NSUUID.UUID;
    manager->_centralManager = [ReleaseCentral new];
    dispatch_queue_t queue = dispatch_queue_create("control-release-test-native-queue", DISPATCH_QUEUE_SERIAL);
    dispatch_queue_set_specific(queue, QueueKey, QueueKey, NULL);
    candidate->_queue = queue;
    candidate->_pairingManager = manager; candidate->_peripheral = peripheral;
    candidate->_pipe=[NSObject new];candidate->_pipeInputSource=[NSObject new];
    candidate->_ikeListener=[NSObject new];candidate->_ikePacketReceiver=[NSObject new];
    // Regression from the real 22B91 trace: legacy flag stays false while
    // native IKE state is Connected and the auth-method request succeeded.
    candidate->_active = true; candidate->_ikeSessionControlConnected = false;
    ReleaseSession *session = [ReleaseSession new]; session.state = 2; session.automatic=YES;
    ReleaseSA *sa=[ReleaseSA new];sa.state=2;session->_ikeSA=sa;
    session->_queue=queue;
    candidate->_currentAuthMethod = 1; candidate->_ikeSessionControl = session;
    return candidate;
}
static ReleaseCentral *CentralFor(ReleaseCandidate *candidate) {
    return ((ReleaseManager *)candidate->_pairingManager)->_centralManager;
}
static void Drain(NSArray<ReleaseCandidate *> *candidates) {
    dispatch_group_t group = dispatch_group_create();
    for (ReleaseCandidate *candidate in candidates) {
        if (!candidate->_queue) continue;
        dispatch_group_enter(group);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 700 * NSEC_PER_MSEC),
                       (dispatch_queue_t)candidate->_queue, ^{ dispatch_group_leave(group); });
    }
    Check(dispatch_group_wait(group, dispatch_time(DISPATCH_TIME_NOW, 2*NSEC_PER_SEC)) == 0);
}

int main(void) { @autoreleasepool {
    Check(PBInstallControlRelease(ReleaseCandidate.class, ReleaseManager.class, ReleaseCentral.class, ReleasePeripheral.class, ReleaseSession.class, ReleaseSA.class) != nil);
    PBControlReleaseSetPipeCleanupForTesting(CleanupPipe);
    Check(PBInstallControlRelease(NSObject.class, ReleaseManager.class, ReleaseCentral.class, ReleasePeripheral.class, ReleaseSession.class, ReleaseSA.class) != nil);
    Check(PBInstallControlRelease(ReleaseCandidate.class, ReleaseManager.class, ReleaseCentral.class, ReleaseBadPeripheral.class, ReleaseSession.class, ReleaseSA.class) != nil);
    Check(PBInstallControlRelease(ReleaseCandidate.class, ReleaseManager.class, ReleaseCentral.class, ReleasePeripheral.class, NSObject.class, ReleaseSA.class) != nil);
    Check(PBInstallControlRelease(ReleaseCandidate.class, ReleaseManager.class, ReleaseCentral.class, ReleasePeripheral.class, ReleaseSession.class, NSObject.class) != nil);
    Check(PBInstallControlRelease(ReleaseCandidate.class, ReleaseManager.class, ReleaseCentral.class, ReleasePeripheral.class, ReleaseSession.class, ReleaseSA.class) == nil);
    NSMutableArray<ReleaseCandidate *> *cases = [NSMutableArray new];
    for (NSUInteger i=0; i<19; i++) [cases addObject:Ready()];
    cases[1]->_currentAuthMethod = 0;
    cases[2]->_pendingClientAuthRequest = true;
    cases[3]->_requestedAuthMethod = 1;
    cases[4]->_pendingAuthMethod = 1;
    cases[5]->_pairingTarget = [NSObject new];
    cases[6]->_ikeSessionPairing = [NSObject new];
    cases[7]->_derivedPSKForPairing = [NSObject new];
    cases[8]->_ikeSessionPairingConnected = true;
    ((ReleaseManager *)cases[9]->_pairingManager)->_pairingTarget = [NSObject new];
    ((ReleasePeripheral *)cases[10]->_peripheral).state = 1;
    cases[11]->_ikeSessionControl = nil;
    cases[12]->_active = false;
    cases[14]->_queue = nil;
    // The obsolete flag must not authorize cancelling a non-connected SA.
    cases[15]->_ikeSessionControlConnected = true;
    ((ReleaseSession *)cases[15]->_ikeSessionControl).state = 1;
    cases[16]->_ikeSessionControl = [NSObject new];
    ((ReleaseSession *)cases[17]->_ikeSessionControl)->_queue=dispatch_queue_create("wrong-native-queue",DISPATCH_QUEUE_SERIAL);
    cases[18]->_pipe=nil;
    // Native work is asynchronous: completion after receivePacketData returns.
    cases[13]->_currentAuthMethod = 0;
    ReleaseCandidate *delayed = cases[13];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 150*NSEC_PER_MSEC),
                   (dispatch_queue_t)delayed->_queue, ^{ delayed->_currentAuthMethod = 1; });
    ReleaseSession *first=cases[0]->_ikeSessionControl;
    for (ReleaseCandidate *candidate in cases) {
        PBArmControlRelease(candidate);
        PBConsiderControlRelease(candidate);
        PBConsiderControlRelease(candidate); // repeated packets must coalesce
    }
    Drain(cases);
    Check(CentralFor(cases[0]).cancellations == 1);
    Check(CentralFor(cases[0]).ranOnNativeQueue);
    Check(first.closeCalls==1 && !first.flush && first.ranOnNativeQueue);
    Check(first.state==2 && ((ReleaseSA *)first->_ikeSA).state==3);
    Check(first.cleanups==1 && first.cleanupOnNativeQueue && first.cleanupSawClosedSA);
    Check(!cases[0]->_pipe && !cases[0]->_ikeSessionControl && !cases[0]->_ikePacketReceiver);
    Check(CentralFor(delayed).cancellations == 1);
    Check(CentralFor(delayed).ranOnNativeQueue);
    for (NSUInteger i=1; i<13; i++) Check(CentralFor(cases[i]).cancellations == 0);
    Check(CentralFor(cases[14]).cancellations == 0);
    Check(CentralFor(cases[15]).cancellations == 0);
    Check(CentralFor(cases[16]).cancellations == 0);
    Check(CentralFor(cases[17]).cancellations == 0);
    Check(((ReleaseSession *)cases[17]->_ikeSessionControl).closeCalls==0);
    Check(CentralFor(cases[18]).cancellations==0 && ((ReleaseSession *)cases[18]->_ikeSessionControl).closeCalls==0);
    ((ReleasePeripheral *)cases[0]->_peripheral).state=2;
    Check(!PBClaimReleasedControlReconnect(cases[0],[ReleasePeripheral new]));
    cases[0]->_pipe=[NSObject new];Check(!PBClaimReleasedControlReconnect(cases[0],cases[0]->_peripheral));cases[0]->_pipe=nil;
    Check(PBClaimReleasedControlReconnect(cases[0],cases[0]->_peripheral));
    Check(!PBClaimReleasedControlReconnect(cases[0],cases[0]->_peripheral));
    PBConsiderControlRelease(cases[0]);
    Drain(@[cases[0]]);
    Check(CentralFor(cases[0]).cancellations == 1);
    // Fresh stream can arm again; finished work from an older stream is ignored.
    ((ReleasePeripheral *)cases[0]->_peripheral).state = 2;
    first.state=2;
    ((ReleaseSA *)first->_ikeSA).state=2;
    cases[0]->_ikeSessionControl=first;cases[0]->_currentAuthMethod=1;
    cases[0]->_pipe=[NSObject new];cases[0]->_ikePacketReceiver=[NSObject new];
    PBArmControlRelease(cases[0]); PBConsiderControlRelease(cases[0]);
    Drain(@[cases[0]]);
    Check(CentralFor(cases[0]).cancellations == 2);
    Check(first.closeCalls==2);
    Check(first.cleanups==2);
    ((ReleasePeripheral *)cases[0]->_peripheral).state=2;
    Check(PBClaimReleasedControlReconnect(cases[0],cases[0]->_peripheral));

    // Regression: physical teardown must not precede native Delete completion.
    // Each callback below may arrive on a different queue, as the API permits.
    NSMutableArray<ReleaseCandidate *> *closing=[NSMutableArray new];
    for (NSUInteger i=0;i<24;i++) {
        ReleaseCandidate *candidate=Ready();
        ((ReleaseSession *)candidate->_ikeSessionControl).automatic=NO;
        [closing addObject:candidate];
        PBArmControlRelease(candidate);PBConsiderControlRelease(candidate);
    }
    Drain(closing);
    for (ReleaseCandidate *candidate in closing) {
        ReleaseSession *session=candidate->_ikeSessionControl;
        Check(session.closeCalls==1 && session.ranOnNativeQueue && !session.flush);
        Check(CentralFor(candidate).cancellations==0);
        Check(((ReleasePeripheral *)candidate->_peripheral).state==2);
    }
    NSMutableArray<ReleaseSession *> *sessions=[NSMutableArray new];
    for (ReleaseCandidate *candidate in closing) [sessions addObject:candidate->_ikeSessionControl];
    closing[1]->_pairingTarget=[NSObject new];
    ((ReleaseManager *)closing[2]->_pairingManager)->_pairingTarget=[NSObject new];
    closing[3]->_ikeSessionPairing=[NSObject new];
    closing[4]->_ikeSessionControl=[ReleaseSession new];
    closing[5]->_peripheral=[ReleasePeripheral new];
    ((ReleasePeripheral *)closing[6]->_peripheral).state=0;
    // 7: wrong session; 8: actual SA still Connected despite cached state 3.
    ((ReleaseManager *)closing[9]->_pairingManager)->_centralManager=[ReleaseCentral new];
    closing[10]->_requestedAuthMethod=1;
    ((ReleasePeripheral *)closing[11]->_peripheral).identifier=NSUUID.UUID;
    // 12: old ticket callback after rearm must not affect the new stream.
    PBArmControlRelease(closing[12]);
    // 13: missing SA cannot prove completion; 15: cached state 0, real state 3.
    sessions[13]->_ikeSA=nil;
    ReleaseSA *replacement=[ReleaseSA new];replacement.state=3;
    sessions[16]->_ikeSA=replacement;
    sessions[17]->_ikeSA=[NSObject new];
    sessions[19]->_queue=dispatch_queue_create("changed-native-queue",DISPATCH_QUEUE_SERIAL);
    closing[20]->_pipe=[NSObject new];
    closing[21]->_ikePacketReceiver=[NSObject new];
    sessions[22].cleanupIncomplete=YES;
    closing[23]->_pipe=nil;
    // 14: leave pending until after the production five-second deadline.
    for (NSUInteger i=0;i<24;i++) {
        if (i==14) continue;
        ReleaseSession *session=sessions[i];session.state=i==15 ? 0 : i==8 ? 3 : 2;
        if ([session->_ikeSA isKindOfClass:ReleaseSA.class])
            ((ReleaseSA *)session->_ikeSA).state=i==8 ? 2 : i==18 ? 1 : 3;
        session.completion(i==7 ? [NSObject new] : session);
    }
    Drain(closing);
    for (NSUInteger i=0;i<24;i++)
        Check(CentralFor(closing[i]).cancellations==((i==0 || i==15) ? 1 : 0));
    Check(sessions[0].cleanups==1 && sessions[15].cleanups==1 && sessions[22].cleanups==1);
    for (NSUInteger i=1;i<24;i++) if (i!=15 && i!=22) Check(sessions[i].cleanups==0);
    ((ReleasePeripheral *)closing[22]->_peripheral).state=2;
    Check(!PBClaimReleasedControlReconnect(closing[22],closing[22]->_peripheral));
    // Duplicate completion cannot cancel a new physical connection.
    ((ReleasePeripheral *)closing[0]->_peripheral).state=2;
    sessions[0].completion(sessions[0]);
    Drain(@[closing[0]]);
    Check(CentralFor(closing[0]).cancellations==1);
    dispatch_semaphore_t deadline=dispatch_semaphore_create(0);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,4*NSEC_PER_SEC),dispatch_get_global_queue(QOS_CLASS_DEFAULT,0),^{
        dispatch_semaphore_signal(deadline);
    });
    Check(dispatch_semaphore_wait(deadline,dispatch_time(DISPATCH_TIME_NOW,5*NSEC_PER_SEC))==0);
    ((ReleaseSA *)sessions[14]->_ikeSA).state=3;sessions[14].completion(sessions[14]);
    Drain(@[closing[14]]);
    Check(CentralFor(closing[14]).cancellations==0);
    __weak ReleaseCandidate *weakCandidate;
    ReleaseCentral *releasedCentral;
    @autoreleasepool {
        ReleaseCandidate *temporary = Ready(); weakCandidate = temporary;
        releasedCentral = CentralFor(temporary);
        PBArmControlRelease(temporary); PBConsiderControlRelease(temporary);
    }
    Check(weakCandidate == nil);
    Drain(@[cases[0]]);
    Check(releasedCentral.cancellations == 0);
    fprintf(stdout,"PASS: %lu control release checks (native Delete and pipe cleanup, stale/replaced owners, cleanup postconditions, deadlines)\n",(unsigned long)checks);
} return 0; }
