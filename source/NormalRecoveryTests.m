#import "NormalRecovery.h"
#include <stdio.h>
static NSUInteger Checks;
#define CHECK(v) do{Checks++;if(!(v)){fprintf(stderr,"FAIL normal recovery line %d: %s\n",__LINE__,#v);return 1;}}while(0)
static NSMutableArray<NSString *> *Messages;
void PBLog(NSString *s){[Messages addObject:s];}
@interface NPeer:NSObject
@property(nonatomic,strong) NSUUID *identifier;
@property NSInteger state;
@end
@implementation NPeer @end
@interface NCentral:NSObject
@property(nonatomic,strong) id reply;
@property NSUInteger cancels,connects,queries;
@end
@implementation NCentral
- (id)sendSyncMsg:(uint16_t)m args:(id)args{NSCAssert(m==10 && !args,@"native receipt");self.queries++;return self.reply;}
- (void)cancelPeripheralConnection:(NPeer *)p force:(BOOL)force{NSCAssert(force,@"force must be explicit");self.cancels++;p.state=3;}
- (void)connectPeripheral:(NPeer *)p options:(id)options{NSCAssert(!options && p.state==0,@"disconnected selected peer");self.connects++;p.state=1;}
@end
static NSUInteger EndpointCalls,WithdrawalCalls,CallbackCalls,NativeRegistrationCalls;
static id LastEndpoint,LastOptions;static NSInteger LastType,LastPriority;
@interface NEndpointManager:NSObject { @public id _pipes; }
- (void)registerEndpoint:(id)endpoint type:(NSInteger)type priority:(NSInteger)priority options:(id)options;
- (void)unregisterEndpoint:(NSString *)endpoint;
@end
@implementation NEndpointManager
- (id)init{if((self=[super init]))_pipes=[NSMutableDictionary new];return self;}
- (void)registerEndpoint:(id)endpoint type:(NSInteger)type priority:(NSInteger)priority options:(id)options {
    EndpointCalls++;LastEndpoint=endpoint;LastType=type;LastPriority=priority;LastOptions=options;
}
- (void)unregisterEndpoint:(NSString *)endpoint{NSCAssert([endpoint isEqual:@"com.apple.terminusLink"],@"primary endpoint only");WithdrawalCalls++;}
@end
@interface NRegistration:NSObject { @public uint8_t _state,_flags;id _connectedPipes; } @end
@implementation NRegistration @end
@interface NManager:NSObject { @public id _centralManager,_queue,_peripherals,_links,_pipeManager,_pipeRegistrations,_p2pPipeRegistrations;_Bool _shouldUseClientServerEndpointTypes,_hasEnabledDevicesUsingClientServer,_hasEnabledDevicesUsingP2P; } @end
@implementation NManager @end
@interface NConductor:NSObject { @public id _nrUUID,_queue,_availableLinks,_primaryLink; } @end
@implementation NConductor @end
@interface NRoot:NSObject { @public id _bluetoothManager,_conductors,_queue; } @end
@implementation NRoot @end
static void NativeRegistration(id object,NSInteger priority,BOOL p2p) {
    NManager *manager=object;NRegistration *r=manager->_pipeRegistrations[@1];
    NSCAssert(priority==1 && !p2p && r->_state==0,@"native registration ABI and receipt ordering");
    NativeRegistrationCalls++;r->_state=1;
    [manager->_pipeManager registerEndpoint:@"com.apple.terminusLink" type:1 priority:1 options:@{@"native":@YES}];
}
static void NativeUnregistered(id object,SEL cmd,id pipeManager,id endpoint) {
    NSCAssert(cmd==@selector(scalablePipeManager:didUnregisterEndpoint:),@"original callback selector");
    CallbackCalls++;
    NManager *manager=object;
    if(manager->_pipeManager==pipeManager && [endpoint isEqual:@"com.apple.terminusLink"]) {
        NRegistration *r=manager->_pipeRegistrations[@1];r->_state=0;
        // Match the native callback's conditional automatic retry.
        if(r->_flags&0xa)NativeRegistration(manager,1,NO);
    }
}
@interface World:NSObject
@property(nonatomic,strong) NRoot *root;
@property(nonatomic,strong) NManager *manager;
@property(nonatomic,strong) NConductor *conductor;
@property(nonatomic,strong) NCentral *central;
@property(nonatomic,strong) NPeer *peer;
@property(nonatomic,strong) NSUUID *nr;
@property(nonatomic,strong) dispatch_queue_t queue;
@property BOOL selected;
@property BOOL proofValid,proofMutatesOwner;
@property NSUInteger proofCalls;
- (void)begin;
@end
@implementation World
- (id)init {
    if((self=[super init])) {
        _queue=dispatch_queue_create("normal.test",DISPATCH_QUEUE_SERIAL);_selected=YES;_proofValid=YES;
        _root=[NRoot new];_manager=[NManager new];_conductor=[NConductor new];_central=[NCentral new];_peer=[NPeer new];_nr=NSUUID.UUID;
        _peer.identifier=NSUUID.UUID;_peer.state=2;
        _central.reply=@{@"kCBMsgArgDevices":@[@{@"kCBMsgArgDeviceUUID":_peer.identifier,@"kCBMsgArgPairingState":@1,@"kCBMsgArgIsLinkEncrypted":@YES,@"kCBMsgArgConnectionTransport":@2}]};
        _root->_bluetoothManager=_manager;_root->_queue=_queue;_root->_conductors=@{_nr:_conductor};
        _manager->_pipeManager=[NEndpointManager new];
        NRegistration *registration=[NRegistration new];registration->_state=2;registration->_flags=4;registration->_connectedPipes=[NSSet set];
        _manager->_pipeRegistrations=@{@1:registration};_manager->_p2pPipeRegistrations=@{};
        _manager->_shouldUseClientServerEndpointTypes=YES;_manager->_hasEnabledDevicesUsingClientServer=YES;
        [_manager->_pipeManager registerEndpoint:@"com.apple.terminusLink" type:1 priority:1 options:@{}];
        _manager->_centralManager=_central;_manager->_queue=_queue;_manager->_peripherals=@[_peer];_manager->_links=[NSSet set];
        _conductor->_nrUUID=_nr;_conductor->_queue=_queue;_conductor->_availableLinks=[NSSet set];
        PBNormalTestConfigure(_root,NManager.class,NConductor.class);
    }return self;
}
- (void)begin {__weak World *weak=self;PBNormalTestBegin(_peer.identifier,_nr,_queue,^{return weak.selected;},^BOOL{
    World *w=weak;w.proofCalls++;if(w.proofMutatesOwner)w.manager->_centralManager=[NCentral new];return w.proofValid;
});}
@end
int main(void){@autoreleasepool{
    Messages=[NSMutableArray new];
    CHECK(!PBNormalTestInstallEndpointObserver(NEndpointManager.class));
    World *w=[World new];NSUInteger before=EndpointCalls;
    NSDictionary *options=@{@"private":@"NEVER_LOG_PRIVATE_OPTIONS"};
    NSString *endpoint=@"com.apple.terminusLink.urgent";
    [w.manager->_pipeManager registerEndpoint:endpoint type:2 priority:2 options:options];
    CHECK(EndpointCalls==before+1 && LastEndpoint==endpoint && LastOptions==options && LastType==2 && LastPriority==2);
    [w.manager->_pipeManager registerEndpoint:@"unrelated-endpoint" type:0 priority:1 options:options];
    CHECK(EndpointCalls==before+2);
    [w begin];CHECK(!w.central.cancels && !w.central.connects && w.peer.state==2);
    NSString *log=[Messages componentsJoinedByString:@"\n"];
    CHECK([log containsString:@"post-SMP forced reconnect disabled"]);
    CHECK([log containsString:@"clientServer=1 enabledClientServer=1 enabledP2P=0"]);
    CHECK([log containsString:@"_pipeRegistrations priority=1 state=2 flags=4 connectedPipes=0"]);
    CHECK([log containsString:@"endpoint intent com.apple.terminusLink.urgent type=2 priority=2"]);
    CHECK(![log containsString:@"NEVER_LOG_PRIVATE_OPTIONS"] && ![log containsString:@"unrelated-endpoint"]);
    for(NSUInteger mode=0;mode<20;mode++) {
        w=[World new];[Messages removeAllObjects];
        switch(mode) {
            case 0:w.selected=NO;break;
            case 1:w.manager->_links=[NSSet setWithObject:[NSObject new]];break;
            case 2:w.conductor->_availableLinks=[NSSet setWithObject:[NSObject new]];break;
            case 3:w.conductor->_primaryLink=[NSObject new];break;
            case 4:w.root->_conductors=@{};break;
            case 5:w.manager->_queue=dispatch_get_main_queue();break;
            case 6:w.manager->_peripherals=@[w.peer,w.peer];break;
            case 7:w.central.reply=@{};break;
            case 8:w.peer.state=0;break;
            case 9:w.peer.state=1;break;
            case 10:w.conductor->_nrUUID=NSUUID.UUID;break;
            case 11:w.root->_queue=dispatch_get_main_queue();break;
            case 12:w.central.reply=@{@"kCBMsgArgDevices":@[w.central.reply[@"kCBMsgArgDevices"][0],w.central.reply[@"kCBMsgArgDevices"][0]]};break;
            case 13:w.proofValid=NO;break;
            case 14:w.proofMutatesOwner=YES;break;
            case 15:w.manager->_pipeManager=nil;break;
            case 16:w.manager->_pipeRegistrations=NSNull.null;break;
            case 17:w.manager->_pipeRegistrations=@{@1:[NSObject new]};break;
            case 18:w.manager->_p2pPipeRegistrations=@{@2:[NSNull null]};break;
            case 19:w.manager->_peripherals=NSNull.null;break;
        }
        [w begin];CHECK(!w.central.cancels && !w.central.connects);
        CHECK([[Messages componentsJoinedByString:@"\n"] containsString:@"Normal observation:"]);
    }
    w=[World new];
    for(NSUInteger n=0;n<40;n++)[w.manager->_pipeManager registerEndpoint:[NSString stringWithFormat:@"com.apple.terminusLink.test%lu",(unsigned long)n] type:2 priority:1 options:options];
    [Messages removeAllObjects];[w begin];
    CHECK([[Messages componentsJoinedByString:@"\n"] containsString:@"endpointIntents=32"]);
    CHECK(!w.central.cancels && !w.central.connects);
    // New endpoint refresh is opt-in only when both pinned native routines
    // are available. No private options are retained/replayed by the adapter.
    PBNormalTestSetRefresh(NativeRegistration,NativeUnregistered);
    w=[World new];((NRegistration *)w.manager->_pipeRegistrations[@1])->_flags=0;
    before=WithdrawalCalls;NSUInteger registrations=NativeRegistrationCalls,callbacks=CallbackCalls;
    [w begin];CHECK(WithdrawalCalls==before+1 && NativeRegistrationCalls==registrations);
    CHECK(!w.central.cancels && !w.central.connects && w.peer.state==2);
    PBNormalTestUnregistered(w.manager,w.manager->_pipeManager,@"unrelated-endpoint");
    CHECK(CallbackCalls==callbacks+1 && NativeRegistrationCalls==registrations);
    PBNormalTestUnregistered(w.manager,[NEndpointManager new],@"com.apple.terminusLink");
    CHECK(CallbackCalls==callbacks+2 && NativeRegistrationCalls==registrations);
    PBNormalTestUnregistered(w.manager,w.manager->_pipeManager,@"com.apple.terminusLink");
    CHECK(CallbackCalls==callbacks+3 && NativeRegistrationCalls==registrations+1);
    CHECK(((NRegistration *)w.manager->_pipeRegistrations[@1])->_state==1);
    CHECK(LastType==1 && LastPriority==1 && [LastOptions isEqual:@{@"native":@YES}]);
    // A duplicate receipt still forwards exactly once but cannot repeat our
    // registration request. Completion/state=2 belongs to the native callback.
    PBNormalTestUnregistered(w.manager,w.manager->_pipeManager,@"com.apple.terminusLink");
    CHECK(CallbackCalls==callbacks+4 && NativeRegistrationCalls==registrations+1);
    ((NRegistration *)w.manager->_pipeRegistrations[@1])->_state=2;
    PBNormalTestObserve();CHECK(!w.central.cancels && !w.central.connects);
    for(NSUInteger mode=0;mode<29;mode++) {
        w=[World new];((NRegistration *)w.manager->_pipeRegistrations[@1])->_flags=0;
        switch(mode) {
            case 0:w.selected=NO;break;
            case 1:w.proofValid=NO;break;
            case 2:w.proofMutatesOwner=YES;break;
            case 3:w.central.reply=@{};break;
            case 4:w.peer.state=0;break;
            case 5:w.peer.state=1;break;
            case 6:w.manager->_links=[NSSet setWithObject:[NSObject new]];break;
            case 7:w.conductor->_availableLinks=[NSSet setWithObject:[NSObject new]];break;
            case 8:w.conductor->_primaryLink=[NSObject new];break;
            case 9:w.manager->_shouldUseClientServerEndpointTypes=NO;break;
            case 10:w.manager->_hasEnabledDevicesUsingClientServer=NO;break;
            case 11:w.manager->_hasEnabledDevicesUsingP2P=YES;break;
            case 12:((NRegistration *)w.manager->_pipeRegistrations[@1])->_state=1;break;
            case 13:((NRegistration *)w.manager->_pipeRegistrations[@1])->_flags=4;break;
            case 14:((NRegistration *)w.manager->_pipeRegistrations[@1])->_connectedPipes=[NSSet setWithObject:[NSObject new]];break;
            case 15:w.manager->_p2pPipeRegistrations=@{@1:[NRegistration new]};break;
            case 16:w.manager->_pipeRegistrations=@{@1:w.manager->_pipeRegistrations[@1],@2:[NRegistration new]};break;
            case 17:[w.manager->_pipeManager registerEndpoint:@"com.apple.terminusLink.urgent" type:1 priority:2 options:nil];break;
            case 18:w.root->_conductors=@{w.nr:w.conductor,NSUUID.UUID:[NSObject new]};break;
            case 19:w.manager->_peripherals=@[w.peer,w.peer];break;
            case 20:w.manager->_queue=dispatch_get_main_queue();break;
            case 21:{NPeer *p=[NPeer new];p.identifier=NSUUID.UUID;p.state=2;w.manager->_peripherals=@[w.peer,p];break;}
            case 22:{NConductor *c=[NConductor new];c->_queue=w.queue;c->_availableLinks=[NSSet setWithObject:[NSObject new]];w.root->_conductors=@{w.nr:w.conductor,NSUUID.UUID:c};break;}
            case 23:w.manager->_p2pPipeRegistrations=NSNull.null;break;
            case 24:w.manager->_links=NSNull.null;break;
            case 25:((NRegistration *)w.manager->_pipeRegistrations[@1])->_connectedPipes=NSNull.null;break;
            case 26:w.manager->_pipeManager=[NSObject new];break;
            case 27:w.central.reply=@{@"kCBMsgArgDevices":@[w.central.reply[@"kCBMsgArgDevices"][0],w.central.reply[@"kCBMsgArgDevices"][0]]};break;
            case 28:w.central.reply=@{@"kCBMsgArgDevices":@[@{@"kCBMsgArgDeviceUUID":w.peer.identifier,@"kCBMsgArgPairingState":@0,@"kCBMsgArgIsLinkEncrypted":@YES,@"kCBMsgArgConnectionTransport":@2}]};break;
        }
        before=WithdrawalCalls;registrations=NativeRegistrationCalls;
        [w begin];CHECK(WithdrawalCalls==before && NativeRegistrationCalls==registrations);
        CHECK(!w.central.cancels && !w.central.connects);
    }
    // A native retry that begins during didUnregister is preserved, not doubled.
    w=[World new];NRegistration *r=w.manager->_pipeRegistrations[@1];r->_flags=0;
    [w begin];registrations=NativeRegistrationCalls;r->_flags=2;
    PBNormalTestUnregistered(w.manager,w.manager->_pipeManager,@"com.apple.terminusLink");
    CHECK(NativeRegistrationCalls==registrations+1 && r->_state==1);PBNormalTestObserve();
    // Owner/generation drift after the request must not affect a replacement.
    for(NSUInteger mode=0;mode<3;mode++) {
        w=[World new];((NRegistration *)w.manager->_pipeRegistrations[@1])->_flags=0;
        [w begin];registrations=NativeRegistrationCalls;
        if(mode==0)w.root->_bluetoothManager=[NManager new];
        if(mode==1)w.manager->_pipeRegistrations=@{@1:[NRegistration new]};
        if(mode==2)w.manager->_queue=dispatch_get_main_queue();
        PBNormalTestUnregistered(w.manager,w.manager->_pipeManager,@"com.apple.terminusLink");
        CHECK(NativeRegistrationCalls==registrations);
    }
    // Finishing/selection changes after a verified refresh request must not
    // strand the original endpoint: a delayed real receipt restores it via
    // the same current native owner, without needing camera key material.
    w=[World new];((NRegistration *)w.manager->_pipeRegistrations[@1])->_flags=0;
    [w begin];registrations=NativeRegistrationCalls;w.selected=NO;w.proofValid=NO;
    PBNormalTestUnregistered(w.manager,w.manager->_pipeManager,@"com.apple.terminusLink");
    CHECK(NativeRegistrationCalls==registrations+1);PBNormalTestObserve();
    // The modern adapter disables refresh in production. Its diagnostic
    // snapshot must not reintroduce a synchronous post-SMP daemon wait.
    PBDisableNormalRefresh();w=[World new];
    registrations=NativeRegistrationCalls;NSUInteger withdrawals=WithdrawalCalls;
    [w begin];
    CHECK(w.central.queries==0 && WithdrawalCalls==withdrawals && NativeRegistrationCalls==registrations);
    CHECK([[Messages componentsJoinedByString:@"\n"] containsString:@"encryptedReceipt=-1 means not queried"]);
    CHECK(![[Messages componentsJoinedByString:@"\n"] containsString:@"NEVER_LOG_PRIVATE_OPTIONS"]);
    printf("PASS: %lu normal observation/refresh, native receipt ordering, forwarding, owner, privacy and no-transport-cancellation checks\n",(unsigned long)Checks);
}return 0;}
