#import "NormalRecovery.h"
#import "Guard.h"
#import <objc/runtime.h>
#import <CommonCrypto/CommonDigest.h>
#include <string.h>
#include <stdio.h>
#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#endif
extern void PBLog(NSString *message);
@interface NSObject (PBNormalAPI)
- (NSUUID *)identifier;
- (NSInteger)state;
- (id)sendSyncMsg:(uint16_t)message args:(id)args;
- (void)unregisterEndpoint:(NSString *)endpoint;
@end
static char EndpointIntentKey;
static void (*OriginalEndpoint)(id,SEL,id,NSInteger,NSInteger,id);
static void RegisterEndpoint(id self,SEL cmd,id endpoint,NSInteger type,NSInteger priority,id options) {
    OriginalEndpoint(self,cmd,endpoint,type,priority,options);
    if(![endpoint isKindOfClass:NSString.class] || [endpoint length]>80 || ![endpoint hasPrefix:@"com.apple.terminusLink"])return;
    @synchronized(self) {
        NSMutableDictionary *entries=objc_getAssociatedObject(self,&EndpointIntentKey);
        if(!entries){entries=[NSMutableDictionary new];objc_setAssociatedObject(self,&EndpointIntentKey,entries,OBJC_ASSOCIATION_RETAIN_NONATOMIC);}
        NSString *key=[NSString stringWithFormat:@"%@/%ld/%ld",endpoint,(long)type,(long)priority];
        if(entries.count<32 || entries[key])entries[key]=@{@"endpoint":[endpoint copy],@"type":@(type),@"priority":@(priority)};
    }
}
static NSString *InstallEndpointObserver(Class cls) {
    Method method=cls ? class_getInstanceMethod(cls,@selector(registerEndpoint:type:priority:options:)) : NULL;
    if(!method || strcmp(method_getTypeEncoding(method),"v48@0:8@16q24q32@40"))return @"normal endpoint observer API differs";
    if(OriginalEndpoint)return @"normal endpoint observer already installed";
    OriginalEndpoint=(void *)method_getImplementation(method);
    method_setImplementation(method,(IMP)RegisterEndpoint);
    return nil;
}
static void **DirectorSlot;
static Class DirectorClass,ManagerClass,ConductorClass;
static void (*RegisterNativePipe)(id,NSInteger,BOOL);
static void (*OriginalUnregistered)(id,SEL,id,id);
#ifdef PB_NORMAL_TESTING
static id TestDirector;
#endif
static id Director(void) {
#ifdef PB_NORMAL_TESTING
    return TestDirector;
#else
    return DirectorSlot ? (__bridge id)*DirectorSlot : nil;
#endif
}
static id Object(id o,const char *name) {
    Ivar f=o ? class_getInstanceVariable(object_getClass(o),name) : NULL;
    return f && ivar_getTypeEncoding(f)[0]=='@' ? object_getIvar(o,f) : nil;
}
static NSInteger Count(id value) {
    return ([value isKindOfClass:NSSet.class] || [value isKindOfClass:NSDictionary.class] || [value isKindOfClass:NSArray.class]) ? (NSInteger)[value count] : -1;
}
static NSInteger PBReadByte(id object,const char *name) {
    Ivar f=object ? class_getInstanceVariable(object_getClass(object),name) : NULL;
    if(!f || (strcmp(ivar_getTypeEncoding(f),"B") && strcmp(ivar_getTypeEncoding(f),"C")))return -1;
    return *((const uint8_t *)(__bridge const void *)object+ivar_getOffset(f));
}
@interface PBNormalAttempt : NSObject
@property(nonatomic,strong) NSUUID *bt,*nr;
@property(nonatomic,strong) id root,manager,central,peer,conductor;
@property(nonatomic,strong) dispatch_queue_t queue;
@property(copy) BOOL (^selected)(void);
@property(copy) BOOL (^pairedBondVerified)(void);
@property(nonatomic,strong) id pipeManager,registration;
@property(nonatomic) BOOL refreshing,withdrawalObserved;
@end
@implementation PBNormalAttempt @end
static PBNormalAttempt *Current;
static BOOL RefreshEnabled=YES;
void PBDisableNormalRefresh(void){RefreshEnabled=NO;PBLog(@"Normal refresh disabled: modern state-13 adapter owns the normal-channel transition; observation retained");}
static BOOL Bound(PBNormalAttempt *a) {
    if (a!=Current || Director()!=a.root || object_getClass(a.root)!=DirectorClass ||
        Object(a.root,"_bluetoothManager")!=a.manager || object_getClass(a.manager)!=ManagerClass ||
        Object(a.root,"_queue")!=a.queue || Object(a.manager,"_queue")!=a.queue ||
        Object(a.manager,"_centralManager")!=a.central || ![[a.peer identifier] isEqual:a.bt])return NO;
    id conductors=Object(a.root,"_conductors");
    if (![conductors isKindOfClass:NSDictionary.class] || conductors[a.nr]!=a.conductor ||
        object_getClass(a.conductor)!=ConductorClass || ![Object(a.conductor,"_nrUUID") isEqual:a.nr] ||
        Object(a.conductor,"_queue")!=a.queue)return NO;
    id peers=Object(a.manager,"_peripherals");NSUInteger matches=0;
    if (![peers isKindOfClass:NSArray.class] || [peers count]>1024)return NO;
    for(id p in peers) {if (![p respondsToSelector:@selector(identifier)])return NO;
        if ([[p identifier] isEqual:a.bt]) {if(p!=a.peer)return NO;matches++;}}
    return matches==1;
}
static BOOL Encrypted(PBNormalAttempt *a) {
    id reply=[a.central sendSyncMsg:10 args:nil];id rows=[reply isKindOfClass:NSDictionary.class] ? reply[@"kCBMsgArgDevices"] : nil;
    if (![rows isKindOfClass:NSArray.class] || [rows count]>1024)return NO;
    NSUInteger matches=0;BOOL good=NO;
    for(id row in rows) {
        if (![row isKindOfClass:NSDictionary.class])return NO;
        id raw=row[@"kCBMsgArgDeviceUUID"];
        NSUUID *uuid=[raw isKindOfClass:NSUUID.class] ? raw : [raw isKindOfClass:NSString.class] ? [[NSUUID alloc] initWithUUIDString:raw] : nil;
        if (![uuid isEqual:a.bt])continue;
        matches++;
        id paired=row[@"kCBMsgArgPairingState"],encrypted=row[@"kCBMsgArgIsLinkEncrypted"],transport=row[@"kCBMsgArgConnectionTransport"];
        // The ordinary central's daemon reply can omit PairingState. It is
        // proved separately by a fresh strict reply on the selected pairing
        // client. A contradictory state here is still a refusal.
        good=(!paired || ([paired isKindOfClass:NSNumber.class] && [paired integerValue]==1)) &&
            [encrypted isKindOfClass:NSNumber.class] && [transport isKindOfClass:NSNumber.class] &&
            [encrypted boolValue] && [transport integerValue]==2;
    }
    return matches==1 && good;
}
static void Finish(PBNormalAttempt *a,NSString *message) {
    PBLog([@"Normal observation: " stringByAppendingString:message]);
    if(Current==a)Current=nil;
}
static BOOL NativeOwner(PBNormalAttempt *a) {
    return Director()==a.root && object_getClass(a.root)==DirectorClass &&
        Object(a.root,"_bluetoothManager")==a.manager && object_getClass(a.manager)==ManagerClass &&
        Object(a.root,"_queue")==a.queue && Object(a.manager,"_queue")==a.queue &&
        Object(a.manager,"_pipeManager")==a.pipeManager;
}
static NSDictionary *PrimaryIntent(id pipeManager) {
    NSDictionary *entries;
    @synchronized(pipeManager){entries=[objc_getAssociatedObject(pipeManager,&EndpointIntentKey) copy];}
    if(entries.count!=1)return nil;
    NSDictionary *intent=entries.allValues.firstObject;
    return [intent[@"endpoint"] isEqual:@"com.apple.terminusLink"] &&
        [intent[@"type"] isEqual:@1] && [intent[@"priority"] isEqual:@1] ? intent : nil;
}
// Endpoint registration is global to this native manager. Refuse to disturb
// another live peripheral/conductor or any connected pipe, including urgent/P2P.
static NSString *IdleNativeManagerRefusal(PBNormalAttempt *a) {
    if(!NativeOwner(a))return @"native endpoint owner changed";
    if(Count(Object(a.manager,"_links"))!=0)return @"Bluetooth manager has links or unknown link collection";
    id peers=Object(a.manager,"_peripherals");
    if(![peers isKindOfClass:NSArray.class] || [peers count]>1024)return @"native peripheral collection differs";
    for(id p in peers) {
        if(![p respondsToSelector:@selector(identifier)] || ![p respondsToSelector:@selector(state)])return @"other peripheral API differs";
        if(p!=a.peer && [p state]!=0)return @"another native peripheral is connected or transitioning";
    }
    id conductors=Object(a.root,"_conductors");
    if(![conductors isKindOfClass:NSDictionary.class] || [conductors count]>1024)return @"native conductor collection differs";
    for(id c in [conductors allValues]) {
        if(object_getClass(c)!=ConductorClass || Object(c,"_queue")!=a.queue ||
            Count(Object(c,"_availableLinks"))!=0 || Object(c,"_primaryLink"))return @"a native conductor has links or unknown owner/state";
    }
    id registrations=Object(a.manager,"_pipeRegistrations"),p2p=Object(a.manager,"_p2pPipeRegistrations");
    if(![registrations isKindOfClass:NSDictionary.class] || [registrations count]!=1 || registrations[@1]!=a.registration)
        return @"additional/unknown normal registrations or changed generation";
    if(![p2p isKindOfClass:NSDictionary.class] || [p2p count]!=0)return @"P2P registrations present or unknown";
    if(Count(Object(a.registration,"_connectedPipes"))!=0)return @"primary connected pipes present or unknown";
    return nil;
}
static void ObserveAfterRefresh(PBNormalAttempt *a) {
    if(Current!=a)return;
    if(!NativeOwner(a)){Finish(a,@"endpoint refresh owner changed; no further action");return;}
    PBLog([NSString stringWithFormat:@"Normal refresh: after native re-registration state=%ld connectedPipes=%ld managerLinks=%ld availableLinks=%ld primary=%u peerState=%ld",
        (long)PBReadByte(a.registration,"_state"),(long)Count(Object(a.registration,"_connectedPipes")),
        (long)Count(Object(a.manager,"_links")),(long)Count(Object(a.conductor,"_availableLinks")),
        Object(a.conductor,"_primaryLink")!=nil,(long)[a.peer state]]);
    Finish(a,@"one endpoint refresh finished; no post-SMP transport cancellation");
}
static void Unregistered(id self,SEL cmd,id pipeManager,id endpoint) {
    PBNormalAttempt *a=Current;
    BOOL matches=a && a.refreshing && !a.withdrawalObserved && self==a.manager &&
        pipeManager==a.pipeManager && [endpoint isKindOfClass:NSString.class] && [endpoint isEqual:@"com.apple.terminusLink"];
    // Preserve all native state transitions, including any native retry. A real
    // didUnregister receipt is required before requesting a replacement service.
    OriginalUnregistered(self,cmd,pipeManager,endpoint);
    if(!matches || Current!=a)return;
    a.withdrawalObserved=YES;
    if(!NativeOwner(a)){Finish(a,@"endpoint withdrawal acknowledged after owner change; no foreign-owner action");return;}
    id registrations=Object(a.manager,"_pipeRegistrations");
    if(![registrations isKindOfClass:NSDictionary.class] || registrations[@1]!=a.registration) {
        Finish(a,@"endpoint registration generation changed; native replacement preserved");return;
    }
    NSInteger state=PBReadByte(a.registration,"_state");
    if(state==0 && Count(Object(a.registration,"_connectedPipes"))==0 && RegisterNativePipe) {
        PBLog(@"Normal refresh: native endpoint withdrawal acknowledged; requesting native medium client/server registration once (role/options remain native)");
        // 22B91 direct helper, not an Objective-C selector: x0=manager,
        // x1=priority, x2=isP2P. It selects role/options and owns state changes.
        RegisterNativePipe(a.manager,1,NO);
    } else if(state==1 || state==2) {
        PBLog(@"Normal refresh: native endpoint registration already resumed; no duplicate registration request");
    } else {
        Finish(a,@"endpoint withdrawal yielded an unknown/busy state; no fabricated registration");return;
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,3*NSEC_PER_SEC),a.queue,^{ObserveAfterRefresh(a);});
}
static BOOL RefreshPrimary(PBNormalAttempt *a,BOOL selected,BOOL encrypted,BOOL paired) {
    if(!RefreshEnabled)return NO;
    a.pipeManager=Object(a.manager,"_pipeManager");
    id registrations=Object(a.manager,"_pipeRegistrations");
    a.registration=[registrations isKindOfClass:NSDictionary.class] ? registrations[@1] : nil;
    if(!RegisterNativePipe || !OriginalUnregistered || !selected || !encrypted || !paired || !Bound(a) ||
        [a.peer state]!=2 || !a.pipeManager || ![a.pipeManager respondsToSelector:@selector(unregisterEndpoint:)] ||
        PBReadByte(a.manager,"_shouldUseClientServerEndpointTypes")!=1 ||
        PBReadByte(a.manager,"_hasEnabledDevicesUsingClientServer")!=1 || PBReadByte(a.manager,"_hasEnabledDevicesUsingP2P")!=0 ||
        PBReadByte(a.registration,"_state")!=2 || PBReadByte(a.registration,"_flags")!=0 ||
        !PrimaryIntent(a.pipeManager)) {
        PBLog([NSString stringWithFormat:@"Normal refresh: gate refused (nativeAPI=%u selected=%u encrypted=%u paired=%u state=%ld flags=%ld primaryIntent=%u); no endpoint action",
            RegisterNativePipe && OriginalUnregistered,selected,encrypted,paired,
            (long)PBReadByte(a.registration,"_state"),(long)PBReadByte(a.registration,"_flags"),PrimaryIntent(a.pipeManager)!=nil]);
        return NO;
    }
    NSString *refusal=IdleNativeManagerRefusal(a);
    if(refusal){PBLog([@"Normal refresh: gate refused: " stringByAppendingString:refusal]);return NO;}
    a.refreshing=YES;
    PBLog(@"Normal refresh: authenticated selected peer remains encrypted; withdrawing one idle terminusLink endpoint; ACL/bond retained");
    [a.pipeManager unregisterEndpoint:@"com.apple.terminusLink"];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,5*NSEC_PER_SEC),a.queue,^{
        if(Current!=a || a.withdrawalObserved)return;
        if(!NativeOwner(a)){Finish(a,@"endpoint refresh owner changed before acknowledgement");return;}
        // Keep the receipt handler armed for delayed native cleanup; do not
        // guess completion or register before an outstanding remove completes.
        PBLog(@"Normal refresh: native withdrawal receipt pending; no blind retry; late receipt handler retained");
    });
    return YES;
}
static void Begin(NSUUID *bt,NSUUID *nr,dispatch_queue_t queue,BOOL (^selected)(void),BOOL (^pairedBondVerified)(void)) {
    if(Current){PBLog(@"Normal recovery: another recovery is pending; refusing replacement");return;}
    PBNormalAttempt *a=[PBNormalAttempt new];a.bt=bt;a.nr=nr;a.queue=queue;a.selected=selected;a.pairedBondVerified=pairedBondVerified;
    a.root=Director();a.manager=Object(a.root,"_bluetoothManager");a.central=Object(a.manager,"_centralManager");
    id conductors=Object(a.root,"_conductors");a.conductor=[conductors isKindOfClass:NSDictionary.class] ? conductors[nr] : nil;
    id peers=Object(a.manager,"_peripherals");
    if([peers isKindOfClass:NSArray.class] && [peers count]<=1024)
        for(id p in peers)if([p respondsToSelector:@selector(identifier)] && [[p identifier] isEqual:bt])a.peer=p;
    Current=a;
    if(!Bound(a) || ![a.peer respondsToSelector:@selector(state)] || ![a.central respondsToSelector:@selector(sendSyncMsg:args:)]) {
        Finish(a,@"native owner/API snapshot unavailable; post-SMP forced reconnect disabled");return;
    }
    BOOL sourceValid=a.selected && a.selected();
    // Production uses the state-13 adapter and disables endpoint refresh. Its
    // read-only snapshot must not issue another blocking daemon query after
    // the optical adapter has deliberately switched to bounded async receipts.
    NSInteger encryptedReceipt=RefreshEnabled?(Encrypted(a)?1:0):-1;
    BOOL encrypted=encryptedReceipt==1,paired=a.pairedBondVerified && a.pairedBondVerified();
    if(!Bound(a)){Finish(a,@"native owner changed during read; no transport action");return;}
    if(!RefreshEnabled)PBLog(@"Normal observation: synchronous ordinary-central receipt skipped; refresh disabled; encryptedReceipt=-1 means not queried");
    PBLog([NSString stringWithFormat:@"Normal observation: selectedPending=%u encryptedReceipt=%ld pairedReceipt=%u peerState=%ld managerLinks=%ld availableLinks=%ld primary=%u",
        sourceValid,(long)encryptedReceipt,paired,(long)[a.peer state],(long)Count(Object(a.manager,"_links")),
        (long)Count(Object(a.conductor,"_availableLinks")),Object(a.conductor,"_primaryLink")!=nil]);
    PBLog([NSString stringWithFormat:@"Normal observation: clientServer=%ld enabledClientServer=%ld enabledP2P=%ld",
        (long)PBReadByte(a.manager,"_shouldUseClientServerEndpointTypes"),(long)PBReadByte(a.manager,"_hasEnabledDevicesUsingClientServer"),
        (long)PBReadByte(a.manager,"_hasEnabledDevicesUsingP2P")]);
    for(NSString *name in @[@"_pipeRegistrations",@"_p2pPipeRegistrations"]) {
        id registrations=Object(a.manager,name.UTF8String);
        for(NSNumber *priority in @[@1,@2,@3]) {
            id state=[registrations isKindOfClass:NSDictionary.class] ? registrations[priority] : nil;
            PBLog([NSString stringWithFormat:@"Normal observation: %@ priority=%@ state=%ld flags=%ld connectedPipes=%ld",
                name,priority,(long)PBReadByte(state,"_state"),(long)PBReadByte(state,"_flags"),(long)Count(Object(state,"_connectedPipes"))]);
        }
    }
    id pipeManager=Object(a.manager,"_pipeManager");NSDictionary *intents;
    @synchronized(pipeManager){intents=[objc_getAssociatedObject(pipeManager,&EndpointIntentKey) copy];}
    PBLog([NSString stringWithFormat:@"Normal observation: pipeManagerPipes=%ld endpointIntents=%lu",
        (long)Count(Object(pipeManager,"_pipes")),(unsigned long)intents.count]);
    for(NSDictionary *row in intents.allValues)
        PBLog([NSString stringWithFormat:@"Normal observation: endpoint intent %@ type=%@ priority=%@",row[@"endpoint"],row[@"type"],row[@"priority"]]);
    if(!RefreshPrimary(a,sourceValid,encrypted,paired))
        Finish(a,@"endpoint refresh gate refused; post-SMP forced reconnect disabled; native link retained; endpoint intents are requests, not successful pipe receipts");

}
void PBArmNormalRecovery(NSUUID *bt,NSUUID *nr,dispatch_queue_t queue,BOOL (^selected)(void),BOOL (^pairedBondVerified)(void)) {
    if(!DirectorClass || !queue || ![bt isKindOfClass:NSUUID.class] || ![nr isKindOfClass:NSUUID.class] || !selected || !pairedBondVerified)return;
    PBLog(RefreshEnabled?@"Normal observation: endpoint snapshot and one guarded native endpoint refresh scheduled in three seconds; post-SMP transport cancellation disabled":@"Normal observation: read-only endpoint snapshot scheduled in three seconds; endpoint refresh and synchronous ordinary-central query disabled");
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,3*NSEC_PER_SEC),queue,^{Begin(bt,nr,queue,selected,pairedBondVerified);});
}
NSString *PBPrepareNormalRecovery(const struct mach_header_64 *owner) {
    // Native getter use-site in transport helper pins the director singleton slot.
    const size_t rva=0x2b6c8,length=128;
    if(!owner || !PBCodeRangeIsMapped(owner,(uintptr_t)owner+rva,length))return @"normal director reference outside TEXT";
    uint8_t hash[32];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    CC_SHA256((const void *)((uintptr_t)owner+rva),(CC_LONG)length,hash);
#pragma clang diagnostic pop
    char actual[65];for(NSUInteger i=0;i<32;i++)snprintf(actual+2*i,3,"%02x",hash[i]);
    if(strcmp(actual,"b6c5398963b43d9fbd7283fd9ae0b8e9683e33be8ea712da002e95aa8244ef08"))return @"normal director reference fingerprint differs";
    // Require the singleton pointer to lie wholly inside a readable mapped segment.
    const uint8_t *cursor=(const uint8_t *)(owner+1);BOOL readable=NO;
    for(uint32_t i=0;i<owner->ncmds;i++) {
        const struct load_command *lc=(const void *)cursor;
        if(lc->cmd==LC_SEGMENT_64) {
            const struct segment_command_64 *s=(const void *)cursor;
            uint64_t address=0x1001f0740;
            if((s->initprot&1) && address>=s->vmaddr && address+8<=s->vmaddr+s->vmsize)readable=YES;
        }
        cursor+=lc->cmdsize;
    }
    if(!readable)return @"normal director singleton slot not mapped readable";
    DirectorClass=objc_getClass("NRLinkDirector");ManagerClass=objc_getClass("NRLinkManagerBluetooth");ConductorClass=objc_getClass("NRDDeviceConductor");
    if(!DirectorClass || !ManagerClass || !ConductorClass)return @"normal native owner classes unavailable";
    DirectorSlot=(void **)((uintptr_t)owner+0x1f0740);
    NSString *observer=InstallEndpointObserver(objc_getClass("CBScalablePipeManager"));
    if(observer)PBLog(observer);
    // The optional refresh must never weaken the optical adapter's guards.
    // Verify both native routines before installing the callback observer.
    const size_t callbackRVA=0x2cacc,callbackLength=1024,registerRVA=0x2a3b4,registerLength=4884;
    Method callback=class_getInstanceMethod(ManagerClass,@selector(scalablePipeManager:didUnregisterEndpoint:));
    Method remove=class_getInstanceMethod(objc_getClass("CBScalablePipeManager"),@selector(unregisterEndpoint:));
    if(observer || !callback || strcmp(method_getTypeEncoding(callback),"v32@0:8@16@24") ||
        !remove || strcmp(method_getTypeEncoding(remove),"v24@0:8@16") ||
        !PBCodeRangeIsMapped(owner,(uintptr_t)owner+callbackRVA,callbackLength) ||
        !PBCodeRangeIsMapped(owner,(uintptr_t)owner+registerRVA,registerLength)) {
        PBLog(@"Normal refresh unavailable: native endpoint API/ranges differ; observation retained");return nil;
    }
    uintptr_t callbackIMP=(uintptr_t)method_getImplementation(callback);
#if __has_feature(ptrauth_calls)
    callbackIMP=(uintptr_t)ptrauth_strip((void *)callbackIMP,ptrauth_key_function_pointer);
#endif
    if(callbackIMP!=(uintptr_t)owner+callbackRVA) {
        PBLog(@"Normal refresh unavailable: native withdrawal callback has another owner; preserved");return nil;
    }
    const size_t rvas[]={callbackRVA,registerRVA},lengths[]={callbackLength,registerLength};
    const char *expected[]={"7d469c46ca5decd13a20f742fbc833f2e18a6658a16cc3ba3f5b18908dded6b4",
        "6302c51a09a263d1935ae5a25f7cff6af85f43e4618fd53adfab78cab0adf83d"};
    for(NSUInteger i=0;i<2;i++) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        CC_SHA256((const void *)((uintptr_t)owner+rvas[i]),(CC_LONG)lengths[i],hash);
#pragma clang diagnostic pop
        for(NSUInteger j=0;j<32;j++)snprintf(actual+2*j,3,"%02x",hash[j]);
        if(strcmp(actual,expected[i])){PBLog(@"Normal refresh unavailable: native routine fingerprint differs; observation retained");return nil;}
    }
    RegisterNativePipe=(void *)((uintptr_t)owner+registerRVA);
#if __has_feature(ptrauth_calls)
    RegisterNativePipe=ptrauth_sign_unauthenticated((void *)RegisterNativePipe,ptrauth_key_function_pointer,0);
#endif
    OriginalUnregistered=(void *)method_getImplementation(callback);
    method_setImplementation(callback,(IMP)Unregistered);
    PBLog(@"Normal refresh installed: native endpoint withdrawal callback and registration helper fingerprints verified; native role/options preserved");
    return nil;
}
#ifdef PB_NORMAL_TESTING
void PBNormalTestConfigure(id director,Class managerClass,Class conductorClass) {
    Current=nil;TestDirector=director;DirectorClass=object_getClass(director);ManagerClass=managerClass;ConductorClass=conductorClass;
}
void PBNormalTestBegin(NSUUID *bt,NSUUID *nr,dispatch_queue_t q,BOOL (^selected)(void),BOOL (^pairedBondVerified)(void)){Begin(bt,nr,q,selected,pairedBondVerified);}
NSString *PBNormalTestInstallEndpointObserver(Class cls){return InstallEndpointObserver(cls);}
void PBNormalTestSetRefresh(void (*registration)(id,NSInteger,BOOL),void (*unregistered)(id,SEL,id,id)) {
    RegisterNativePipe=registration;OriginalUnregistered=unregistered;
}
void PBNormalTestUnregistered(id manager,id pipeManager,id endpoint){Unregistered(manager,@selector(scalablePipeManager:didUnregisterEndpoint:),pipeManager,endpoint);}
void PBNormalTestObserve(void){if(Current)ObserveAfterRefresh(Current);}
#endif
