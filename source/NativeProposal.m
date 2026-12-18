// Compiled without ARC: preserve the native initializer's consumed self and
// retained result across the C IMP wrapper, without changing ownership.
#import "NativeProposal.h"
#import "OpticalProbe.h"
#import "ModernNormal.h"
#import <objc/runtime.h>
#include <dlfcn.h>

@interface NSObject (PBProposalAPI)
- (instancetype)initWithMethod:(NSUInteger)method;
- (NSUInteger)method;
- (NSArray *)proposals;
- (void)setAdditionalKEMProtocols:(NSDictionary *)protocols;
- (NSDictionary *)additionalKEMProtocols;
- (void)setProposals:(NSArray *)proposals;
@end

typedef id (*SessionInit)(id, SEL, id, id, id, id, PBVirtualInterface, id, id, id);
static SessionInit OriginalInit;
static Class CandidateClass;
static Class KEMClass;
typedef id (*ListenerInit)(id,SEL,id,id,id,id,id,id);
static ListenerInit OriginalListenerInit;
#ifdef PB_TESTING
static BOOL (^TestModernScope)(id);
void PBModernProposalScopeForTesting(BOOL (^scope)(id)){[TestModernScope release];TestModernScope=[scope copy];}
#endif
static BOOL ModernScope(id delegate){
#ifdef PB_TESTING
    if(TestModernScope)return TestModernScope(delegate);
#endif
    return PBModernProposalAllowed(delegate);
}
// Return a +1 deep proposal copy: never alter a shared listener/configuration
// or weaken another device's algorithms/authentication settings.
static id ModernCopy(id ikeConfig,id delegate){
    if(!ModernScope(delegate))return nil;
    if(![ikeConfig respondsToSelector:@selector(copyWithZone:)] || ![ikeConfig respondsToSelector:@selector(proposals)] || ![ikeConfig respondsToSelector:@selector(setProposals:)]){
        PBLog(@"Proposal: modern ML-KEM-768 refused; configuration copy API differs");return nil;
    }
    NSArray *rows=[ikeConfig proposals];
    if(![rows isKindOfClass:NSArray.class] || !rows.count || rows.count>16)return nil;
    id kem=[[KEMClass alloc] initWithMethod:36];
    if(!kem || [kem method]!=36){[kem release];return nil;}
    NSMutableArray *copies=[NSMutableArray arrayWithCapacity:rows.count];BOOL valid=YES;
    for(id original in rows){
        if(![original respondsToSelector:@selector(copyWithZone:)] || ![original respondsToSelector:@selector(setAdditionalKEMProtocols:)]){valid=NO;break;}
        id proposal=[original copy];
        if(!proposal || proposal==original){[proposal release];valid=NO;break;}
        id existing=[proposal respondsToSelector:@selector(additionalKEMProtocols)]?[proposal additionalKEMProtocols]:nil;
        if(existing && ![existing isKindOfClass:NSDictionary.class]){[proposal release];valid=NO;break;}
        NSMutableDictionary *protocols=existing?[[existing mutableCopy] autorelease]:[NSMutableDictionary dictionary];
        protocols[@6]=@[kem];[proposal setAdditionalKEMProtocols:protocols];[copies addObject:proposal];[proposal release];
    }
    [kem release];
    if(!valid){PBLog(@"Proposal: modern ML-KEM-768 refused; proposal copy/schema differs");return nil;}
    id result=[ikeConfig copy];
    if(!result || result==ikeConfig){[result release];return nil;}
    [result setProposals:copies];
    PBLog([NSString stringWithFormat:@"Proposal: selected modern normal ADDKE1=MLKEM768(36), copiedProposals=%lu; native DH/ciphers/authentication preserved",(unsigned long)copies.count]);
    return result;
}
static id Listener(id self,SEL cmd,id config,id name,id packetDelegate,id queue,id delegate,id delegateQueue){
    id copy=ModernCopy(config,packetDelegate);
    id result=OriginalListenerInit(self,cmd,copy?:config,name,packetDelegate,queue,delegate,delegateQueue);
    [copy release];return result;
}

static id Init(id self, SEL command, id ikeConfig, id firstChildConfig,
               id sessionConfig, id queue, PBVirtualInterface ipsecInterface, id socketHandler,
               id kernelName, id packetDelegate) {
    if ([packetDelegate isKindOfClass:CandidateClass]) {
        id kem = [[KEMClass alloc] initWithMethod:37];
        if (kem && [kem method] == 37) {
            NSArray *proposals = [ikeConfig proposals];
            NSUInteger modified = 0;
            for (id proposal in proposals) {
                if ([proposal respondsToSelector:@selector(setAdditionalKEMProtocols:)]) {
                    [proposal setAdditionalKEMProtocols:@{@6:@[kem]}];
                    modified++;
                }
            }
            PBLog([NSString stringWithFormat:@"Proposal: pairing-only ADDKE1=MLKEM1024(37), proposals=%lu modified=%lu",
                                             (unsigned long)proposals.count, (unsigned long)modified]);
        } else {
            PBLog(@"Proposal unchanged: native ML-KEM proposal object unavailable");
        }
        [kem release];
    }
    id modernConfig=ModernCopy(ikeConfig,packetDelegate);
    id opticalConfig = PBOpticalCopyConfiguration(packetDelegate, sessionConfig);
    id result = OriginalInit(self, command, modernConfig ?: ikeConfig, firstChildConfig, opticalConfig ?: sessionConfig,
                             queue, ipsecInterface, socketHandler, kernelName, packetDelegate);
    if (opticalConfig) PBOpticalDidCreateSession(packetDelegate, result);
    [opticalConfig release];
    [modernConfig release];
    return result;
}

NSString *PBInstallNativeProposal(Class candidateClass, Class sessionClass,
                                  Class kemClass) {
    if (OriginalInit) return @"Native proposal hook is already installed";
    SEL selector = sel_registerName("initWithIKEConfig:firstChildConfig:sessionConfig:queue:ipsecInterface:ikeSocketHandler:kernelSASessionName:packetDelegate:");
    Method init = class_getInstanceMethod(sessionClass, selector);
    if (!candidateClass || !kemClass || !init ||
        method_getNumberOfArguments(init) != 10)
        return @"Native IKE session initializer/classes unavailable";
    char type[32] = {0};
    method_getReturnType(init, type, sizeof(type));
    if (type[0] != '@') return @"Native session initializer return signature differs";
    for (unsigned i = 2; i < 10; i++) {
        method_getArgumentType(init, i, type, sizeof(type));
        BOOL matches = i == 6 ? strcmp(type, "^{NEVirtualInterface_s=}") == 0 :
                        i == 7 ? strcmp(type, "@?") == 0 : type[0] == '@';
        if (!matches)
            return [NSString stringWithFormat:@"Native initializer argument %u differs: actual=%s, full=%s",
                                              i, type, method_getTypeEncoding(init)];
    }
    Method constructor = class_getInstanceMethod(kemClass, @selector(initWithMethod:));
    Method getter = class_getInstanceMethod(kemClass, @selector(method));
    if (!constructor || !getter)
        return [NSString stringWithFormat:@"Native KEM API unavailable: class=%@ initWithMethod=%u method=%u",
                                          NSStringFromClass(kemClass), constructor != NULL, getter != NULL];
    if (strcmp(method_getTypeEncoding(constructor), "@24@0:8Q16") ||
        strcmp(method_getTypeEncoding(getter), "Q16@0:8"))
        return [NSString stringWithFormat:@"Native KEM API signature differs: init=%s method=%s",
                    method_getTypeEncoding(constructor), method_getTypeEncoding(getter)];
    // The 22B91 factory is objc_direct, not a runtime selector. The separate
    // ML-KEM backend adapter must be installed before activating this proposal.
    // This probe verifies only the proposal object.
    id probe = [[kemClass alloc] initWithMethod:37];
    NSUInteger actualMethod = probe ? [probe method] : 0;
    [probe release];
    if (actualMethod != 37)
        return [NSString stringWithFormat:@"Native KEM proposal object failed: method=%lu",
                                          (unsigned long)actualMethod];
    PBLog(@"Native KEM preflight: proposal object method=37; backend generation deferred to native IKE");
    CandidateClass = candidateClass;
    KEMClass = kemClass;
    OriginalInit = (SessionInit)method_getImplementation(init);
    method_setImplementation(init, (IMP)Init);
    Class listener=objc_getClass("NEIKEv2Listener");
    if(listener){NSString *error=PBInstallModernListenerProposal(listener);if(error)return error;}
    return nil;
}
NSString *PBInstallModernListenerProposal(Class cls){
    if(OriginalListenerInit)return @"Modern listener proposal hook already installed";
    SEL sel=sel_registerName("initWithListenerIKEConfig:kernelSASessionName:packetDelegate:listenerQueue:delegate:delegateQueue:");
    Method method=class_getInstanceMethod(cls,sel);
    if(!KEMClass || !method || strcmp(method_getTypeEncoding(method),"@64@0:8@16@24@32@40@48@56"))return @"Modern listener initializer ABI differs";
    id probe=[[KEMClass alloc] initWithMethod:36];BOOL valid=probe && [probe method]==36;[probe release];
    if(!valid)return @"Modern listener ML-KEM-768 proposal object unavailable";
    OriginalListenerInit=(ListenerInit)method_getImplementation(method);
    method_setImplementation(method,(IMP)Listener);
    PBLog(@"Proposal: modern listener and session configuration hooks installed; ADDKE36 restricted to authenticated state-13 link");return nil;
}
