#import <Foundation/Foundation.h>

typedef struct NEVirtualInterface_s *PBVirtualInterface;

NSString * _Nullable PBInstallNativeProposal(Class _Nonnull candidateClass,
    Class _Nonnull sessionClass, Class _Nonnull kemClass);
NSString * _Nullable PBInstallModernListenerProposal(Class _Nonnull listenerClass);
#ifdef PB_TESTING
void PBModernProposalScopeForTesting(BOOL (^ _Nullable scope)(id _Nullable));
#endif
void PBLog(NSString * _Nonnull message);
void PBSetStatus(NSString * _Nonnull message);
