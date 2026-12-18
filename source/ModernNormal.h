#import <Foundation/Foundation.h>
#import <mach-o/loader.h>
#import "HookProvider.h"
NSString *PBPrepareModernNormal(const struct mach_header_64 *owner,PBHookProvider provider);
id PBArmModernNormal(NSUUID *bt,NSUUID *nr,dispatch_queue_t queue,BOOL (^authenticatedSource)(void));
void PBDisarmModernNormal(id token);
BOOL PBModernProposalAllowed(id link);
NSData *PBModernPreludeFromNative(NSData *native);
BOOL PBModernPreludeValid(NSData *data);
#ifdef PB_MODERN_TESTING
void PBModernTestConfigure(Class cls,BOOL (*start)(id,SEL),void (*send)(id,id,id),void (*read)(id,BOOL),BOOL (*setup)(id));
BOOL PBModernTestStart(id link);
void PBModernTestSend(id link,id data,id channel);
void PBModernTestRead(id link,BOOL urgent);
BOOL PBModernTestSetup(id link);
#endif
