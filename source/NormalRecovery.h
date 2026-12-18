#import <Foundation/Foundation.h>
#import <mach-o/loader.h>
NSString *PBPrepareNormalRecovery(const struct mach_header_64 *owner);
void PBDisableNormalRefresh(void);
void PBArmNormalRecovery(NSUUID *bluetoothUUID, NSUUID *nativeUUID, dispatch_queue_t queue, BOOL (^stillSelected)(void), BOOL (^pairedBondVerified)(void));
#ifdef PB_NORMAL_TESTING
void PBNormalTestConfigure(id director, Class managerClass, Class conductorClass);
void PBNormalTestBegin(NSUUID *bluetoothUUID, NSUUID *nativeUUID, dispatch_queue_t queue, BOOL (^stillSelected)(void), BOOL (^pairedBondVerified)(void));
NSString *PBNormalTestInstallEndpointObserver(Class cls);
void PBNormalTestSetRefresh(void (*registration)(id,NSInteger,BOOL),void (*unregistered)(id,SEL,id,id));
void PBNormalTestUnregistered(id manager,id pipeManager,id endpoint);
void PBNormalTestObserve(void);
#endif
