#import <Foundation/Foundation.h>
#import <mach-o/loader.h>

// Optical PSK/key exchange and guarded native Bluetooth SMP milestones.
// The old OOBK registration is deferred; Watch.app completion is never fabricated.
typedef struct {
    Class candidate, manager, info, target, device, central, peripheral;
    Class session, config, auth, keyID, nullID, notify, pairingAgent;
} PBOpticalClasses;
NSString *PBInstallOpticalProbe(PBOpticalClasses classes, const struct mach_header_64 *owner);
id PBOpticalCopyConfiguration(id candidate, id configuration) NS_RETURNS_RETAINED;
void PBOpticalDidCreateSession(id candidate, id session);

#ifdef PB_OPTICAL_TESTING
NSString *PBOpticalPrepareForTesting(PBOpticalClasses classes);
BOOL PBOpticalCaptureForTesting(id candidate, NSData *key);
NSString *PBOpticalPhaseForTesting(id candidate);
void PBOpticalExpireForTesting(id candidate);
void PBOpticalSetRegisterForTesting(BOOL (*function)(id,NSData *,id));
void PBOpticalReconnectForTesting(id candidate);
void PBOpticalPollReconnectForTesting(id candidate);
BOOL PBOpticalOperationalSelectionForTesting(id candidate);
NSInteger PBOpticalBondReceiptForTesting(id central,NSUUID *uuid);
id PBOpticalStartPulseForTesting(id candidate,NSTimeInterval interval,unsigned limit);
NSDictionary *PBOpticalPulseSnapshotForTesting(id token);
void PBOpticalBondTimeoutForTesting(NSTimeInterval timeout);
NSInteger PBOpticalCachedBondForTesting(id candidate,NSTimeInterval age);
void PBOpticalObserveForTesting(id manager,id device,NSTimeInterval age);
void PBOpticalFoundForTesting(id block,id device,void (*original)(id,id));
#endif
