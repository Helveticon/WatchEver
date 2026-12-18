#import <Foundation/Foundation.h>
struct mach_header_64;

// Optional 22B91 experiment: release the discovery/control BLE connection only
// after native auth-method selection and native IKE teardown have completed.
// No authentication is changed.
NSString *PBInstallControlRelease(Class candidate, Class manager, Class central, Class peripheral, Class session, Class ikeSA);
NSString *PBPrepareControlReleaseNative(const struct mach_header_64 *owner);
#if defined(PB_CONTROL_RELEASE_TESTING)
void PBControlReleaseSetPipeCleanupForTesting(void (*cleanup)(id));
#endif
void PBArmControlRelease(id candidate);
void PBConsiderControlRelease(id candidate);
// Consume a matching completed release once, for a camera-bound transport retry.
BOOL PBClaimReleasedControlReconnect(id candidate,id peripheral);

