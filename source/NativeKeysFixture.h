#import <Foundation/Foundation.h>
void PBInstallNativeKeyFixture(void);
void PBNativeFixtureRegisterBluetoothUUID(NSUUID *uuid);
void PBNativeFixtureSetMode(NSInteger mode);
void PBNativeFixtureSeedState(NSUUID *uuid,BOOL registered,BOOL enabled);
NSUInteger PBNativeFixtureResetCount(NSUUID *uuid);
NSUInteger PBNativeFixtureQueryCount(NSUUID *uuid);
void PBNativeFixtureRemovePeerMaterial(NSUUID *uuid);
