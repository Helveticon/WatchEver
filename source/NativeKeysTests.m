#import "NativeKeys.h"
#import "NativeKeysFixture.h"
#import "OpticalMaterial.h"
#include <stdio.h>
static NSUInteger Checks;
void PBLog(NSString *message) {(void)message;}
#define CHECK(...) do {Checks++;if (!(__VA_ARGS__)) {fprintf(stderr,"FAIL native keys: %s\n",#__VA_ARGS__);return 1;}} while (0)
static NSData *OOB(void) {NSMutableData *d=[NSMutableData dataWithLength:34];uint8_t *p=d.mutableBytes;p[0]='r';p[17]='c';return d;}
int main(void) {@autoreleasepool {
    PBInstallNativeKeyFixture();
    __block PBNativeKeys *context;__block NSString *why;
    NSUUID *uuid=[NSUUID UUID];
    [PBNativeKeys prepareForBluetoothUUID:uuid completion:^(PBNativeKeys *c,NSString *e){context=c;why=e;}];
    CHECK(context && !why && context.publicD.length==64 && context.publicC.length==64 && context.identity.length==48);
    __block PBNativeKeys *other;
    [PBNativeKeys prepareForBluetoothUUID:uuid completion:^(PBNativeKeys *c,NSString *e){other=c;why=e;}];
    CHECK(!other && why); // one owner of this native record
    PBOpticalMaterial *material=[PBOpticalMaterial createWithOOB:OOB() publicD:context.publicD publicC:context.publicC identity:context.identity owner:context error:&why];
    CHECK(material && !why && material.entries.count==13);
    NSMutableDictionary *peer=[NSMutableDictionary new];for (NSDictionary *entry in material.entries) peer[entry[@"type"]]=entry[@"data"];
    CHECK(![context prepareRegistrationWithNotifies:material.entries peer:peer error:&why]);
    __block BOOL ok;
    [context ingestPeer:@{} completion:^(BOOL value,NSString *e){ok=value;why=e;}];CHECK(!ok && why);
    [context ingestPeer:peer completion:^(BOOL value,NSString *e){ok=value;why=e;}];CHECK(ok && !why);
    CHECK([context prepareRegistrationWithNotifies:material.entries peer:peer error:&why]);
    NSMutableArray *bad=[material.entries mutableCopy];bad[1]=@{@"type":@(0xc548),@"data":[NSMutableData dataWithLength:70]};
    CHECK(![context prepareRegistrationWithNotifies:bad peer:peer error:&why]);
    PBNativeFixtureRegisterBluetoothUUID(uuid);
    CHECK(![context prepareRegistrationWithNotifies:material.entries peer:peer error:&why]);
    [PBNativeKeys prepareForBluetoothUUID:uuid completion:^(PBNativeKeys *c,NSString *e){other=c;why=e;}];CHECK(!other && why);
    for (NSInteger mode=1;mode<=2;mode++) {
        PBNativeFixtureSetMode(0);
        [PBNativeKeys prepareForBluetoothUUID:[NSUUID UUID] completion:^(PBNativeKeys *c,NSString *e){context=c;why=e;}];CHECK(context && !why);
        PBNativeFixtureSetMode(mode);
        [context ingestPeer:peer completion:^(BOOL value,NSString *e){ok=value;why=e;}];CHECK(!ok && why);
        CHECK(![context prepareRegistrationWithNotifies:material.entries peer:peer error:&why]);
    }
    PBNativeFixtureSetMode(0);
    // A stale enabled/unregistered device must be reset before querying or
    // publishing keys. The keys advertised are from the fresh generation.
    uuid=NSUUID.UUID;PBNativeFixtureSeedState(uuid,NO,YES);
    __block NSUInteger completed=0;
    [PBNativeKeys prepareForBluetoothUUID:uuid completion:^(PBNativeKeys *c,NSString *e){context=c;why=e;completed++;}];
    CHECK(context && !why && completed==1);
    CHECK(PBNativeFixtureResetCount(uuid)==1 && PBNativeFixtureQueryCount(uuid)==1);
    CHECK(*(const uint8_t *)context.publicD.bytes==11 && *(const uint8_t *)context.publicC.bytes==12);
    material=[PBOpticalMaterial createWithOOB:OOB() publicD:context.publicD publicC:context.publicC identity:context.identity owner:context error:&why];
    CHECK(material && !why);peer=[NSMutableDictionary new];for (NSDictionary *entry in material.entries)peer[entry[@"type"]]=entry[@"data"];
    [context ingestPeer:peer completion:^(BOOL value,NSString *e){ok=value;why=e;}];CHECK(ok && !why);
    CHECK([context prepareRegistrationWithNotifies:material.entries peer:peer error:&why]);
    PBNativeFixtureRegisterBluetoothUUID(uuid);CHECK(PBNativeFixtureResetCount(uuid)==1);
    [context verifyRegistrationMaterial:^(BOOL value,NSString *e){ok=value;why=e;}];CHECK(ok && !why);
    CHECK(![context isPendingOperationalSource]); // a fully registered record is never retried
    PBNativeFixtureSeedState(uuid,NO,YES);CHECK([context isPendingOperationalSource]);
    PBNativeFixtureRemovePeerMaterial(uuid);
    CHECK(![context isPendingOperationalSource]);
    [context verifyRegistrationMaterial:^(BOOL value,NSString *e){ok=value;why=e;}];CHECK(!ok && why);
    // Fully registered devices and a record owned by another preparation are
    // never reset. Native cleanup errors/postcondition failures publish no keys.
    uuid=NSUUID.UUID;PBNativeFixtureSeedState(uuid,YES,YES);
    [PBNativeKeys prepareForBluetoothUUID:uuid completion:^(PBNativeKeys *c,NSString *e){context=c;why=e;}];
    CHECK(!context && why && PBNativeFixtureResetCount(uuid)==0 && PBNativeFixtureQueryCount(uuid)==0);
    for(NSInteger mode=3;mode<=5;mode++) {
        uuid=NSUUID.UUID;PBNativeFixtureSeedState(uuid,NO,YES);PBNativeFixtureSetMode(mode);
        [PBNativeKeys prepareForBluetoothUUID:uuid completion:^(PBNativeKeys *c,NSString *e){context=c;why=e;}];
        CHECK(!context && why && PBNativeFixtureResetCount(uuid)==1 && PBNativeFixtureQueryCount(uuid)==0);
    }
    PBNativeFixtureSetMode(7);uuid=NSUUID.UUID;PBNativeFixtureSeedState(uuid,NO,YES);completed=0;
    [PBNativeKeys prepareForBluetoothUUID:uuid completion:^(PBNativeKeys *c,NSString *e){context=c;why=e;completed++;}];
    CHECK(context && !why && completed==1 && PBNativeFixtureQueryCount(uuid)==1);
    PBNativeFixtureSetMode(0);PBNativeFixtureSeedState(uuid,NO,YES);
    [PBNativeKeys prepareForBluetoothUUID:uuid completion:^(PBNativeKeys *c,NSString *e){other=c;why=e;}];
    CHECK(!other && why && PBNativeFixtureResetCount(uuid)==1);
    PBNativeFixtureSetMode(6);uuid=NSUUID.UUID;
    [PBNativeKeys prepareForBluetoothUUID:uuid completion:^(PBNativeKeys *c,NSString *e){context=c;why=e;}];CHECK(!context && why);
    PBNativeFixtureSetMode(0);
    // Reproduce the old late-unregister bug, and make the post-handoff guard
    // detect loss of the keys rather than reporting a clean registration.
    uuid=NSUUID.UUID;
    [PBNativeKeys prepareForBluetoothUUID:uuid completion:^(PBNativeKeys *c,NSString *e){context=c;why=e;}];CHECK(context && !why);
    material=[PBOpticalMaterial createWithOOB:OOB() publicD:context.publicD publicC:context.publicC identity:context.identity owner:context error:&why];
    peer=[NSMutableDictionary new];for(NSDictionary *entry in material.entries)peer[entry[@"type"]]=entry[@"data"];
    [context ingestPeer:peer completion:^(BOOL value,NSString *e){ok=value;why=e;}];CHECK(ok && !why);
    CHECK([context prepareRegistrationWithNotifies:material.entries peer:peer error:&why]);
    PBNativeFixtureSeedState(uuid,NO,YES);
    CHECK(![context prepareRegistrationWithNotifies:material.entries peer:peer error:&why]);
    PBNativeFixtureRegisterBluetoothUUID(uuid);CHECK(PBNativeFixtureResetCount(uuid)==1);
    [context verifyRegistrationMaterial:^(BOOL value,NSString *e){ok=value;why=e;}];CHECK(!ok && why);
    printf("PASS: %lu native key ownership, native ABI fixture, wire binding and registration refusal checks\n",(unsigned long)Checks);
}return 0;}
