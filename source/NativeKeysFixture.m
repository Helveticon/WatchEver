#import "NativeKeys.h"
#import "NativeKeysFixture.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
@interface NKData : NSObject { @public uint8_t flags[8];NSData *_secretData; } @end
@implementation NKData @end
@interface NKGroup : NSObject { @public id remote,local;NKData *_sharedSecret;id dh; } @end
@implementation NKGroup @end
@interface NKIdentity : NSObject @end
@implementation NKIdentity @end
@interface NKDevice : NSObject {
@public _Bool _isRegistered,_isEnabled,completedBluetooth;uint8_t flagsPadding[21];NSUUID *_nrUUID,*_bluetoothUUID;id ids,localIdentity,_remoteIdentity;
    NKGroup *_classDKeychainItems,*_classCKeychainItems;id padding[17];
}
- (void)setHasCompletedBluetoothPairing:(_Bool)value;
- (void)setLastSeenName:(id)value;
- (void)setLastSeenBuildVersion:(id)value;
- (void)setLastSeenAlwaysOnWiFiSupported:(_Bool)value;
- (void)setDeviceType:(uint8_t)value;
- (void)setLastSeenInnerLinkVersionHBO:(uint16_t)value;
- (void)setLocalInnerIPv6AddressBytesClassD:(id)value;
- (void)setRemoteInnerIPv6AddressBytesClassD:(id)value;
- (void)setLocalInnerIPv6AddressBytesClassC:(id)value;
- (void)setRemoteInnerIPv6AddressBytesClassC:(id)value;
@end
@implementation NKDevice
- (void)setHasCompletedBluetoothPairing:(_Bool)value { completedBluetooth=value; }
- (void)setLastSeenName:(id)value { (void)value; }
- (void)setLastSeenBuildVersion:(id)value { (void)value; }
- (void)setLastSeenAlwaysOnWiFiSupported:(_Bool)value { (void)value; }
- (void)setDeviceType:(uint8_t)value { (void)value; }
- (void)setLastSeenInnerLinkVersionHBO:(uint16_t)value { (void)value; }
- (void)setLocalInnerIPv6AddressBytesClassD:(id)value { assert([value length]==16); }
- (void)setRemoteInnerIPv6AddressBytesClassD:(id)value { assert([value length]==16); }
- (void)setLocalInnerIPv6AddressBytesClassC:(id)value { assert([value length]==16); }
- (void)setRemoteInnerIPv6AddressBytesClassC:(id)value { assert([value length]==16); }
@end
static NSMutableDictionary<NSUUID *,NKDevice *> *Nodes;
static NSMutableDictionary<NSUUID *,NSNumber *> *Generations,*Resets,*Queries;
static NSInteger Mode;
void PBNativeFixtureSetMode(NSInteger mode) {Mode=mode;}
static NSData *Bytes(NSUInteger n,uint8_t b) {NSMutableData *d=[NSMutableData dataWithLength:n];memset(d.mutableBytes,b,n);return d;}
static NKDevice *ForNR(id nr) {for (NKDevice *d in Nodes.allValues) if ([d->_nrUUID isEqual:nr]) return d;return nil;}
static void *CopyBT(Class cls,id uuid,BOOL create) {
    assert(cls==NKDevice.class);NKDevice *d=Nodes[uuid];
    if (!d && create) {d=[NKDevice new];d->_nrUUID=[NSUUID UUID];d->_bluetoothUUID=uuid;
        d->_classDKeychainItems=[NKGroup new];d->_classCKeychainItems=[NKGroup new];Nodes[uuid]=d;}
    return (__bridge_retained void *)d;
}
static uint8_t Generation(NKDevice *d) {return (uint8_t)[Generations[d->_bluetoothUUID] unsignedIntValue];}
static void *CopyIdentity(Class cls,id nr) {assert(cls==NKDevice.class && ForNR(nr));return (__bridge_retained void *)Bytes(48,3+10*Generation(ForNR(nr)));}
static void Query(Class cls,id nr,uint32_t level,void (^cb)(NSData *,NSData *,NSData *)) {
    assert(cls==NKDevice.class && ForNR(nr) && level==3);NKDevice *d=ForNR(nr);
    Queries[d->_bluetoothUUID]=@([Queries[d->_bluetoothUUID] unsignedIntegerValue]+1);
    if(Mode==6)d->_isEnabled=YES;
    cb(Bytes(64,Mode==1 ? 7 : 1+10*Generation(d)),Bytes(64,2+10*Generation(d)),nil);
}
static void IngestIdentity(Class cls,NSData *data,id nr,void (^cb)(id)) {
    assert(cls==NKDevice.class && data.length==48);NKDevice *d=ForNR(nr);d->_remoteIdentity=[NKIdentity new];cb(d);
}
static void IngestD(Class cls,NSData *data,id nr,void (^cb)(id)) {
    assert(cls==NKDevice.class && data.length==64);NKDevice *d=ForNR(nr);NKData *secret=[NKData new];secret->_secretData=Bytes(32,4+10*Generation(d));d->_classDKeychainItems->_sharedSecret=secret;cb(d);
}
static void IngestC(Class cls,NSData *data,id nr,void (^cb)(id)) {
    assert(cls==NKDevice.class && data.length==64);if (Mode==2) {cb(nil);return;}
    NKDevice *d=ForNR(nr);NKData *secret=[NKData new];secret->_secretData=Bytes(32,5+10*Generation(d));d->_classCKeychainItems->_sharedSecret=secret;cb(d);
}
static void ResetPending(Class cls,id nr,void (^cb)(int64_t,NSString *)) {
    NKDevice *d=ForNR(nr);assert(cls==NKDevice.class && d && !d->_isRegistered && d->_isEnabled);
    NSUUID *bt=d->_bluetoothUUID;Resets[bt]=@([Resets[bt] unsignedIntegerValue]+1);
    if(Mode==3){cb(-1,@"fixture cleanup failure");return;}
    if(Mode==4){cb(0,nil);return;} // success result without disabled postcondition
    d->_isEnabled=NO;d->completedBluetooth=NO;d->_remoteIdentity=nil;
    d->_classDKeychainItems=[NKGroup new];d->_classCKeychainItems=[NKGroup new];
    Generations[bt]=@(Generation(d)+1);
    if(Mode==5) {
        Nodes[bt]=nil;NKDevice *replacement=CFBridgingRelease(CopyBT(cls,bt,YES));replacement->_isRegistered=YES;
    }
    cb(0,nil);if(Mode==7)cb(0,nil);
}
void PBInstallNativeKeyFixture(void) {
    Nodes=[NSMutableDictionary new];Generations=[NSMutableDictionary new];Resets=[NSMutableDictionary new];Queries=[NSMutableDictionary new];Mode=0;
    PBNativeKeyFunctions f={CopyBT,CopyIdentity,Query,IngestIdentity,IngestD,IngestC,ResetPending};
    NSString *refusal=PBPrepareNativeKeysForTesting(f,NKDevice.class,NKGroup.class,NKData.class,NKIdentity.class);
    if (refusal) {fprintf(stderr,"Native fixture: %s\n",refusal.UTF8String);abort();}
}
void PBNativeFixtureRegisterBluetoothUUID(NSUUID *uuid) {
    NKDevice *node=Nodes[uuid];assert(node && node->completedBluetooth);
    if(node->_isEnabled && !node->_isRegistered)ResetPending(NKDevice.class,node->_nrUUID,^(int64_t result,NSString *error){assert(!result && !error);});
    node->_isRegistered=YES;node->_isEnabled=YES;
}
void PBNativeFixtureSeedState(NSUUID *uuid,BOOL registered,BOOL enabled) {
    NKDevice *node=CFBridgingRelease(CopyBT(NKDevice.class,uuid,YES));node->_isRegistered=registered;node->_isEnabled=enabled;
}
NSUInteger PBNativeFixtureResetCount(NSUUID *uuid) {return [Resets[uuid] unsignedIntegerValue];}
NSUInteger PBNativeFixtureQueryCount(NSUUID *uuid) {return [Queries[uuid] unsignedIntegerValue];}
void PBNativeFixtureRemovePeerMaterial(NSUUID *uuid) {
    NKDevice *node=Nodes[uuid];assert(node);node->_remoteIdentity=nil;node->_classDKeychainItems->_sharedSecret=nil;
}
