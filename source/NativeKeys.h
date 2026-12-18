#import <Foundation/Foundation.h>
#import <mach-o/loader.h>

// Direct 22B91 helpers. The two copy functions return retained ObjC objects.
typedef struct {
    void *(*copyBT)(Class,id,BOOL);
    void *(*copyIdentity)(Class,id);
    void (*query)(Class,id,uint32_t,void (^)(NSData *,NSData *,NSData *));
    void (*identity)(Class,NSData *,id,void (^)(id));
    void (*classD)(Class,NSData *,id,void (^)(id));
    void (*classC)(Class,NSData *,id,void (^)(id));
    void (*resetPending)(Class,id,void (^)(int64_t,NSString *));
} PBNativeKeyFunctions;

NSString *PBPrepareNativeKeys(const struct mach_header_64 *owner);
BOOL PBNativeKeysQueueMatches(dispatch_queue_t queue);
@interface PBNativeKeys : NSObject
@property(nonatomic,readonly) NSData *publicD;
@property(nonatomic,readonly) NSData *publicC;
@property(nonatomic,readonly) NSData *identity;
@property(nonatomic,readonly) NSUUID *nativeUUID;
- (BOOL)isPendingOperationalSource;
+ (void)prepareForBluetoothUUID:(NSUUID *)uuid completion:(void (^)(PBNativeKeys *,NSString *))completion;
- (void)ingestPeer:(NSDictionary<NSNumber *,NSData *> *)fields completion:(void (^)(BOOL,NSString *))completion;
- (BOOL)prepareRegistrationWithNotifies:(NSArray<NSDictionary *> *)entries peer:(NSDictionary<NSNumber *,NSData *> *)fields error:(NSString **)error;
- (void)verifyRegistrationMaterial:(void (^)(BOOL,NSString *))completion;
@end

#if defined(PB_OPTICAL_TESTING) || defined(PB_NATIVE_KEYS_TESTING)
NSString *PBPrepareNativeKeysForTesting(PBNativeKeyFunctions functions,Class device,Class group,Class data,Class identity);
#endif
