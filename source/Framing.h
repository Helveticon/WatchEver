#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

uint16_t PBInternetChecksum(const uint8_t *bytes, NSUInteger length);
BOOL PBIsIKEPacket(NSData *data);
NSData * _Nullable PBWrapIKE(NSData *data);

// One decoder per pairing candidate; never shared between Bluetooth links.
@interface PBFrameDecoder : NSObject
@property(nonatomic, readonly) NSUInteger bufferedLength;
- (nullable NSArray<NSData *> *)push:(NSData *)data error:(NSError **)error;
@end

NS_ASSUME_NONNULL_END
