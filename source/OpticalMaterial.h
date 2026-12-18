#import <Foundation/Foundation.h>

// Public-notify encoding. The supplied owner retains its corresponding keys.
@interface PBOpticalMaterial : NSObject
@property(nonatomic, readonly) NSArray<NSDictionary *> *entries;
+ (instancetype)createWithOOB:(NSData *)oob error:(NSString **)error;
+ (instancetype)createWithOOB:(NSData *)oob publicD:(NSData *)publicD publicC:(NSData *)publicC
                    identity:(NSData *)identity owner:(id)owner error:(NSString **)error;
@end
