#import <Foundation/Foundation.h>

typedef void (*PBHookFunction)(void * _Nonnull target, void * _Nonnull replacement,
                                void * _Nullable * _Nullable original);
typedef struct {
    PBHookFunction _Nullable hook;
    void * _Nullable handle; // retained dlopen reference; keep alive while hooks exist
} PBHookProvider;

NSString * _Nullable PBResolveHookProvider(NSArray<NSString *> * _Nonnull paths,
    PBHookProvider * _Nonnull result, NSString * _Nullable * _Nullable source);
