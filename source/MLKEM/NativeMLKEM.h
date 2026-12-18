#import <Foundation/Foundation.h>
NSString * _Nullable PBPrepareMLKEMHandlerClass(Class _Nonnull base);
id _Nullable PBCreateMLKEMHandler(void) NS_RETURNS_RETAINED;
id _Nullable PBCreateMLKEMResponder(NSData * _Nonnull publicKey) NS_RETURNS_RETAINED;
id _Nullable PBCreateMLKEMHandlerForMethod(NSUInteger method) NS_RETURNS_RETAINED;
id _Nullable PBCreateMLKEMResponderForMethod(NSUInteger method,NSData * _Nonnull publicKey) NS_RETURNS_RETAINED;
NSString * _Nullable PBInstallMLKEMBackend(Class _Nonnull sessionClass, Class _Nonnull handlerClass);
