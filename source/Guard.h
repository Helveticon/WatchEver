#import <Foundation/Foundation.h>
#import <mach-o/loader.h>

// nil means the exact executable identity matched. Refusals include the
// observed value so they remain useful when startup log messages are missed.
NSString * _Nullable PBExecutableRefusal(const char * _Nullable version,
    const char * _Nullable program, int sysctlError,
    const struct mach_header_64 * _Nullable header);

NSString * _Nullable PBPairingCodeRefusal(NSData * _Nonnull sendCode,
                                         NSData * _Nonnull receiverCode);

BOOL PBCodeRangeIsMapped(const struct mach_header_64 * _Nonnull header,
                         uintptr_t address, size_t length);

NSString * _Nonnull PBTextLayoutDescription(const struct mach_header_64 * _Nullable header);
