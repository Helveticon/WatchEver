#import "HookProvider.h"
#include <dlfcn.h>

static NSString *LinkerError(void) {
    const char *error = dlerror();
    NSString *text = error ? [NSString stringWithUTF8String:error] : @"unknown linker error";
    return text.length > 256 ? [[text substringToIndex:256] stringByAppendingString:@"…"] : text;
}

static NSString *SymbolOwner(void *symbol, NSString *fallback) {
    Dl_info owner = {0};
    if (dladdr(symbol, &owner) && owner.dli_fname)
        return [NSString stringWithUTF8String:owner.dli_fname];
    return fallback;
}

NSString *PBResolveHookProvider(NSArray<NSString *> *paths, PBHookProvider *result,
                                NSString **source) {
    *result = (PBHookProvider){0};
    if (source) *source = nil;
    dlerror();
    void *symbol = dlsym(RTLD_DEFAULT, "MSHookFunction");
    if (symbol) {
        result->hook = (PBHookFunction)symbol;
        if (source) *source = [@"already loaded: " stringByAppendingString:SymbolOwner(symbol, @"RTLD_DEFAULT")];
        return nil;
    }
    NSMutableArray<NSString *> *errors = [NSMutableArray new];
    for (NSString *path in paths) {
        dlerror();
        void *handle = dlopen(path.fileSystemRepresentation, RTLD_NOW | RTLD_LOCAL);
        if (!handle) {
            [errors addObject:[NSString stringWithFormat:@"%@ dlopen: %@", path, LinkerError()]];
            continue;
        }
        dlerror();
        symbol = dlsym(handle, "MSHookFunction");
        if (symbol) {
            result->hook = (PBHookFunction)symbol;
            result->handle = handle;
            if (source) *source = [@"opened installed library: " stringByAppendingString:SymbolOwner(symbol, path)];
            // Do not dlclose: both the hook implementation and its trampolines
            // must remain mapped for the lifetime of the process.
            return nil;
        }
        [errors addObject:[NSString stringWithFormat:@"%@ has no MSHookFunction: %@", path, LinkerError()]];
        dlclose(handle);
    }
    return [@"Native hook engine unavailable; " stringByAppendingString:[errors componentsJoinedByString:@" | "]];
}
