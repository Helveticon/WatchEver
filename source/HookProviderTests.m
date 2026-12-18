#import "HookProvider.h"
#include <assert.h>
#include <dlfcn.h>

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        assert(argc == 4);
        NSString *engine = [NSString stringWithUTF8String:argv[1]];
        NSString *withoutAPI = [NSString stringWithUTF8String:argv[2]];
        BOOL global = strcmp(argv[3], "global") == 0;
        PBHookProvider provider = {0};
        NSString *source = nil;
        if (global) {
            void *handle = dlopen(engine.fileSystemRepresentation, RTLD_NOW | RTLD_GLOBAL);
            assert(handle);
            assert(PBResolveHookProvider(@[], &provider, &source) == nil);
            assert(provider.hook && !provider.handle && [source containsString:@"already loaded"]);
        } else {
            assert(dlsym(RTLD_DEFAULT, "MSHookFunction") == NULL);
            NSString *missing = [engine stringByAppendingString:@".missing"];
            NSString *failure = PBResolveHookProvider(@[missing], &provider, &source);
            assert([failure containsString:@"dlopen"] && !provider.hook && !provider.handle);
            failure = PBResolveHookProvider(@[withoutAPI], &provider, &source);
            assert([failure containsString:@"has no MSHookFunction"] && !provider.hook);
            assert(PBResolveHookProvider(@[missing, withoutAPI, engine], &provider, &source) == nil);
            assert(provider.hook && provider.handle && [source containsString:@"opened installed library"]);
        }
        void *original = NULL;
        void *target = (void *)(uintptr_t)0x12345678;
        provider.hook(target, (void *)(uintptr_t)0x87654321, &original);
        assert(original == target);
        printf("PASS: hook provider %s path; real dlopen/dlsym and three-pointer C ABI\n", global ? "already loaded" : "explicit library");
    }
    return 0;
}
