#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <os/log.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <sys/sysctl.h>
#include <unistd.h>
#include <errno.h>
#include <dlfcn.h>
#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#endif
#import "Framing.h"
#import "Guard.h"
#import "NativeProposal.h"
#import "MLKEM/NativeMLKEM.h"
#import "ControlRelease.h"
#import "OpticalProbe.h"

@protocol PBPacketReceiver <NSObject>
- (void)receivePacketData:(NSData *)data;
@end

static BOOL (*OriginalSend)(id, SEL, NSData *);
static void (*OriginalSetReceiver)(id, SEL, id);
static char ReceiverKey;
static char InitBudgetKey;
static NSString *Status;
#ifdef PB_TESTING
static NSMutableArray<NSString *> *TestMessages;
NSArray<NSString *> *PBLogsForTesting(void) {
    @synchronized(NSObject.class) { return TestMessages ? [TestMessages copy] : @[]; }
}
void PBClearLogsForTesting(void) {
    @synchronized(NSObject.class) { [TestMessages removeAllObjects]; }
}
#endif

void PBLog(NSString *message) {
#ifndef PB_TESTING
    static os_log_t log;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ log = os_log_create("local.pairback.framing", "pairing"); });
    os_log_with_type(log, OS_LOG_TYPE_DEFAULT, "[PairingFraming] %{public}s",
                     message.UTF8String);
#else
    @synchronized(NSObject.class) {
        if (!TestMessages) TestMessages = [NSMutableArray new];
        [TestMessages addObject:message];
    }
#endif
}

@interface PBFramingReceiver : NSObject <PBPacketReceiver>
@property(nonatomic, weak) id candidate;
- (instancetype)initWithReceiver:(id<PBPacketReceiver>)receiver;
@end

@implementation PBFramingReceiver {
    id<PBPacketReceiver> _receiver;
    PBFrameDecoder *_decoder;
}
- (instancetype)initWithReceiver:(id<PBPacketReceiver>)receiver {
    if ((self = [super init])) {
        _receiver = receiver;
        _decoder = [PBFrameDecoder new];
    }
    return self;
}
- (void)receivePacketData:(NSData *)data {
    @synchronized (self) {
        if (![data isKindOfClass:NSData.class]) {
            PBLog(@"RX rejected: argument is not NSData");
            return;
        }
        // Accept a complete legacy response too. A first SPI byte of 0x04
        // alone must never cause a valid raw IKE packet to be misclassified.
        if (_decoder.bufferedLength == 0 && PBIsIKEPacket(data)) {
            PBLog([NSString stringWithFormat:@"RX raw passthrough: %lu bytes",
                                             (unsigned long)data.length]);
            [_receiver receivePacketData:data];
            return;
        }
        NSError *error = nil;
        NSArray<NSData *> *packets = [_decoder push:data error:&error];
        if (!packets) {
            PBLog([NSString stringWithFormat:@"RX rejected: %@",
                                             error.localizedDescription]);
            return;
        }
        for (NSData *packet in packets) {
            const uint8_t *p = packet.bytes;
            PBLog([NSString stringWithFormat:@"RX unwrapped: %lu bytes, exchange=%u, response=%u",
                (unsigned long)packet.length, p[18], (p[19] & 0x20) != 0]);
            BOOL informational = p[18] == 37;
            [_receiver receivePacketData:packet];
            if (informational) PBConsiderControlRelease(self.candidate);
        }
    }
}
@end

static NSString *CurrentStatusLine(void) {
    NSString *current;
    @synchronized(PBFramingReceiver.class) { current = Status; }
    return [NSString stringWithFormat:@"Status v0.5.19: %@", current ?: @"initializing; no final status published"];
}

void PBSetStatus(NSString *message) {
    @synchronized(PBFramingReceiver.class) { Status = [message copy]; }
    PBLog(CurrentStatusLine());
}

static void SetReceiver(id self, SEL command, id receiver) {
    if (!receiver || ![receiver respondsToSelector:@selector(receivePacketData:)]) {
        OriginalSetReceiver(self, command, receiver);
        return;
    }
    if ([receiver isKindOfClass:PBFramingReceiver.class]) {
        objc_setAssociatedObject(self, &ReceiverKey, receiver, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        OriginalSetReceiver(self, command, receiver);
        PBLog([@"Pairing candidate armed with uIKE receiver; " stringByAppendingString:CurrentStatusLine()]);
        return;
    }
    PBFramingReceiver *proxy = [[PBFramingReceiver alloc] initWithReceiver:receiver];
    proxy.candidate = self;
    PBArmControlRelease(self);
    objc_setAssociatedObject(self, &ReceiverKey, proxy, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    OriginalSetReceiver(self, command, proxy);
    PBLog([@"Pairing candidate armed with uIKE receiver; " stringByAppendingString:CurrentStatusLine()]);
}

static BOOL Send(id self, SEL command, NSData *data) {
    // Do not change a candidate unless its receive path is armed as well.
    if (!objc_getAssociatedObject(self, &ReceiverKey)) {
        // Some setup paths may already have assigned the receiver directly.
        // Use the real runtime ivar, never a guessed memory offset.
        Ivar ivar = class_getInstanceVariable(object_getClass(self), "_ikePacketReceiver");
        id receiver = ivar ? object_getIvar(self, ivar) : nil;
        if (receiver && [receiver respondsToSelector:@selector(receivePacketData:)])
            SetReceiver(self, @selector(setPacketReceiver:), receiver);
    }
    if (!objc_getAssociatedObject(self, &ReceiverKey)) {
        PBLog(@"TX unchanged: pairing receiver is not armed");
        return OriginalSend(self, command, data);
    }
    if (!PBIsIKEPacket(data)) {
        PBLog([NSString stringWithFormat:@"TX unchanged: argument class=%@, IKE header check failed",
                                         NSStringFromClass([data class])]);
        return OriginalSend(self, command, data);
    }
    const uint8_t *p = data.bytes;
    // A peer rejection previously caused >1000 new sessions/minute. Bound
    // all new SA_INIT sessions for this candidate, including failures later in
    // the exchange. Only a new candidate receives a fresh experimental budget.
    if (p[18] == 34 && (p[19] & 0x08) && !(p[19] & 0x20)) {
      @synchronized(self) {
        NSMutableDictionary *budget = objc_getAssociatedObject(self, &InitBudgetKey);
        if (!budget) {
            budget = [NSMutableDictionary dictionary];
            objc_setAssociatedObject(self, &InitBudgetKey, budget, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }
        NSData *spi = [data subdataWithRange:NSMakeRange(0, 8)];
        if (![budget[@"spi"] isEqual:spi]) {
            budget[@"spi"] = spi;
            budget[@"count"] = @([budget[@"count"] unsignedIntegerValue] + 1);
        }
        if ([budget[@"count"] unsignedIntegerValue] > 8) {
            if (!budget[@"reported"]) {
                budget[@"reported"] = @YES;
                PBLog(@"Test budget exhausted: eight SA_INIT sessions for this candidate; further INIT packets withheld until a new candidate");
            }
            // Withholding the packet makes native IKE wait for its normal
            // timeout, avoiding an immediate local-send-error retry loop.
            return YES;
        }
      }
    }
    NSData *frame = PBWrapIKE(data);
    BOOL sent = OriginalSend(self, command, frame);
    PBLog([NSString stringWithFormat:@"TX wrapped: %lu -> %lu bytes, exchange=%u, accepted=%u; %@",
        (unsigned long)data.length, (unsigned long)frame.length, p[18], sent != NO, CurrentStatusLine()]);
    return sent;
}

static BOOL MethodMatches(Method method, char result) {
    if (!method || method_getNumberOfArguments(method) != 3) return NO;
    char type[32] = {0};
    method_getReturnType(method, type, sizeof(type));
    if (type[0] != result) return NO;
    method_getArgumentType(method, 2, type, sizeof(type));
    return type[0] == '@';
}

static BOOL Install(Class candidate) {
    if (!candidate || OriginalSend || OriginalSetReceiver) return NO;
    Method send = class_getInstanceMethod(candidate, @selector(sendPacketData:));
    Method set = class_getInstanceMethod(candidate, @selector(setPacketReceiver:));
    if (!MethodMatches(send, @encode(BOOL)[0]) || !MethodMatches(set, 'v')) return NO;
    OriginalSend = (BOOL (*)(id, SEL, NSData *))method_getImplementation(send);
    OriginalSetReceiver = (void (*)(id, SEL, id))method_getImplementation(set);
    method_setImplementation(set, (IMP)SetReceiver);
    method_setImplementation(send, (IMP)Send);
    return YES;
}

#ifdef PB_TESTING
BOOL PBInstallForTesting(Class candidate) { return Install(candidate); }
#else
static NSString *ExecutableRefusal(const struct mach_header_64 *header) {
    // Refuse other iOS builds or altered daemon images before installing hooks.
    char version[64] = {0}; size_t length = sizeof(version);
    errno = 0;
    int result = sysctlbyname("kern.osversion", version, &length, NULL, 0);
    int error = result ? errno : 0;
    return PBExecutableRefusal(version, getprogname(), error, header);
}

static uintptr_t UnsignedIMP(IMP imp) {
#if __has_feature(ptrauth_calls)
    return (uintptr_t)ptrauth_strip(imp, ptrauth_key_function_pointer);
#else
    return (uintptr_t)imp;
#endif
}

static void StartStatusTimer(void) {
    static dispatch_source_t timer;
    timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0,
                                    dispatch_get_global_queue(QOS_CLASS_UTILITY, 0));
    dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC),
                               10 * NSEC_PER_SEC, NSEC_PER_SEC);
    __block NSUInteger ticks = 0;
    dispatch_source_set_event_handler(timer, ^{
        @autoreleasepool {
            PBLog(CurrentStatusLine());
            if (++ticks >= 30) { dispatch_source_cancel(timer); timer = nil; }
        }
    });
    dispatch_resume(timer);
}

__attribute__((constructor)) static void Start(void) {
    @autoreleasepool {
        PBLog(@"Loaded v0.5.19");
        PBSetStatus(@"initializing: verifying executable identity");
        StartStatusTimer();
        Class candidate = objc_getClass("NRDevicePairingCandidateContext");
        Method send = class_getInstanceMethod(candidate, @selector(sendPacketData:));
        Method set = class_getInstanceMethod(candidate, @selector(setPacketReceiver:));
        if (!send || !set) {
            PBSetStatus(@"Inactive: pairing class or methods missing");
            return;
        }
        uintptr_t sendAddress = UnsignedIMP(method_getImplementation(send));
        uintptr_t setAddress = UnsignedIMP(method_getImplementation(set));
        Dl_info sendOwner = {0}, setOwner = {0};
        if (!dladdr((const void *)sendAddress, &sendOwner) ||
            !dladdr((const void *)setAddress, &setOwner) ||
            !sendOwner.dli_fbase || sendOwner.dli_fbase != setOwner.dli_fbase ||
            !sendOwner.dli_fname || !setOwner.dli_fname ||
            strcmp(sendOwner.dli_fname, "/usr/libexec/terminusd") ||
            strcmp(setOwner.dli_fname, "/usr/libexec/terminusd")) {
            PBSetStatus([NSString stringWithFormat:@"Inactive: method owners differ from terminusd (sendOwner=%s setOwner=%s)",
                sendOwner.dli_fname ?: "(null)", setOwner.dli_fname ?: "(null)"]);
            return;
        }
        // dyld image index 0 is not assumed to be the owner of these methods.
        // dladdr gives the actual header/base for both runtime implementations.
        const struct mach_header_64 *header = sendOwner.dli_fbase;
        uintptr_t base = (uintptr_t)header;
        NSString *methods = [NSString stringWithFormat:@"class=%@, sendRVA=0x%llx, setRVA=0x%llx",
            NSStringFromClass(candidate), (unsigned long long)(sendAddress - base),
            (unsigned long long)(setAddress - base)];
        PBLog([@"Methods: " stringByAppendingString:methods]);
        NSString *refusal = ExecutableRefusal(header);
        if (refusal) {
            PBSetStatus([NSString stringWithFormat:@"Inactive: %@ (%@)", refusal, methods]);
            return;
        }
        if (!PBCodeRangeIsMapped(header, sendAddress, 592) || !PBCodeRangeIsMapped(header, setAddress, 164)) {
            PBSetStatus([NSString stringWithFormat:@"Inactive: method code outside owner's TEXT range (%@)", methods]);
            return;
        }
        // Read the implementations found by Objective-C, with image/range checks.
        // No instruction address from the archive is used as a hook target.
        NSString *codeRefusal = PBPairingCodeRefusal(
            [NSData dataWithBytes:(const void *)sendAddress length:592],
            [NSData dataWithBytes:(const void *)setAddress length:164]);
        if (codeRefusal) {
            PBSetStatus([NSString stringWithFormat:@"Inactive: %@ (%@)", codeRefusal, methods]);
            return;
        }
        PBLog(@"Verified: both pairing method code fingerprints match the supplied archive");
        if (!Install(candidate)) {
            PBSetStatus([NSString stringWithFormat:@"Inactive: framing signature mismatch send=%s set=%s (%@)",
                method_getTypeEncoding(send), method_getTypeEncoding(set), methods]);
            return;
        }
        NSString *backendRefusal = PBInstallMLKEMBackend(objc_getClass("NEIKEv2Session"),
                                                       objc_getClass("NEIKEv2KeyExchangeHandler"));
        if (backendRefusal) {
            PBSetStatus([@"Active v0.5.19: framing only; ML-KEM backend inactive: " stringByAppendingString:backendRefusal]);
            return;
        }
        PBSetStatus(@"framing + ML-KEM backend active; initializing proposal hook");
        NSString *proposalRefusal = PBInstallNativeProposal(candidate,
            objc_getClass("NEIKEv2Session"), objc_getClass("NEIKEv2KEMProtocol"));
        if (proposalRefusal) {
            PBSetStatus([@"Active v0.5.19: framing only; native proposal inactive: " stringByAppendingString:proposalRefusal]);
            return;
        }
        NSString *releaseRefusal = PBPrepareControlReleaseNative(header);
        if (!releaseRefusal) releaseRefusal=PBInstallControlRelease(candidate,
            objc_getClass("NRDevicePairingManagerContext"), objc_getClass("CBCentralManager"),
            objc_getClass("CBPeripheral"), objc_getClass("NEIKEv2Session"), objc_getClass("NEIKEv2IKESA"));
        NSString *releaseStatus = releaseRefusal ?
            [@"control release inactive: " stringByAppendingString:releaseRefusal] :
            @"control release armed";
        PBOpticalClasses opticalClasses = {
            .candidate=candidate, .manager=objc_getClass("NRDevicePairingManagerContext"),
            .info=objc_getClass("NRDevicePairingCandidate"), .target=objc_getClass("NRDevicePairingTarget"),
            .device=objc_getClass("CBDevice"), .central=objc_getClass("CBCentralManager"),
            .peripheral=objc_getClass("CBPeripheral"), .session=objc_getClass("NEIKEv2Session"),
            .config=objc_getClass("NEIKEv2SessionConfiguration"), .auth=objc_getClass("NEIKEv2AuthenticationProtocol"),
            .keyID=objc_getClass("NEIKEv2KeyIDIdentifier"), .nullID=objc_getClass("NEIKEv2NULLIdentifier"),
            .notify=objc_getClass("NEIKEv2PrivateNotify"), .pairingAgent=objc_getClass("CBPairingAgent")
        };
        NSString *opticalRefusal = releaseRefusal ?: PBInstallOpticalProbe(opticalClasses, header);
        NSString *opticalStatus = opticalRefusal ?
            [@"optical PSK/key-exchange probe inactive: " stringByAppendingString:opticalRefusal] : @"optical native key/registration handoff armed (device validation pending)";
        PBSetStatus([NSString stringWithFormat:@"Active v0.5.19: framing + ML-KEM-1024 backend + proposal; %@; %@; method fingerprints verified (%@)", releaseStatus, opticalStatus, methods]);
    }
}
#endif
