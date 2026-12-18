#import <Foundation/Foundation.h>
#import "Framing.h"
#import "Guard.h"
#import "NativeProposal.h"
#import "MLKEM/NativeMLKEM.h"
#import <objc/runtime.h>
#include <dlfcn.h>
#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#endif

extern BOOL PBInstallForTesting(Class candidate);
extern NSArray<NSString *> *PBLogsForTesting(void);
extern void PBClearLogsForTesting(void);
static NSUInteger checks;
#define Check(condition) do { checks++; if (!(condition)) { \
    fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #condition); exit(1); \
} } while (0)

static NSData *Hex(NSString *text) {
    NSMutableData *data = [NSMutableData data];
    for (NSUInteger i = 0; i < text.length; i += 2) {
        unsigned value = 0;
        NSScanner *scanner = [NSScanner scannerWithString:[text substringWithRange:NSMakeRange(i, 2)]];
        [scanner scanHexInt:&value]; uint8_t byte = value; [data appendBytes:&byte length:1];
    }
    return data;
}

static NSData *Packet(NSUInteger length, uint8_t first) {
    NSMutableData *data = [NSMutableData dataWithLength:length];
    uint8_t *p = data.mutableBytes;
    p[0] = first; p[17] = 0x20; p[18] = 34; p[19] = 0x20;
    p[24] = length >> 24; p[25] = length >> 16;
    p[26] = length >> 8; p[27] = length;
    return data;
}

@interface TestReceiver : NSObject
@property(nonatomic, strong) NSMutableArray<NSData *> *received;
- (void)receivePacketData:(NSData *)data;
@end
@implementation TestReceiver
- (instancetype)init { if ((self = [super init])) _received = [NSMutableArray array]; return self; }
- (void)receivePacketData:(NSData *)data { [_received addObject:data]; }
@end

@interface TestCandidate : NSObject
@property(nonatomic, strong) id receiver;
@property(nonatomic, strong) NSData *sent;
@property(nonatomic) BOOL sendResult;
@property(nonatomic) NSUInteger sendCalls;
- (BOOL)sendPacketData:(NSData *)data;
- (void)setPacketReceiver:(id)receiver;
@end
@implementation TestCandidate
@synthesize receiver = _ikePacketReceiver;
- (BOOL)sendPacketData:(NSData *)data { self.sent = data; self.sendCalls++; return self.sendResult; }
- (void)setPacketReceiver:(id)receiver { self.receiver = receiver; }
@end

@interface TestKEM : NSObject
@property(nonatomic) NSUInteger method;
- (instancetype)initWithMethod:(NSUInteger)method;
@end
@implementation TestKEM
- (instancetype)initWithMethod:(NSUInteger)method { if ((self = [super init])) _method = method; return self; }
@end
@interface TestNativeHandler : NSObject
@property(nonatomic) NSUInteger method;
@property(nonatomic, strong) NSData *keyExchangeData;
@property(nonatomic, strong) NSData *sharedSecret;
- (_Bool)processPeerPayload:(NSData *)payload;
@end
@implementation TestNativeHandler
- (_Bool)processPeerPayload:(NSData *)payload { (void)payload; return NO; }
@end
@interface TestProposal : NSObject<NSCopying>
@property(nonatomic, strong) NSDictionary *additionalKEMProtocols;
@property(nonatomic, strong) id algorithms;
@end
@implementation TestProposal
- (id)copyWithZone:(NSZone *)zone{(void)zone;TestProposal *p=[TestProposal new];p.additionalKEMProtocols=self.additionalKEMProtocols;p.algorithms=self.algorithms;return p;}
@end
@interface TestIKEConfig : NSObject<NSCopying>
@property(nonatomic, strong) NSArray *proposals;
@property(nonatomic,strong) id authentication;
@end
@implementation TestIKEConfig
- (id)copyWithZone:(NSZone *)zone{(void)zone;TestIKEConfig *c=[TestIKEConfig new];c.proposals=self.proposals;c.authentication=self.authentication;return c;}
@end
@interface TestListener:NSObject
@property(nonatomic,strong) NSArray *arguments;
- (id)initWithListenerIKEConfig:(id)config kernelSASessionName:(id)name packetDelegate:(id)packetDelegate listenerQueue:(id)queue delegate:(id)delegate delegateQueue:(id)delegateQueue;
@end
@implementation TestListener
- (id)initWithListenerIKEConfig:(id)config kernelSASessionName:(id)name packetDelegate:(id)packetDelegate listenerQueue:(id)queue delegate:(id)delegate delegateQueue:(id)delegateQueue{
    if((self=[super init]))self.arguments=@[config?:NSNull.null,name?:NSNull.null,packetDelegate?:NSNull.null,queue?:NSNull.null,delegate?:NSNull.null,delegateQueue?:NSNull.null];return self;
}
@end
@interface TestSession : NSObject
@property(nonatomic, strong) NSArray *arguments;
- (instancetype)initWithIKEConfig:(id)ike firstChildConfig:(id)child sessionConfig:(id)session
    queue:(id)queue ipsecInterface:(PBVirtualInterface)interface ikeSocketHandler:(id (^)(void))socket
    kernelSASessionName:(id)name packetDelegate:(id)delegate;
@end
@implementation TestSession
- (instancetype)initWithIKEConfig:(id)ike firstChildConfig:(id)child sessionConfig:(id)session
    queue:(id)queue ipsecInterface:(PBVirtualInterface)interface ikeSocketHandler:(id (^)(void))socket
    kernelSASessionName:(id)name packetDelegate:(id)delegate {
    if ((self = [super init])) _arguments = @[ike ?: NSNull.null, child ?: NSNull.null,
        session ?: NSNull.null, queue ?: NSNull.null, [NSValue valueWithPointer:interface],
        (id)socket ?: NSNull.null, name ?: NSNull.null, delegate ?: NSNull.null];
    return self;
}
@end

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        struct {
            struct mach_header_64 header;
            struct uuid_command uuid;
        } image = { .header = { .magic = MH_MAGIC_64, .ncmds = 1,
                               .sizeofcmds = sizeof(struct uuid_command) },
                    .uuid = { .cmd = LC_UUID, .cmdsize = sizeof(struct uuid_command),
                              .uuid = {0x9d,0x4b,0x2d,0xb2,0x8d,0x3d,0x3d,0x89,
                                       0x8f,0x64,0x6c,0xf9,0x73,0xed,0xb0,0x7e} } };
        Check(PBExecutableRefusal("22B91", "terminusd", 0, &image.header) == nil);
        Check([PBExecutableRefusal("", "terminusd", 1, &image.header) containsString:@"sysctl_errno=1"]);
        Check([PBExecutableRefusal("22B83", "terminusd", 0, &image.header) containsString:@"Build mismatch"]);
        Check([PBExecutableRefusal("22B91", "other", 0, &image.header) containsString:@"Program mismatch"]);
        Check([PBExecutableRefusal("22B91", "terminusd", 0, NULL) containsString:@"header is null"]);
        image.uuid.uuid[0] ^= 1;
        const uint8_t liveUUID[16] = {0xf5,0xdb,0x8d,0xd8,0x83,0x73,0x3e,0x2e,
                                      0xb7,0x47,0x40,0xa3,0x23,0x51,0x08,0x98};
        uint8_t archivedUUID[16]; memcpy(archivedUUID, image.uuid.uuid, sizeof(archivedUUID));
        memcpy(image.uuid.uuid, liveUUID, sizeof(liveUUID));
        Check([PBExecutableRefusal("22B91", "terminusd", 0, &image.header) containsString:@"UUID mismatch"]);
        memcpy(image.uuid.uuid, archivedUUID, sizeof(archivedUUID));
        Check([PBExecutableRefusal("22B91", "terminusd", 0, &image.header) containsString:@"UUID mismatch"]);
        image.uuid.uuid[0] ^= 1;
        image.uuid.cmdsize = 0;
        Check([PBExecutableRefusal("22B91", "terminusd", 0, &image.header) containsString:@"Invalid load command"]);
        image.uuid.cmdsize = sizeof(image.uuid);
        image.header.ncmds = 0;
        Check([PBExecutableRefusal("22B91", "terminusd", 0, &image.header) containsString:@"LC_UUID not found"]);
        // Reproduce the exact negative RVAs reported by the device when a
        // different image 0x214000 above the daemon was incorrectly used.
        NSMutableData *mapping = [NSMutableData dataWithLength:0x214000 + 512];
        struct mach_header_64 *right = mapping.mutableBytes;
        right->magic = MH_MAGIC_64; right->ncmds = 1;
        right->sizeofcmds = sizeof(struct segment_command_64);
        struct segment_command_64 *text = (void *)(right + 1);
        text->cmd = LC_SEGMENT_64; text->cmdsize = sizeof(*text);
        memcpy(text->segname, "__TEXT", 7); text->filesize = text->vmsize = 0x1c0000;
        text->initprot = VM_PROT_READ | VM_PROT_EXECUTE;
        struct mach_header_64 *wrong = (void *)((uint8_t *)mapping.mutableBytes + 0x214000);
        memcpy(wrong, right, sizeof(*right) + sizeof(*text));
        uintptr_t sendPC = (uintptr_t)right + 0x1069b8;
        uintptr_t setPC = (uintptr_t)right + 0x106914;
        Check(sendPC - (uintptr_t)wrong == UINT64_C(0xffffffffffef29b8));
        Check(setPC - (uintptr_t)wrong == UINT64_C(0xffffffffffef2914));
        Check(!PBCodeRangeIsMapped(wrong, sendPC, 592));
        Check(!PBCodeRangeIsMapped(wrong, setPC, 164));
        Check(PBCodeRangeIsMapped(right, sendPC, 592));
        Check(PBCodeRangeIsMapped(right, setPC, 164));
        Check(!PBCodeRangeIsMapped(right, (uintptr_t)right + 0x1c0000, 1));
        // Extracted images normalize file offsets; live cache images do not.
        right->flags |= MH_DYLIB_IN_CACHE;
        text->fileoff = 0x30a6000;
        Check(PBCodeRangeIsMapped(right, sendPC, 592));
        Check(PBCodeRangeIsMapped(right, setPC, 164));
        Check(PBCodeRangeIsMapped(right, (uintptr_t)right + text->vmsize - 4, 4));
        Check(!PBCodeRangeIsMapped(right, (uintptr_t)right + text->vmsize - 3, 4));
        Check(!PBCodeRangeIsMapped(right, (uintptr_t)right - 1, 4));
        Check(!PBCodeRangeIsMapped(right, sendPC, 0));
        text->initprot = VM_PROT_READ;
        Check(!PBCodeRangeIsMapped(right, sendPC, 4));
        text->initprot = VM_PROT_READ | VM_PROT_EXECUTE;
        text->vmsize = UINT64_MAX;
        Check(!PBCodeRangeIsMapped(right, sendPC, 4));
        text->vmsize = 0x1c0000;
        // Exercise owner lookup on a real Objective-C method in this executable.
        IMP testIMP = method_getImplementation(class_getInstanceMethod(TestCandidate.class,
                                                                       @selector(sendPacketData:)));
#if __has_feature(ptrauth_calls)
        uintptr_t testPC = (uintptr_t)ptrauth_strip(testIMP, ptrauth_key_function_pointer);
#else
        uintptr_t testPC = (uintptr_t)testIMP;
#endif
        Dl_info owner = {0};
        Check(dladdr((const void *)testPC, &owner) && owner.dli_fbase);
        Check(PBCodeRangeIsMapped(owner.dli_fbase, testPC, 4));
        // Exercise an actual loaded shared-cache framework, not just fixtures.
        IMP systemIMP = method_getImplementation(class_getClassMethod(NSProcessInfo.class, @selector(processInfo)));
#if __has_feature(ptrauth_calls)
        uintptr_t systemPC = (uintptr_t)ptrauth_strip(systemIMP, ptrauth_key_function_pointer);
#else
        uintptr_t systemPC = (uintptr_t)systemIMP;
#endif
        Dl_info systemOwner = {0};
        Check(dladdr((const void *)systemPC, &systemOwner) && systemOwner.dli_fbase);
        Check(PBCodeRangeIsMapped(systemOwner.dli_fbase, systemPC, 4));
        printf("PASS: live framework range: %s\n", PBTextLayoutDescription(systemOwner.dli_fbase).UTF8String);
        if (argc == 2) {
            NSData *reference = [NSData dataWithContentsOfFile:[NSString stringWithUTF8String:argv[1]]];
            Check(reference.length >= sizeof(struct mach_header_64));
            const struct mach_header_64 *header = reference.bytes;
            Check(header->sizeofcmds <= reference.length - sizeof(*header));
            Check(PBExecutableRefusal("22B91", "terminusd", 0, header) == nil);
            Check(PBCodeRangeIsMapped(header, (uintptr_t)header + 0x1069b8, 592));
            Check(PBCodeRangeIsMapped(header, (uintptr_t)header + 0x106914, 164));
            Check(reference.length >= 0x106c08);
            NSData *sendCode = [reference subdataWithRange:NSMakeRange(0x1069b8, 592)];
            NSData *setCode = [reference subdataWithRange:NSMakeRange(0x106914, 164)];
            Check(PBPairingCodeRefusal(sendCode, setCode) == nil);
            NSMutableData *altered = [sendCode mutableCopy];
            ((uint8_t *)altered.mutableBytes)[100] ^= 1;
            Check([PBPairingCodeRefusal(altered, setCode) containsString:@"Method code differs"]);
            Check(PBPairingCodeRefusal(setCode, sendCode) != nil);
            printf("PASS: executable guard accepts supplied reference terminusd\n");
        }
        // RFC 1071 checksum vector and odd-byte checksum alignment.
        NSData *rfc = Hex(@"0001f203f4f5f6f7");
        Check(PBInternetChecksum(rfc.bytes, rfc.length) == 0x220d);
        NSData *odd = Hex(@"010203");
        Check(PBInternetChecksum(odd.bytes, odd.length) == 0xfbfd);
        NSData *known = Hex(@"40fd9a40cbfff4b3000000000000000000202208000000000000001c");
        NSData *knownFrame = Hex(@"04001c40fd9a40cbfff4b3000000000000000000202208000000000000001caa41");
        Check(PBIsIKEPacket(known));
        Check([PBWrapIKE(known) isEqual:knownFrame]);
        Check(PBWrapIKE([NSData data]) == nil);
        Check(PBWrapIKE(knownFrame) == nil); // no double framing
        NSMutableData *badHeader = [known mutableCopy];
        ((uint8_t *)badHeader.mutableBytes)[27] = 29;
        Check(!PBIsIKEPacket(badHeader));

        // Every possible split of a real framing fixture must decode once.
        for (NSUInteger split = 0; split <= knownFrame.length; split++) {
            PBFrameDecoder *decoder = [PBFrameDecoder new];
            NSError *error = nil;
            NSArray *first = [decoder push:[knownFrame subdataWithRange:NSMakeRange(0, split)] error:&error];
            Check(first != nil && error == nil);
            NSArray *second = [decoder push:[knownFrame subdataWithRange:NSMakeRange(split, knownFrame.length - split)] error:&error];
            Check(second != nil && error == nil);
            NSArray *all = [first arrayByAddingObjectsFromArray:second];
            Check(all.count == 1 && [all[0] isEqual:known]);
            Check(decoder.bufferedLength == 0);
        }
        for (NSNumber *length in @[@28, @29, @248, @256, @1633, @65535]) {
            NSData *packet = Packet(length.unsignedIntegerValue, 0x04);
            NSData *frame = PBWrapIKE(packet);
            Check(frame.length == packet.length + 5);
            PBFrameDecoder *decoder = [PBFrameDecoder new];
            NSMutableArray *output = [NSMutableArray array];
            // Deterministic chunks cross both header and checksum boundaries.
            for (NSUInteger offset = 0; offset < frame.length;) {
                NSUInteger count = MIN(1 + ((offset * 17) % 127), frame.length - offset);
                NSError *error = nil;
                NSArray *part = [decoder push:[frame subdataWithRange:NSMakeRange(offset, count)] error:&error];
                Check(part != nil && error == nil);
                [output addObjectsFromArray:part]; offset += count;
            }
            Check(output.count == 1 && [output[0] isEqual:packet]);
        }
        PBFrameDecoder *decoder = [PBFrameDecoder new];
        NSMutableData *coalesced = [knownFrame mutableCopy]; [coalesced appendData:knownFrame];
        Check([[decoder push:coalesced error:NULL] count] == 2);
        NSMutableData *badChecksum = [knownFrame mutableCopy];
        ((uint8_t *)badChecksum.mutableBytes)[badChecksum.length - 1] ^= 1;
        NSError *error = nil;
        Check([decoder push:badChecksum error:&error] == nil && error != nil);
        Check(decoder.bufferedLength == 0);
        Check([[decoder push:knownFrame error:NULL] count] == 1);
        Check([decoder push:[NSMutableData dataWithLength:131081] error:NULL] == nil);
        Check([decoder push:Hex(@"05001c") error:NULL] == nil);

        // Exercise the actual runtime hooks with a fake channel and IKE receiver.
        Check(PBInstallForTesting(TestCandidate.class));
        TestCandidate *candidate = [TestCandidate new];
        candidate.sendResult = YES;
        Check([candidate sendPacketData:known]);
        Check([candidate.sent isEqual:known]); // unarmed candidate is unchanged
        TestReceiver *receiver = [TestReceiver new];
        [candidate setPacketReceiver:receiver];
        Check(candidate.receiver != receiver);
        Check([candidate sendPacketData:known]);
        Check([candidate.sent isEqual:knownFrame]);
        candidate.sendResult = NO;
        Check(![candidate sendPacketData:known]); // preserve original return value
        id proxy = candidate.receiver;
        [proxy receivePacketData:[knownFrame subdataWithRange:NSMakeRange(0, 4)]];
        Check(receiver.received.count == 0);
        [proxy receivePacketData:[knownFrame subdataWithRange:NSMakeRange(4, knownFrame.length - 4)]];
        Check(receiver.received.count == 1 && [receiver.received[0] isEqual:known]);
        [proxy receivePacketData:badChecksum];
        Check(receiver.received.count == 1); // corrupted frame never reaches IKE
        [proxy receivePacketData:coalesced];
        Check(receiver.received.count == 3);
        NSData *rawWith04SPI = Packet(29, 0x04);
        [proxy receivePacketData:rawWith04SPI];
        Check(receiver.received.count == 4 && [receiver.received.lastObject isEqual:rawWith04SPI]);
        [candidate setPacketReceiver:proxy];
        Check(candidate.receiver == proxy);
        Check(![candidate sendPacketData:known]);
        Check([candidate.sent isEqual:knownFrame]);
        TestCandidate *other = [TestCandidate new];
        [other sendPacketData:known];
        Check([other.sent isEqual:known]); // candidates do not share framing state
        TestReceiver *replacement = [TestReceiver new];
        [candidate setPacketReceiver:replacement];
        [candidate.receiver receivePacketData:knownFrame];
        Check(replacement.received.count == 1 && receiver.received.count == 4);
        TestCandidate *preexisting = [TestCandidate new];
        TestReceiver *directReceiver = [TestReceiver new];
        preexisting.receiver = directReceiver; // bypass setPacketReceiver:
        [preexisting sendPacketData:known];
        Check([preexisting.sent isEqual:knownFrame]);
        [preexisting.receiver receivePacketData:knownFrame];
        Check(directReceiver.received.count == 1);
        TestCandidate *bounded = [TestCandidate new];
        bounded.sendResult = YES;
        TestReceiver *boundedReceiver = [TestReceiver new];
        [bounded setPacketReceiver:boundedReceiver];
        for (NSUInteger i = 0; i < 12; i++) {
            NSMutableData *request = [known mutableCopy];
            ((uint8_t *)request.mutableBytes)[0] = (uint8_t)i;
            Check([bounded sendPacketData:request]);
        }
        Check(bounded.sendCalls == 8);
        NSMutableData *accepted = [Packet(28, 0x42) mutableCopy];
        ((uint8_t *)accepted.mutableBytes)[16] = 33; // SA payload, positive INIT reply
        [bounded.receiver receivePacketData:PBWrapIKE(accepted)];
        [bounded sendPacketData:known];
        Check(bounded.sendCalls == 8); // an INIT reply must not enable an endless later-stage retry loop
        TestCandidate *fresh = [TestCandidate new]; fresh.sendResult = YES;
        [fresh setPacketReceiver:[TestReceiver new]];
        Check([fresh sendPacketData:known] && fresh.sendCalls == 1);

        // Match 22B91: there is no message-dispatchable backend factory.
        Check(class_getClassMethod(TestKEM.class, sel_registerName("handlerForKEMethod:")) == NULL);
        Check([PBInstallNativeProposal(TestCandidate.class, TestSession.class, NSObject.class)
               containsString:@"initWithMethod=0"]);
        Check(PBInstallNativeProposal(TestCandidate.class, TestSession.class, TestKEM.class) == nil);
        TestProposal *proposal = [TestProposal new];
        TestIKEConfig *config = [TestIKEConfig new]; config.proposals = @[proposal];
        NSArray *args = @[@"child", @"session", @"queue", @"kernelName"];
        PBVirtualInterface interface = (PBVirtualInterface)(uintptr_t)0x12345678;
        id (^socket)(void) = ^id{ return @"socket-result"; };
        Method nativeInit = class_getInstanceMethod(TestSession.class,
            @selector(initWithIKEConfig:firstChildConfig:sessionConfig:queue:ipsecInterface:ikeSocketHandler:kernelSASessionName:packetDelegate:));
        Check(strcmp(method_getTypeEncoding(nativeInit),
            "@80@0:8@16@24@32@40^{NEVirtualInterface_s=}48@?56@64@72") == 0);
        TestSession *session = [[TestSession alloc] initWithIKEConfig:config firstChildConfig:args[0]
            sessionConfig:args[1] queue:args[2] ipsecInterface:interface ikeSocketHandler:socket
            kernelSASessionName:args[3] packetDelegate:candidate];
        Check(session.arguments.count == 8 && session.arguments[0] == config);
        for (NSUInteger i = 0; i < 3; i++) Check(session.arguments[i+1] == args[i]);
        Check([session.arguments[4] pointerValue] == interface);
        Check(session.arguments[5] == socket && [((id (^)(void))session.arguments[5])() isEqual:@"socket-result"]);
        Check(session.arguments[6] == args[3]);
        Check(session.arguments[7] == candidate);
        Check(proposal.additionalKEMProtocols.count == 1);
        NSArray *kems = proposal.additionalKEMProtocols[@6];
        Check(kems.count == 1 && [kems[0] method] == 37);
        TestProposal *ordinary = [TestProposal new];
        TestIKEConfig *ordinaryConfig = [TestIKEConfig new]; ordinaryConfig.proposals = @[ordinary];
        TestSession *ordinarySession = [[TestSession alloc] initWithIKEConfig:ordinaryConfig
            firstChildConfig:nil sessionConfig:nil queue:nil ipsecInterface:NULL
            ikeSocketHandler:nil kernelSASessionName:nil packetDelegate:[NSObject new]];
        Check(ordinarySession != nil && ordinary.additionalKEMProtocols == nil);
        id selectedNormal=[NSObject new];
        PBModernProposalScopeForTesting(^BOOL(id d){return d==selectedNormal;});
        Check(PBInstallModernListenerProposal(TestListener.class)==nil);
        ordinary.algorithms=@[@"AESGCM256",@"Curve448",@"Curve25519"];
        ordinary.additionalKEMProtocols=@{@7:@[@"preserved-other-ADDKE-slot"]};
        ordinaryConfig.authentication=@"native-authentication-unchanged";
        TestListener *listener=[[TestListener alloc] initWithListenerIKEConfig:ordinaryConfig kernelSASessionName:@"native-kernel" packetDelegate:selectedNormal listenerQueue:@"native-queue" delegate:@"native-delegate" delegateQueue:@"native-delegate-queue"];
        TestIKEConfig *modernConfig=listener.arguments[0];TestProposal *modernProposal=modernConfig.proposals[0];
        Check(modernConfig!=ordinaryConfig && modernProposal!=ordinary && modernConfig.authentication==ordinaryConfig.authentication);
        Check(modernProposal.algorithms==ordinary.algorithms && [modernProposal.additionalKEMProtocols[@7] isEqual:ordinary.additionalKEMProtocols[@7]]);
        Check([modernProposal.additionalKEMProtocols[@6][0] method]==36 && ordinary.additionalKEMProtocols[@6]==nil);
        Check(([listener.arguments isEqual:@[modernConfig,@"native-kernel",selectedNormal,@"native-queue",@"native-delegate",@"native-delegate-queue"]]));
        TestListener *foreign=[[TestListener alloc] initWithListenerIKEConfig:ordinaryConfig kernelSASessionName:nil packetDelegate:[NSObject new] listenerQueue:nil delegate:nil delegateQueue:nil];
        Check(foreign.arguments[0]==ordinaryConfig && ordinary.additionalKEMProtocols[@6]==nil);
        TestSession *modernSession=[[TestSession alloc] initWithIKEConfig:ordinaryConfig firstChildConfig:nil sessionConfig:@"native-session-auth" queue:nil ipsecInterface:NULL ikeSocketHandler:nil kernelSASessionName:nil packetDelegate:selectedNormal];
        TestProposal *sessionProposal=[modernSession.arguments[0] proposals][0];
        Check(modernSession.arguments[0]!=ordinaryConfig && [sessionProposal.additionalKEMProtocols[@6][0] method]==36);
        Check([modernSession.arguments[2] isEqual:@"native-session-auth"] && ordinary.additionalKEMProtocols[@6]==nil);
        PBModernProposalScopeForTesting(nil);
        NSString *backendRefusal = PBPrepareMLKEMHandlerClass(TestNativeHandler.class);
        if (backendRefusal) fprintf(stderr, "Backend refusal: %s\n", backendRefusal.UTF8String);
        Check(backendRefusal == nil);
        TestNativeHandler *initiator = PBCreateMLKEMHandler();
        Check(initiator != nil && initiator.method == 37 && initiator.keyExchangeData.length == 1568);
        TestNativeHandler *responder = PBCreateMLKEMResponder(initiator.keyExchangeData);
        Check(responder != nil && responder.method == 37 && responder.keyExchangeData.length == 1568);
        Check(responder.sharedSecret.length == 32);
        Check([initiator processPeerPayload:responder.keyExchangeData]);
        Check([initiator.sharedSecret isEqual:responder.sharedSecret]);
        Check(![initiator processPeerPayload:[NSMutableData dataWithLength:10]]);
        Check(PBCreateMLKEMResponder([NSMutableData dataWithLength:10]) == nil);
        NSMutableData *corrupt = [responder.keyExchangeData mutableCopy];
        ((uint8_t *)corrupt.mutableBytes)[25] ^= 1;
        Check([initiator processPeerPayload:corrupt]); // implicit rejection derives a different secret
        Check(![initiator.sharedSecret isEqual:responder.sharedSecret]);
        TestNativeHandler *i768=PBCreateMLKEMHandlerForMethod(36);
        Check(i768 && i768.method==36 && i768.keyExchangeData.length==1184);
        TestNativeHandler *r768=PBCreateMLKEMResponderForMethod(36,i768.keyExchangeData);
        Check(r768 && r768.method==36 && r768.keyExchangeData.length==1088 && r768.sharedSecret.length==32);
        Check([i768 processPeerPayload:r768.keyExchangeData] && [i768.sharedSecret isEqual:r768.sharedSecret]);
        Check(![i768 processPeerPayload:responder.keyExchangeData] && ![initiator processPeerPayload:r768.keyExchangeData]);
        Check(PBCreateMLKEMResponderForMethod(36,initiator.keyExchangeData)==nil);
        Check(PBCreateMLKEMResponderForMethod(37,i768.keyExchangeData)==nil);
        Check(PBCreateMLKEMHandlerForMethod(35)==nil && PBCreateMLKEMResponderForMethod(35,i768.keyExchangeData)==nil);
        NSMutableData *bad768=[r768.keyExchangeData mutableCopy];((uint8_t *)bad768.mutableBytes)[25]^=1;
        Check([i768 processPeerPayload:bad768] && ![i768.sharedSecret isEqual:r768.sharedSecret]);
        // There is no startup timer in this test process. The actual receiver
        // and sender hooks must still expose the current refusal and version.
        PBSetStatus(@"framing only; ML-KEM backend inactive: diagnostic refusal sentinel");
        PBClearLogsForTesting();
        TestCandidate *diagnostic = [TestCandidate new]; diagnostic.sendResult = YES;
        [diagnostic setPacketReceiver:[TestReceiver new]];
        NSString *armed = PBLogsForTesting().lastObject;
        Check([armed containsString:@"Pairing candidate armed with uIKE receiver; Status v0.5.19:"]);
        Check([armed containsString:@"diagnostic refusal sentinel"]);
        PBSetStatus(@"framing + ML-KEM backend active; diagnostic success sentinel");
        PBClearLogsForTesting();
        Check([diagnostic sendPacketData:known]);
        NSString *sent = PBLogsForTesting().lastObject;
        Check([sent containsString:@"TX wrapped:"] && [sent containsString:@"Status v0.5.19:"]);
        Check([sent containsString:@"diagnostic success sentinel"] && ![sent containsString:@"refusal sentinel"]);
        PBClearLogsForTesting();
        [diagnostic setPacketReceiver:diagnostic.receiver];
        Check([PBLogsForTesting().lastObject containsString:@"Status v0.5.19:"]);
        printf("PASS: %lu checks; checksum, stream boundaries, corruption, bounds, runtime TX/RX hooks\n",
               (unsigned long)checks);
    }
    return 0;
}
