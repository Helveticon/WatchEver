#import "Guard.h"
#include <CommonCrypto/CommonDigest.h>
#include <mach/vm_prot.h>

static const struct segment_command_64 *TextSegment(const struct mach_header_64 *header) {
    if (!header || header->magic != MH_MAGIC_64 || header->sizeofcmds > 1024 * 1024 || header->ncmds > 4096)
        return NULL;
    const uint8_t *cursor = (const uint8_t *)(header + 1);
    const uint8_t *end = cursor + header->sizeofcmds;
    for (uint32_t i = 0; i < header->ncmds; i++) {
        if ((size_t)(end - cursor) < sizeof(struct load_command)) return NULL;
        const struct load_command *command = (const void *)cursor;
        if (command->cmdsize < sizeof(*command) || command->cmdsize > (size_t)(end - cursor)) return NULL;
        if (command->cmd == LC_SEGMENT_64 && command->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64 *segment = (const void *)command;
            if (strncmp(segment->segname, "__TEXT", sizeof(segment->segname)) == 0)
                return segment;
        }
        cursor += command->cmdsize;
    }
    return NULL;
}

BOOL PBCodeRangeIsMapped(const struct mach_header_64 *header, uintptr_t address, size_t length) {
    const struct segment_command_64 *text = TextSegment(header);
    uintptr_t base = (uintptr_t)header;
    // This is a loaded image, not an extracted disk file. In the dyld shared
    // cache __TEXT.fileoff is an offset into a cache file and need not be zero.
    // The Mach-O header anchors __TEXT; its VM extent bounds executable bytes.
    if (!text || !length || (text->initprot & (VM_PROT_READ | VM_PROT_EXECUTE)) != (VM_PROT_READ | VM_PROT_EXECUTE) ||
        address < base || text->vmsize < length || text->vmsize > UINTPTR_MAX - base)
        return NO;
    return address - base <= text->vmsize - length;
}

NSString *PBTextLayoutDescription(const struct mach_header_64 *header) {
    const struct segment_command_64 *text = TextSegment(header);
    if (!text) return @"invalid/missing __TEXT";
    return [NSString stringWithFormat:@"inCache=%u __TEXT(vmaddr=0x%llx vmsize=0x%llx fileoff=0x%llx filesize=0x%llx prot=%d)",
        (header->flags & MH_DYLIB_IN_CACHE) != 0, text->vmaddr, text->vmsize,
        text->fileoff, text->filesize, text->initprot];
}

static NSString *CodeHash(NSData *code) {
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    CC_SHA256(code.bytes, (CC_LONG)code.length, digest);
#pragma clang diagnostic pop
    NSMutableString *hex = [NSMutableString stringWithCapacity:64];
    for (NSUInteger i = 0; i < sizeof(digest); i++) [hex appendFormat:@"%02x", digest[i]];
    return hex;
}

NSString *PBPairingCodeRefusal(NSData *sendCode, NSData *receiverCode) {
    if (sendCode.length != 592 || receiverCode.length != 164)
        return @"Method fingerprint input has unexpected length";
    NSString *sendHash = CodeHash(sendCode);
    NSString *receiverHash = CodeHash(receiverCode);
    if (![sendHash isEqualToString:@"97447b916daf5fa66d3c54c1011208c6728c58c22a8196452fc31f0f70d74a70"] ||
        ![receiverHash isEqualToString:@"e77a4dfae87a25059593fccdc8954125d485cdc2fe30a59b6dc14c62bbb440c7"])
        return [NSString stringWithFormat:@"Method code differs from reference: sendSHA256=%@ setSHA256=%@",
                                          sendHash, receiverHash];
    return nil;
}

NSString *PBExecutableRefusal(const char *version, const char *program,
                              int sysctlError, const struct mach_header_64 *header) {
    NSString *identity = [NSString stringWithFormat:@"build=%s program=%s sysctl_errno=%d",
                          version ?: "(null)", program ?: "(null)", sysctlError];
    if (sysctlError)
        return [NSString stringWithFormat:@"Cannot read kern.osversion (%@)", identity];
    if (!version || strcmp(version, "22B91"))
        return [NSString stringWithFormat:@"Build mismatch: expected=22B91 (%@)", identity];
    if (!program || strcmp(program, "terminusd"))
        return [NSString stringWithFormat:@"Program mismatch: expected=terminusd (%@)", identity];
    if (!header)
        return [NSString stringWithFormat:@"Main executable header is null (%@)", identity];
    if (header->magic != MH_MAGIC_64)
        return [NSString stringWithFormat:@"Main header magic=0x%08x, expected=0x%08x (%@)",
                                          header->magic, MH_MAGIC_64, identity];
    if (header->sizeofcmds > 1024 * 1024 || header->ncmds > 4096)
        return [NSString stringWithFormat:@"Unexpected Mach-O load-command bounds (%@)", identity];
    const uint8_t accepted[][16] = {
        {0x9d,0x4b,0x2d,0xb2,0x8d,0x3d,0x3d,0x89,
         0x8f,0x64,0x6c,0xf9,0x73,0xed,0xb0,0x7e}, // supplied archive
    };
    const uint8_t *cursor = (const uint8_t *)(header + 1);
    const uint8_t *end = cursor + header->sizeofcmds;
    BOOL found = NO;
    for (uint32_t i = 0; i < header->ncmds; i++) {
        if ((size_t)(end - cursor) < sizeof(struct load_command))
            return [NSString stringWithFormat:@"Truncated load command %u (%@)", i, identity];
        const struct load_command *command = (const void *)cursor;
        if (command->cmdsize < sizeof(*command) || command->cmdsize > (size_t)(end - cursor))
            return [NSString stringWithFormat:@"Invalid load command %u size=%u (%@)",
                                              i, command->cmdsize, identity];
        if (command->cmd == LC_UUID) {
            if (command->cmdsize < sizeof(struct uuid_command))
                return [NSString stringWithFormat:@"LC_UUID is truncated (%@)", identity];
            const struct uuid_command *uuid = (const void *)command;
            BOOL allowed = NO;
            for (NSUInteger j = 0; j < sizeof(accepted) / sizeof(accepted[0]); j++)
                if (memcmp(uuid->uuid, accepted[j], sizeof(accepted[j])) == 0) allowed = YES;
            if (!allowed)
                return [NSString stringWithFormat:@"UUID mismatch: method owner actual=%@ differs from reference (%@)",
                    [[NSUUID alloc] initWithUUIDBytes:uuid->uuid], identity];
            found = YES;
        }
        cursor += command->cmdsize;
    }
    return found ? nil : [NSString stringWithFormat:@"LC_UUID not found (%@)", identity];
}
