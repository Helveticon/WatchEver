#import "Framing.h"

static uint32_t ReadBE32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

uint16_t PBInternetChecksum(const uint8_t *bytes, NSUInteger length) {
    uint32_t sum = 0;
    for (NSUInteger i = 0; i < length; i += 2) {
        sum += (uint16_t)bytes[i] << 8;
        if (i + 1 < length) sum += bytes[i + 1];
        sum = (sum & 0xffff) + (sum >> 16);
    }
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

BOOL PBIsIKEPacket(NSData *data) {
    if (![data isKindOfClass:NSData.class] || data.length < 28 ||
        data.length > UINT16_MAX) return NO;
    const uint8_t *p = data.bytes;
    // IKEv2 header, including its complete declared packet length.
    return p[17] == 0x20 && ReadBE32(p + 24) == data.length;
}

NSData *PBWrapIKE(NSData *data) {
    if (!PBIsIKEPacket(data)) return nil;
    NSUInteger length = data.length;
    NSMutableData *frame = [NSMutableData dataWithLength:length + 5];
    uint8_t *p = frame.mutableBytes;
    p[0] = 0x04;
    p[1] = (uint8_t)(length >> 8);
    p[2] = (uint8_t)length;
    memcpy(p + 3, data.bytes, length);
    uint16_t checksum = PBInternetChecksum(p, length + 3);
    p[length + 3] = (uint8_t)(checksum >> 8);
    p[length + 4] = (uint8_t)checksum;
    return frame;
}

@implementation PBFrameDecoder {
    NSMutableData *_buffer;
}
- (instancetype)init {
    if ((self = [super init])) _buffer = [NSMutableData data];
    return self;
}
- (NSUInteger)bufferedLength { return _buffer.length; }
- (NSArray<NSData *> *)fail:(NSString *)reason error:(NSError **)error {
    [_buffer setLength:0];
    if (error) *error = [NSError errorWithDomain:@"PairingFraming" code:1
        userInfo:@{NSLocalizedDescriptionKey:reason}];
    return nil;
}
- (NSArray<NSData *> *)push:(NSData *)data error:(NSError **)error {
    if (error) *error = nil;
    // Bound memory even if the peer sends an incomplete or malformed stream.
    if (data.length > 131080 || _buffer.length > 131080 - data.length)
        return [self fail:@"Input buffer limit exceeded" error:error];
    [_buffer appendData:data];
    NSMutableArray<NSData *> *packets = [NSMutableArray array];
    NSUInteger consumed = 0;
    const uint8_t *p = _buffer.bytes;
    while (_buffer.length - consumed >= 3) {
        const uint8_t *start = p + consumed;
        if (start[0] != 0x04)
            return [self fail:@"Unexpected uIKE type" error:error];
        NSUInteger length = ((NSUInteger)start[1] << 8) | start[2];
        if (length < 28)
            return [self fail:@"uIKE payload shorter than IKE header" error:error];
        if (_buffer.length - consumed < length + 5) break;
        uint16_t received = ((uint16_t)start[length + 3] << 8) |
                             start[length + 4];
        if (PBInternetChecksum(start, length + 3) != received)
            return [self fail:@"uIKE checksum mismatch" error:error];
        NSData *packet = [NSData dataWithBytes:start + 3 length:length];
        if (!PBIsIKEPacket(packet))
            return [self fail:@"Invalid IKE header or packet length" error:error];
        [packets addObject:packet];
        consumed += length + 5;
    }
    if (consumed) [_buffer replaceBytesInRange:NSMakeRange(0, consumed)
                                   withBytes:NULL length:0];
    return packets;
}
@end
