#import "OpticalPSK.h"

NSMutableData *PBOpticalBindSecret(NSData *key, NSData *ad, NSData *identifier, NSData *metadata) {
    if (![key isKindOfClass:NSData.class] || key.length != 32 ||
        ![ad isKindOfClass:NSData.class] || ad.length != 12 ||
        ![identifier isKindOfClass:NSData.class] || identifier.length != 4 ||
        ![metadata isKindOfClass:NSData.class] || metadata.length != 7) return nil;
    const uint8_t *p = ad.bytes;
    if ((p[0] & 0xe0) != 0x20 || memcmp(p+1, identifier.bytes, 4) ||
        memcmp(p+5, metadata.bytes, 7)) return nil;
    NSMutableData *bound = [NSMutableData dataWithCapacity:44];
    [bound appendData:key]; [bound appendData:ad];
    return bound;
}

BOOL PBOpticalNotifyIsRequired(uint16_t type) {
    switch (type) {
        case 0xc547: case 0xc548: case 0xc549: case 0xc4af:
        case 0xbdda: case 0xbddb: case 0xbddc: case 0xbdde: case 0xc8c9: return YES;
        default: return NO;
    }
}
BOOL PBOpticalNotifyIsKnown(uint16_t type) {
    return PBOpticalNotifyIsRequired(type) || type==0xbddf || type==0xc671 || type==0xc672 || type==0xc67b || type==0xc67c;
}

NSString *PBOpticalPrivateNotifyRefusal(uint16_t type, NSData *data) {
    if (![data isKindOfClass:NSData.class] || data.length > 1024) return @"invalid notify data/length";
    const uint8_t *p = data.bytes;
    switch (type) {
        case 0xc547:
            return data.length == 34 && ((p[0] == 'r' && p[17] == 'c') ||
                (p[0] == 'c' && p[17] == 'r')) ? nil : @"Bluetooth OOB length/record tags differ";
        case 0xc548: case 0xc549:
            return data.length == 70 && p[0] == 1 && p[1] == 0 && p[2] == 32 &&
                p[35] == 2 && p[36] == 0 && p[37] == 32 ? nil : @"Class C/D key TLV layout differs";
        case 0xc4af: return data.length == 48 ? nil : @"identity length differs";
        case 0xbdda: return data.length >= 2 ? nil : @"protocol version length differs";
        case 0xbdde: case 0xc8c9: return data.length == 1 ? nil : @"flag length differs";
        case 0xc671: case 0xc672: case 0xc67b: case 0xc67c:
            return data.length == 16 ? nil : @"inner address length differs";
        case 0xbddb: case 0xbddc: case 0xbddf: {
            NSString *s = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
            return s.length && [s rangeOfString:@"\0"].location == NSNotFound ? nil : @"invalid text field";
        }
        default: return @"unknown pairing notify";
    }
}
