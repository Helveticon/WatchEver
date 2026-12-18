#import <Foundation/Foundation.h>

// Protocol-only primitives. No storage, Bluetooth calls, or key logging.
NSMutableData *PBOpticalBindSecret(NSData *key, NSData *advertisement,
                                  NSData *identifier, NSData *metadata);
NSString *PBOpticalPrivateNotifyRefusal(uint16_t type, NSData *data);
BOOL PBOpticalNotifyIsRequired(uint16_t type);
BOOL PBOpticalNotifyIsKnown(uint16_t type);
