#import "ModernNormal.h"
#import "Guard.h"
#import <objc/runtime.h>
#import <CommonCrypto/CommonDigest.h>
#include <string.h>
#include <stdio.h>
#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#endif
extern void PBLog(NSString *message);
@interface NSObject(PBModernAPI)
- (BOOL)cancelWithReason:(NSString *)reason,...;
@end
static uint16_t BE(const uint8_t *p){return (uint16_t)((p[0]<<8)|p[1]);}
static uint16_t Checksum(const uint8_t *p,size_t n){
    uint32_t sum=0;for(size_t i=0;i<n;i+=2)sum+=(p[i]<<8)|(i+1<n?p[i+1]:0);
    while(sum>>16)sum=(sum&65535)+(sum>>16);return (uint16_t)~sum;
}
static BOOL Header(NSData *d,NSUInteger length,uint16_t tlv){
    if(![d isKindOfClass:NSData.class] || d.length!=length)return NO;
    const uint8_t *p=d.bytes;
    return !memcmp(p,"TERMINUS",8) && p[8]==1 && p[9]==13 && BE(p+10)==tlv &&
        p[12]==4 && BE(p+13)==16 && BE(p+length-2)==Checksum(p,length-2);
}
BOOL PBModernPreludeValid(NSData *d){
    if(!Header(d,38,24))return NO;const uint8_t *p=d.bytes;
    // Exact observed profile: one UUID TLV and flags=0. TLS/CompanionAPL and
    // unknown TLVs require a different native transport implementation.
    return p[31]==5 && BE(p+32)==2 && BE(p+34)==0;
}
NSData *PBModernPreludeFromNative(NSData *d){
    if(!Header(d,33,19))return nil;
    NSMutableData *out=[NSMutableData dataWithLength:38];uint8_t *p=out.mutableBytes;
    memcpy(p,d.bytes,31);p[10]=0;p[11]=24;p[31]=5;p[32]=0;p[33]=2;p[34]=p[35]=0;
    uint16_t c=Checksum(p,36);p[36]=c>>8;p[37]=c&255;return out;
}
static Class LinkClass;
static BOOL Ready;
static char LinkKey;
static char ProposalQueueKey;
static __thread void *StartingLink;
static BOOL (*OriginalStart)(id,SEL);
static void (*OriginalSend)(id,id,id);
static void (*OriginalRead)(id,BOOL);
static BOOL (*OriginalSetup)(id);
@interface PBModernContext:NSObject
@property(nonatomic,strong) NSUUID *bt,*nr;
@property(nonatomic,strong) dispatch_queue_t queue;
@property(copy) BOOL (^proof)(void);
@property(nonatomic) NSTimeInterval deadline;
@end
@implementation PBModernContext @end
@interface PBModernLink:NSObject
@property(nonatomic,strong) PBModernContext *context;
@property(nonatomic,strong) NSData *tx,*rx;
@property(nonatomic) BOOL routed,failed;
@end
@implementation PBModernLink @end
static PBModernContext *Current;
static Ivar Field(id o,const char *name,const char *type){
    Ivar f=o?class_getInstanceVariable(object_getClass(o),name):NULL;
    return f && (!type || !strcmp(ivar_getTypeEncoding(f),type)) ? f:NULL;
}
static id Object(id o,const char *name){Ivar f=Field(o,name,NULL);return f && ivar_getTypeEncoding(f)[0]=='@'?object_getIvar(o,f):nil;}
static void *Address(id o,const char *name,const char *type){Ivar f=Field(o,name,type);return f?(uint8_t *)(__bridge void *)o+ivar_getOffset(f):NULL;}
static int ReadByte(id o,const char *name){uint8_t *p=Address(o,name,"C");if(!p)p=Address(o,name,"B");return p?*p:-1;}
static BOOL SetByte(id o,const char *name,uint8_t n){uint8_t *p=Address(o,name,"C");if(!p)return NO;*p=n;return YES;}
static BOOL Bound(id link,PBModernContext *c){
    return c && c==Current && object_getClass(link)==LinkClass &&
        NSProcessInfo.processInfo.systemUptime<=c.deadline && Object(link,"_queue")==c.queue &&
        [Object(link,"_bluetoothUUID") isEqual:c.bt] && [Object(link,"_nrUUID") isEqual:c.nr];
}
static BOOL Authorized(id link,PBModernContext *c){return Bound(link,c) && c.proof && c.proof() && Bound(link,c);}
static void Refuse(id link,PBModernLink *l,NSString *reason){
    if(l.failed)return;l.failed=YES;PBLog([@"Modern normal refused: " stringByAppendingString:reason]);
    [link cancelWithReason:@"Modern normal adapter rejected invalid or replaced authenticated prelude context"];
}
static NSData *Rewrite(id link,PBModernLink *l){
    if(l.tx)return l.tx;
    NSData *old=Object(link,"_sentPrelude");NSData *next=PBModernPreludeFromNative(old);
    uint32_t *filled=Address(link,"_filledInLinkWriteBufferBytes","I"),*handled=Address(link,"_handledLinkWriteBufferBytes","I");
    uint32_t *capacity=Address(link,"_linkWriteBufferLength","I");void **buffer=Address(link,"_linkWriteBuffer","*");
    if(!Authorized(link,l.context) || !next || !filled || !handled || !capacity || !buffer || !*buffer ||
        *filled!=33 || *handled!=0 || *capacity<38 || *capacity>1048576 || memcmp(*buffer,old.bytes,33))return nil;
    memcpy(*buffer,next.bytes,38);*filled=38;object_setIvar(link,Field(link,"_sentPrelude",NULL),next);l.tx=[next copy];
    PBLog(@"Modern prelude TX: wireState=13 length=38 flags=0; native per-link UUID preserved; registration remains pending");
    return next;
}
static void Send(id link,id data,id channel){
    PBModernLink *l=objc_getAssociatedObject(link,&LinkKey);
    if(StartingLink==(__bridge void *)link && l && !l.failed && data==Object(link,"_sentPrelude")){
        NSData *next=Rewrite(link,l);
        if(!next){Refuse(link,l,@"native outgoing prelude/buffer/owner differs; no malformed prelude sent");return;}
        OriginalSend(link,next,channel);return;
    }
    OriginalSend(link,data,channel);
}
static BOOL Start(id link,SEL cmd){
    PBModernContext *c=Current;
    if(!Ready || !Authorized(link,c) || ReadByte(link,"_state")!=1 || ReadByte(link,"_sentPreludeState")!=10 ||
        ReadByte(link,"_enableBluetoothPacketParser")!=1 || Object(link,"_sentPrelude") || Object(link,"_receivedPrelude") ||
        Object(link,"_ikeSessionClassD") || Object(link,"_ikeSessionClassC") || Object(link,"_ikeSessionPairing"))return OriginalStart(link,cmd);
    PBModernLink *l=[PBModernLink new];l.context=c;
    objc_setAssociatedObject(link,&LinkKey,l,OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    SetByte(link,"_sentPreludeState",13);
    void *previous=StartingLink;StartingLink=(__bridge void *)link;
    BOOL result=NO;@try{result=OriginalStart(link,cmd);}@finally{StartingLink=previous;}
    if(!result || l.failed || !l.tx){Refuse(link,l,@"native start did not produce the scoped modern prelude");return NO;}
    return YES;
}
static void Read(id link,BOOL urgent){
    PBModernLink *l=objc_getAssociatedObject(link,&LinkKey);
    if(l && l.failed)return;
    if(!l || l.rx || urgent){OriginalRead(link,urgent);return;}
    if(!Authorized(link,l.context) || !l.tx){Refuse(link,l,@"authenticated source expired or changed before remote prelude");return;}
    uint32_t *filled=Address(link,"_filledInLinkReadBufferBytes","I"),*handled=Address(link,"_handledLinkReadBufferBytes","I"),*capacity=Address(link,"_linkReadBufferLength","I");
    void **buffer=Address(link,"_linkReadBuffer","*");
    if(!filled || !handled || !capacity || !buffer || !*buffer || *filled>*capacity || *handled>*filled || *capacity>1048576){Refuse(link,l,@"native read buffer bounds differ");return;}
    size_t available=*filled-*handled;const uint8_t *p=(const uint8_t *)*buffer+*handled;
    if(available<12)return; // Let native producers accumulate fragmented input.
    if(memcmp(p,"TERMINUS",8) || p[8]!=1 || p[9]!=13 || BE(p+10)!=24){Refuse(link,l,@"unsupported remote version/state/TLV length");return;}
    if(available<38)return;
    NSData *frame=[NSData dataWithBytes:p length:38];
    if(!PBModernPreludeValid(frame) || !memcmp((const uint8_t *)frame.bytes+15,(const uint8_t *)l.tx.bytes+15,16)){
        Refuse(link,l,@"remote prelude checksum/UUID/flags schema differs or role-election UUID equals local");return;
    }
    l.rx=frame;
    PBLog(@"Modern prelude RX: wireState=13 length=38 flags=0 validated; native parser retains UUID election and trailing stream bytes");
    OriginalRead(link,urgent);
}
static BOOL Setup(id link){
    PBModernLink *l=objc_getAssociatedObject(link,&LinkKey);
    if(!l)return OriginalSetup(link);
    if(l.failed || l.routed || !Authorized(link,l.context) || !l.tx || !l.rx ||
        ReadByte(link,"_sentPreludeState")!=13 || ReadByte(link,"_receivedPreludeState")!=13 || ReadByte(link,"_usedPreludeState")!=13 ||
        ![Object(link,"_sentPrelude") isEqual:l.tx] || ![Object(link,"_receivedPrelude") isEqual:l.rx]){
        Refuse(link,l,@"native negotiated prelude or owner differs before operational IPsec");return NO;
    }
    l.routed=YES;
    // Native 22B91 dispatches every state in [10,19] to its obsolete OOB/IDS
    // key-exchange session. Modern 13 already exchanged these keys in optical
    // IKE. Reuse the native ordinary-IPsec branch via a temporary dispatcher
    // selector. Wire, sent/received state and durable device flags stay genuine.
    // Native IKE callbacks still authenticate and call confirmKeysForClass.
    SetByte(link,"_usedPreludeState",20);
    BOOL result=NO;
    @try{result=OriginalSetup(link);}
    @finally{if(ReadByte(link,"_usedPreludeState")==20)SetByte(link,"_usedPreludeState",13);}
    PBLog([NSString stringWithFormat:@"Modern normal: native Class D/C IPsec dispatch result=%u; wire/negotiated state=13; key confirmation remains native",result]);
    return result;
}
id PBArmModernNormal(NSUUID *bt,NSUUID *nr,dispatch_queue_t queue,BOOL (^proof)(void)){
    if(!Ready || ![bt isKindOfClass:NSUUID.class] || ![nr isKindOfClass:NSUUID.class] || !queue || !proof)return nil;
    PBModernContext *c=[PBModernContext new];c.bt=bt;c.nr=nr;c.queue=queue;c.proof=proof;c.deadline=NSProcessInfo.processInfo.systemUptime+90;
    dispatch_queue_set_specific(queue,&ProposalQueueKey,(__bridge void *)queue,NULL);
    Current=c;PBLog(@"Modern normal: selected authenticated generation armed before native registration; scope lifetime 90 seconds");return c;
}
void PBDisarmModernNormal(id token){if(Current==token)Current=nil;}
BOOL PBModernProposalAllowed(id link){
    PBModernLink *l=objc_getAssociatedObject(link,&LinkKey);
    // Framework session initializers may run on private queues. Do not query
    // native pending keys/daemon receipts from outside their owning queue.
    return l && !l.failed && l.routed && l.tx && l.rx &&
        dispatch_get_specific(&ProposalQueueKey)==(__bridge void *)l.context.queue && Authorized(link,l.context) &&
        ReadByte(link,"_sentPreludeState")==13 && ReadByte(link,"_receivedPreludeState")==13;
}
NSString *PBPrepareModernNormal(const struct mach_header_64 *owner,PBHookProvider provider){
    LinkClass=objc_getClass("NRLinkBluetooth");
    if(!owner || !provider.hook || !LinkClass || Ready)return @"modern normal native owner/provider unavailable or already installed";
    struct{size_t rva,length;const char *hash;} refs[]={
        {0xa091c,10012,"88e75f6025aa681e78dbb1eed9fb1377d1efb8901bc2339ef2ea16435e4e7b0d"},
        {0x6f388,520,"56df72a76e168e4f3f8105fa3dbb469f71ae495c2c78171096556d0ea8ba0510"},
        {0x8ed2c,10676,"7d4969dd74546a10b0d4b5298b31fc46488c2bcaf5d2c265f1f3af601fda71f3"},
        {0x91aa8,3100,"ef7faffa25eb5d224d0fae3b74cbaeedeb6a4cb1e6cdff8024aead84b5d409a9"},
        {0x77ab8,3192,"89ff771018a9be871b8af78672711cf521f523f7ba5b7ba4b4fa88868953e4f1"}};
    for(NSUInteger i=0;i<5;i++){
        uintptr_t a=(uintptr_t)owner+refs[i].rva;
        if(!PBCodeRangeIsMapped(owner,a,refs[i].length))return @"modern normal native routine outside TEXT";
        uint8_t digest[32];char actual[65];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        CC_SHA256((const void *)a,(CC_LONG)refs[i].length,digest);
#pragma clang diagnostic pop
        for(NSUInteger j=0;j<32;j++)snprintf(actual+2*j,3,"%02x",digest[j]);
        if(strcmp(actual,refs[i].hash))return @"modern normal native routine fingerprint differs";
    }
    struct{const char *name,*type;} fields[]={
        {"_queue",NULL},{"_nrUUID",NULL},{"_bluetoothUUID",NULL},{"_sentPrelude",NULL},{"_receivedPrelude",NULL},
        {"_state","C"},{"_sentPreludeState","C"},{"_receivedPreludeState","C"},{"_usedPreludeState","C"},
        {"_enableBluetoothPacketParser","B"},{"_linkWriteBuffer","*"},{"_linkReadBuffer","*"},
        {"_linkWriteBufferLength","I"},{"_linkReadBufferLength","I"},{"_filledInLinkWriteBufferBytes","I"},
        {"_handledLinkWriteBufferBytes","I"},{"_filledInLinkReadBufferBytes","I"},{"_handledLinkReadBufferBytes","I"}};
    for(NSUInteger i=0;i<sizeof(fields)/sizeof(*fields);i++){
        Ivar f=class_getInstanceVariable(LinkClass,fields[i].name);
        if(!f || (fields[i].type?strcmp(ivar_getTypeEncoding(f),fields[i].type):ivar_getTypeEncoding(f)[0]!='@'))return @"modern normal ivar layout differs";
    }
    Method start=class_getInstanceMethod(LinkClass,@selector(start));
    Method cancel=class_getInstanceMethod(LinkClass,@selector(cancelWithReason:));
    if(!start || strcmp(method_getTypeEncoding(start),"B16@0:8") || !cancel || strcmp(method_getTypeEncoding(cancel),"B24@0:8@16"))return @"modern normal method ABI differs";
    void *imp=(void *)method_getImplementation(start);
#if __has_feature(ptrauth_calls)
    imp=ptrauth_strip(imp,ptrauth_key_function_pointer);
#endif
    if(imp!=(void *)((uintptr_t)owner+0xa091c))return @"modern normal start method already has another owner";
    void *replacements[]={(void *)Send,(void *)Read,(void *)Setup};
    void **originals[]={(void **)&OriginalSend,(void **)&OriginalRead,(void **)&OriginalSetup};
    for(NSUInteger i=0;i<3;i++){
        void *replacement=replacements[i];
#if __has_feature(ptrauth_calls)
        replacement=ptrauth_strip(replacement,ptrauth_key_function_pointer);
#endif
        provider.hook((void *)((uintptr_t)owner+refs[i+1].rva),replacement,originals[i]);
        if(!*originals[i])return @"modern normal hook has no original stub";
#if __has_feature(ptrauth_calls)
        *originals[i]=ptrauth_sign_unauthenticated(ptrauth_strip(*originals[i],ptrauth_key_function_pointer),ptrauth_key_function_pointer,0);
#endif
    }
    OriginalStart=(void *)method_getImplementation(start);method_setImplementation(start,(IMP)Start);Ready=YES;
    PBLog(@"Modern normal installed: state-13 wire codec, scoped native stream validation and Class D/C IPsec dispatcher; native authentication/key confirmation retained");return nil;
}
#ifdef PB_MODERN_TESTING
void PBModernTestConfigure(Class cls,BOOL (*start)(id,SEL),void (*send)(id,id,id),void (*read)(id,BOOL),BOOL (*setup)(id)){
    LinkClass=cls;OriginalStart=start;OriginalSend=send;OriginalRead=read;OriginalSetup=setup;Ready=YES;Current=nil;
}
BOOL PBModernTestStart(id l){return Start(l,@selector(start));}
void PBModernTestSend(id l,id d,id c){Send(l,d,c);}
void PBModernTestRead(id l,BOOL u){Read(l,u);}
BOOL PBModernTestSetup(id l){return Setup(l);}
#endif
