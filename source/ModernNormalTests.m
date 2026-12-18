#import "ModernNormal.h"
#include <stdio.h>
#include <string.h>
static NSUInteger Checks,Starts,Sends,Reads,Setups;
static NSMutableArray *Logs;
static NSData *Sent;
#define CHECK(v) do{Checks++;if(!(v)){fprintf(stderr,"FAIL modern line %d: %s\n",__LINE__,#v);return 1;}}while(0)
void PBLog(NSString *s){[Logs addObject:s];}
@interface MLink:NSObject {
@public id _queue,_nrUUID,_bluetoothUUID,_sentPrelude,_receivedPrelude,_ikeSessionClassD,_ikeSessionClassC,_ikeSessionPairing;
uint8_t _state,_sentPreludeState,_receivedPreludeState,_usedPreludeState;
_Bool _enableBluetoothPacketParser;
char *_linkWriteBuffer,*_linkReadBuffer;
uint32_t _linkWriteBufferLength,_linkReadBufferLength,_filledInLinkWriteBufferBytes,_handledLinkWriteBufferBytes,_filledInLinkReadBufferBytes,_handledLinkReadBufferBytes;
NSUInteger cancels;BOOL registered,confirmedD,confirmedC;
}
- (BOOL)cancelWithReason:(NSString *)reason,...;
@end
@implementation MLink
- (id)init{if((self=[super init])){
    _queue=dispatch_queue_create("modern.test",DISPATCH_QUEUE_SERIAL);_nrUUID=NSUUID.UUID;_bluetoothUUID=NSUUID.UUID;
    _state=1;_sentPreludeState=10;_enableBluetoothPacketParser=YES;
    _linkWriteBufferLength=_linkReadBufferLength=512;_linkWriteBuffer=calloc(1,512);_linkReadBuffer=calloc(1,512);
}return self;}
- (void)dealloc{free(_linkWriteBuffer);free(_linkReadBuffer);}
- (BOOL)cancelWithReason:(NSString *)reason,...{NSCAssert(reason.length,@"reason");cancels++;return YES;}
@end
static uint16_t CK(const uint8_t *b,size_t n){
    uint32_t s=0;for(size_t i=0;i<n;i++){s+=(uint32_t)b[i]<<((i%2)?0:8);}while(s>65535)s=(s&65535)+(s>>16);return (uint16_t)(s^65535);
}
static NSData *NativeFrame(uint8_t state){
    uint8_t b[33]={0};memcpy(b,"TERMINUS",8);b[8]=1;b[9]=state;b[11]=19;b[12]=4;b[14]=16;
    for(NSUInteger i=0;i<16;i++)b[15+i]=(uint8_t)i;
    uint16_t c=CK(b,31);b[31]=c>>8;b[32]=c&255;return [NSData dataWithBytes:b length:33];
}
static BOOL NativeStart(id object,SEL cmd){
    NSCAssert(cmd==@selector(start),@"start ABI");MLink *l=object;Starts++;
    l->_sentPrelude=NativeFrame(l->_sentPreludeState);memcpy(l->_linkWriteBuffer,[l->_sentPrelude bytes],33);l->_filledInLinkWriteBufferBytes=33;l->_state=2;
    PBModernTestSend(l,l->_sentPrelude,@1);return YES;
}
static void NativeSend(id link,id data,id channel){(void)link;NSCAssert([channel isEqual:@1],@"channel identity");Sends++;Sent=data;}
static BOOL NativeSetup(id object){
    MLink *l=object;Setups++;NSCAssert(l->_usedPreludeState==20,@"native ordinary dispatcher branch");
    // Authentication has not happened: no durable completion/confirmation may
    // be fabricated by this transport transition.
    NSCAssert(!l->registered && !l->confirmedC && !l->confirmedD,@"real confirmation remains pending");
    return YES;
}
static void NativeRead(id object,BOOL urgent){
    MLink *l=object;Reads++;if(urgent)return;
    l->_receivedPrelude=[NSData dataWithBytes:l->_linkReadBuffer+l->_handledLinkReadBufferBytes length:38];
    l->_receivedPreludeState=l->_usedPreludeState=13;
    PBModernTestSetup(l);
    size_t consumed=l->_handledLinkReadBufferBytes+38,remaining=l->_filledInLinkReadBufferBytes-consumed;
    memmove(l->_linkReadBuffer,l->_linkReadBuffer+consumed,remaining);l->_filledInLinkReadBufferBytes=(uint32_t)remaining;l->_handledLinkReadBufferBytes=0;
}
static id Arm(MLink *l,BOOL (^proof)(void)){
    return PBArmModernNormal(l->_bluetoothUUID,l->_nrUUID,l->_queue,proof);
}
static void Receive(MLink *l,NSData *d,NSUInteger prefix){
    memset(l->_linkReadBuffer,0,512);memcpy(l->_linkReadBuffer+prefix,d.bytes,d.length);
    l->_handledLinkReadBufferBytes=(uint32_t)prefix;l->_filledInLinkReadBufferBytes=(uint32_t)(prefix+d.length);
}
int main(void){@autoreleasepool{
    Logs=[NSMutableArray new];PBModernTestConfigure(MLink.class,NativeStart,NativeSend,NativeRead,NativeSetup);
    NSData *modern=PBModernPreludeFromNative(NativeFrame(13));CHECK(modern.length==38 && PBModernPreludeValid(modern));
    CHECK(!PBModernPreludeFromNative(NativeFrame(10)) && !PBModernPreludeFromNative(NativeFrame(20)));
    for(NSUInteger i=0;i<38;i++){
        NSMutableData *bad=[modern mutableCopy];((uint8_t *)bad.mutableBytes)[i]^=1;
        CHECK(!PBModernPreludeValid(bad));
    }
    // Well-checksummed unsupported flags/duplicate schema must also refuse.
    for(NSUInteger i=0;i<3;i++){
        NSMutableData *bad=[modern mutableCopy];uint8_t *b=bad.mutableBytes;
        if(i<2)b[35]=(uint8_t)(1<<i);else b[31]=4;
        uint16_t c=CK(b,36);b[36]=c>>8;b[37]=c&255;CHECK(!PBModernPreludeValid(bad));
    }
    NSMutableData *remote=[modern mutableCopy];uint8_t *rb=remote.mutableBytes;rb[30]=16;
    uint16_t rc=CK(rb,36);rb[36]=rc>>8;rb[37]=rc&255;modern=remote;
    MLink *l=[MLink new];id token=Arm(l,^{return YES;});CHECK(token && PBModernTestStart(l));
    CHECK(PBModernPreludeValid(Sent) && [Sent isEqual:l->_sentPrelude] && l->_filledInLinkWriteBufferBytes==38);
    CHECK(!memcmp(l->_linkWriteBuffer,Sent.bytes,38) && l->_sentPreludeState==13 && !l->cancels);
    NSUInteger reads=Reads,setups=Setups;
    for(NSUInteger n=0;n<38;n++){
        Receive(l,[modern subdataWithRange:NSMakeRange(0,n)],0);PBModernTestRead(l,NO);CHECK(Reads==reads && Setups==setups && !l->cancels);
    }
    NSMutableData *coalesced=[modern mutableCopy];[coalesced appendData:[@"following IKE bytes" dataUsingEncoding:NSUTF8StringEncoding]];
    Receive(l,coalesced,3);PBModernTestRead(l,NO);
    CHECK(Reads==reads+1 && Setups==setups+1 && l->_usedPreludeState==13 && !l->cancels);
    CHECK(l->_filledInLinkReadBufferBytes==19 && !memcmp(l->_linkReadBuffer,"following IKE bytes",19));
    CHECK(!l->registered && !l->confirmedD && !l->confirmedC);
    CHECK(!PBModernProposalAllowed(l));
    __block BOOL scoped=NO;dispatch_sync(l->_queue,^{scoped=PBModernProposalAllowed(l);});CHECK(scoped);
    NSUInteger sends=Sends;PBModernTestSend(l,[NSData dataWithBytes:"IKE" length:3],@1);CHECK(Sends==sends+1 && Sent.length==3);
    for(NSUInteger mode=0;mode<9;mode++){
        PBModernTestConfigure(MLink.class,NativeStart,NativeSend,NativeRead,NativeSetup);l=[MLink new];
        __block BOOL proof=YES;token=Arm(l,^{return proof;});
        if(mode==0)proof=NO;
        if(mode==1)l->_nrUUID=NSUUID.UUID;
        if(mode==2)l->_bluetoothUUID=NSUUID.UUID;
        if(mode==3)l->_queue=dispatch_queue_create("replacement",DISPATCH_QUEUE_SERIAL);
        if(mode==4)l->_enableBluetoothPacketParser=NO;
        if(mode==5)PBDisarmModernNormal(token);
        if(mode==6)l->_ikeSessionPairing=[NSObject new];
        if(mode==7)l->_state=2;
        if(mode==8)l->_receivedPrelude=modern;
        PBModernTestStart(l);CHECK(l->_sentPreludeState==10 && Sent.length==33 && !l->cancels);
    }
    for(NSUInteger mode=0;mode<9;mode++){
        PBModernTestConfigure(MLink.class,NativeStart,NativeSend,NativeRead,NativeSetup);l=[MLink new];
        __block BOOL proof=YES;token=Arm(l,^{return proof;});CHECK(PBModernTestStart(l));Receive(l,modern,0);
        switch(mode){
            case 0:proof=NO;break;
            case 1:l->_nrUUID=NSUUID.UUID;break;
            case 2:l->_filledInLinkReadBufferBytes=513;break;
            case 3:l->_handledLinkReadBufferBytes=39;break;
            case 4:l->_linkReadBuffer[9]=20;break;
            case 5:l->_linkReadBuffer[37]^=1;break;
            case 6:PBDisarmModernNormal(token);break;
            case 7:l->_linkReadBuffer[35]=2;break;
            case 8:Receive(l,l->_sentPrelude,0);break;
        }
        reads=Reads;setups=Setups;PBModernTestRead(l,NO);CHECK(l->cancels==1 && Reads==reads && Setups==setups);
        PBModernTestRead(l,NO);CHECK(l->cancels==1);
    }
    CHECK(![[Logs componentsJoinedByString:@"\n"] containsString:@"000102030405060708090A0B0C0D0E0F"]);
    printf("PASS: %lu modern prelude wire/bounds/fragmentation, native dispatch, ownership and genuine-confirmation boundary checks\n",(unsigned long)Checks);
}return 0;}
