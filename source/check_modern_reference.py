"""Pin the modern adapter's old-stack boundaries and real confirmation path."""
from pathlib import Path
import hashlib
import sys

def check(path):
    sys.path.insert(0,str(Path(__file__).resolve().parent/'research'))
    from native_meta import Image
    im=Image(path);source=Path(__file__).with_name('ModernNormal.m').read_text()
    for rva,length,expected in [
        (0xa091c,10012,'88e75f6025aa681e78dbb1eed9fb1377d1efb8901bc2339ef2ea16435e4e7b0d'),
        (0x6f388,520,'56df72a76e168e4f3f8105fa3dbb469f71ae495c2c78171096556d0ea8ba0510'),
        (0x8ed2c,10676,'7d4969dd74546a10b0d4b5298b31fc46488c2bcaf5d2c265f1f3af601fda71f3'),
        (0x91aa8,3100,'ef7faffa25eb5d224d0fae3b74cbaeedeb6a4cb1e6cdff8024aead84b5d409a9'),
        (0x77ab8,3192,'89ff771018a9be871b8af78672711cf521f523f7ba5b7ba4b4fa88868953e4f1')]:
        assert hashlib.sha256(bytes(im.read(0x100000000+rva+i,'<B') for i in range(length))).hexdigest()==expected
        assert expected in source
    assert im.methods('NRLinkBluetooth')['start']==(0x1000a091c,'B16@0:8')
    assert im.methods('NRLinkBluetooth')['cancelWithReason:']==(0x10008055c,'B24@0:8@16')
    fields=im.fields('NRLinkBluetooth')
    for key,expected in {'_sentPreludeState':(113,'C'),'_receivedPreludeState':(114,'C'),'_usedPreludeState':(115,'C'),
        '_enableBluetoothPacketParser':(151,'B'),'_sentPrelude':(256,'@"NSData"'),'_receivedPrelude':(264,'@"NSData"'),
        '_linkWriteBuffer':(352,'*'),'_linkReadBuffer':(1216,'*'),'_linkWriteBufferLength':(184,'I'),
        '_filledInLinkWriteBufferBytes':(192,'I'),'_handledLinkWriteBufferBytes':(196,'I'),
        '_linkReadBufferLength':(168,'I'),'_filledInLinkReadBufferBytes':(216,'I'),'_handledLinkReadBufferBytes':(220,'I')}.items():
        assert fields[key]==expected,(key,fields[key])
    def call(addr,target):
        value=im.read(addr,'<I');imm=value&0x3ffffff
        if imm&(1<<25):imm-=1<<26
        assert value>>26==0x25 and addr+4*imm==target,(hex(addr),hex(target))
    # Start copies the 33-byte native prelude into the still-unhandled buffer,
    # then calls the XPC transport before scheduling its asynchronous loop.
    call(0x1000a1000,0x10006f388)
    assert im.read(0x1000a0ea8,'<I')==0x11008508 # add w8,w8,#33
    # Legacy [10,19] dispatch -> old pairing; ordinary branch starts Class D.
    call(0x100091f38,0x10009b51c)
    call(0x1000921b8,0x100076b70)
    assert im.read(0x1000921b4,'<I')==0x52800081 # mov w1,#4
    # Real IKE-connected callback invokes confirmKeysForClass:nrUUID:.
    call(0x1000785e0,0x100140fec)
    print('PASS: modern normal wire sites, native ABI/layout, Class D dispatch and authenticated key-confirmation callback fingerprints')

if __name__=='__main__':check(sys.argv[1])
