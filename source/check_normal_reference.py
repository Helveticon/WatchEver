"""Pin the read-only director slot use-site and native owner metadata."""
from pathlib import Path
import hashlib
import re
import sys

def check(path):
    sys.path.insert(0,str(Path(__file__).resolve().parent/'research'))
    from native_meta import Image
    im=Image(path)
    digest=hashlib.sha256(bytes(im.read(0x10002b6c8+i,'<B') for i in range(128))).hexdigest()
    assert digest=='b6c5398963b43d9fbd7283fd9ae0b8e9683e33be8ea712da002e95aa8244ef08'
    assert digest in Path(__file__).with_name('NormalRecovery.m').read_text()
    source=Path(__file__).with_name('NormalRecovery.m').read_text()
    for addr,length,expected in [
        (0x10002cacc,1024,'7d469c46ca5decd13a20f742fbc833f2e18a6658a16cc3ba3f5b18908dded6b4'),
        (0x10002a3b4,4884,'6302c51a09a263d1935ae5a25f7cff6af85f43e4618fd53adfab78cab0adf83d')]:
        assert hashlib.sha256(bytes(im.read(addr+i,'<B') for i in range(length))).hexdigest()==expected
        assert expected in source
    assert im.methods('NRLinkManagerBluetooth')['scalablePipeManager:didUnregisterEndpoint:']==(0x10002cacc,'v32@0:8@16@24')
    # Callback resets the medium registration state, then performs the native
    # conditional retry; direct helper reuses native role/options computation.
    for addr,target in [(0x10002cb94,0x100029c50),(0x100029d34,0x10002a3b4)]:
        call=im.read(addr,'<I');imm=call&0x3ffffff
        if imm&(1<<25):imm-=1<<26
        assert call>>26==0x25 and addr+4*imm==target
    # Native code retains the object from singleton slot 0x1001f0740.
    assert im.read(0x10002b6f8,'<I')==0xf943a108
    call=im.read(0x10002b6fc,'<I');imm=call&0x3ffffff
    if imm&(1<<25):imm-=1<<26
    assert call>>26==0x25 and 0x10002b6fc+4*imm==0x10015c350
    assert im.read(0x1001f0740)==0
    _,ro=im.classes['NRLinkDirector']
    assert im.read(ro+8,'<I')==320
    assert {k:im.fields('NRLinkDirector')[k][0] for k in ['_bluetoothManager','_queue','_conductors']}=={'_bluetoothManager':40,'_queue':120,'_conductors':200}
    for name,fields in {
        'NRLinkManagerBluetooth':['_centralManager','_peripherals','_links'],
        'NRDDeviceConductor':['_nrUUID','_queue','_availableLinks','_primaryLink'],
        'NRLinkManager':['_queue'],
    }.items():
        for field in fields:assert im.fields(name)[field][1].startswith('@'),(name,field)
    print('PASS: normal director slot, endpoint withdrawal callback and native registration helper fingerprints/metadata')

if __name__=='__main__':check(sys.argv[1])
