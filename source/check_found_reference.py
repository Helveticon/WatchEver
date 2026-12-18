"""Verify the native found-device block ABI and reused-candidate update path."""
from pathlib import Path
import hashlib
import sys

def check(path):
    sys.path.insert(0,str(Path(__file__).resolve().parent/'research'))
    from native_meta import Image
    im=Image(path)
    digest=hashlib.sha256(bytes(im.read(0x10010e378+i,'<B') for i in range(2756))).hexdigest()
    assert digest=='f7d7370ec1b4454c55ab1ac22a4a2ac60fc6cfcc5b785778ebe08534cf636765'
    assert digest in Path(__file__).with_name('OpticalProbe.m').read_text()
    assert im.read(0x1001c4198)==40
    assert im.string(im.ptr(0x1001c41a0))=='v16@?0@"CBDevice"8'
    assert im.read(0x10010e39c,'<I')==0xaa0103fb # device is x1, not an implicit SEL
    assert im.read(0x10010e3ac,'<I')==0x91008260 # weak manager at block+32
    assert im.stub(0x100162520)=='setDeviceFoundHandler:'
    assert im.stub(0x100162840)=='setIdentifier:'
    assert im.stub(0x100162f60)=='setMetadata:'
    assert im.fields('NRDevicePairingManagerContext')['_cbUUIDCandidateMappings'][0]==48
    assert im.fields('NRDevicePairingManagerContext')['_pairingCandidates'][0]==40
    assert im.fields('NRDevicePairingCandidateContext')['_cbDevice'][0]==48
    print('PASS: native discovery block fingerprint, weak-manager capture, ABI and candidate registry mappings')

if __name__=='__main__':check(sys.argv[1])
