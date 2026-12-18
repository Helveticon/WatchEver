"""Verify the direct registration function, including its C calling convention."""
import hashlib
from pathlib import Path
import struct


def check_register(path: Path):
    data = path.read_bytes()
    assert struct.unpack_from('<I', data)[0] == 0xFEEDFACF
    cursor = 32
    va, length = 0x100109B80, 1704
    code = None
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        command, size = struct.unpack_from('<II', data, cursor)
        if command == 0x19:
            start, _, offset, available = struct.unpack_from('<QQQQ', data, cursor + 24)
            if start <= va and va + length <= start + available:
                code = data[offset + va - start:offset + va - start + length]
        cursor += size
    assert code is not None
    assert hashlib.sha256(code).hexdigest() == 'c418bc1b588ec91fb428e705bf72194e130ea71af98f951a5824c25057493e7f'
    # objc_direct: x0=self, x1=PSK, x2=properties; no hidden _cmd argument.
    assert struct.unpack_from('<I', code, 0x24)[0] == 0xAA0203F4  # mov x20,x2
    assert struct.unpack_from('<I', code, 0x28)[0] == 0xAA0003F5  # mov x21,x0
    branch = struct.unpack_from('<I', code, 0x3C)[0]
    assert branch >> 26 == 0x25  # BL
    immediate = branch & 0x3FFFFFF
    if immediate & 0x2000000:
        immediate -= 0x4000000
    assert va + 0x3C + immediate * 4 == 0x10015C240  # objc_retain_x1 stub
    print('PASS: optical register RVA, full function fingerprint and objc_direct x0/x1/x2 ABI')
    from research.native_meta import Image
    image = Image(path)
    assert image.fields('NRDevicePairingCandidateContext')['_derivedPSKForPairing'][0] == 176
    # The real caller requires a non-nil candidate._derivedPSKForPairing and
    # passes that value in x1. A nil-key optical fixture hid the 0.5.5 conflict.
    assert image.read(0x10010e2d0, '<I') == 0xf9405a88  # ldr x8,[x20,#0xb0]
    assert image.read(0x10010e2d4, '<I') == 0xb40002e8  # cbz x8, failure
    assert image.read(0x10010e2f8, '<I') == 0xaa1603e1  # mov x1,x22 (retained derived PSK)
    assert image.read(0x10010e300, '<I') == 0x97ffee20  # bl native register
    print('PASS: native optical registration caller requires and passes the non-nil derived PSK')
    assert image.fields('NRDevicePairingManagerContext')['_pairingCandidates'][0] == 40
    # The genuine start handler looks up target.candidate.uuid in this registry
    # before calling the direct registration entry. Candidate._active is not
    # required here. The later x25+8 branch refers to NRDLocalDevice.isRegistered,
    # not to the candidate's discovery flag.
    assert image.read(0x10010bb88, '<I') == 0xf94016a8  # ldr x8,[x21,#40]
    assert image.stub(0x100164840) == 'uuid'
    assert image.stub(0x100160ae0) == 'objectForKeyedSubscript:'
    assert image.read(0x100109e8c, '<I') == 0x39402328  # NRDLocalDevice.isRegistered
    print('PASS: native UUID-keyed candidate registry and local-device registration state branch')
