"""Validate the exact native cleanup helper before packaging the adapter."""
from pathlib import Path
import hashlib
import json
from research.native_meta import Image

ROOT = Path(__file__).resolve().parent


def check(path):
    image = Image(path)
    profile = json.loads((ROOT / 'research/control-pipe-cleanup-22B91.json').read_text())
    start, length = 0x100000000 + profile['rva'], profile['length']
    code = bytes(image.read(start + i, '<B') for i in range(length))
    assert hashlib.sha256(code).hexdigest() == profile['sha256']
    source = (ROOT / 'ControlRelease.m').read_text()
    assert f"rva=0x{profile['rva']:x},length={length}" in source
    assert profile['sha256'] in source
    _, ro = image.classes['NRDevicePairingCandidateContext']
    assert image.read(ro + 8, '<I') == 192
    fields = image.fields('NRDevicePairingCandidateContext')
    for name, offset in (('_pipe', 72), ('_pipeChannel', 80), ('_pipeInputRing', 88),
                         ('_pipeOutputRing', 96), ('_pipeInputSource', 104),
                         ('_ikeListener', 112), ('_ikeSessionControl', 120),
                         ('_ikeSessionPairing', 128), ('_ikePacketReceiver', 136),
                         ('_pendingAuthMethod', 144), ('_requestedAuthMethod', 152),
                         ('_currentAuthMethod', 160)):
        assert fields[name][0] == offset
    assert start not in {row[0] for row in image.methods('NRDevicePairingCandidateContext').values()}
    # objc_direct single-self ABI: preserve x0, with no hidden selector argument.
    assert image.read(start + 16, '<I') == 0xAA0003F4
    # The genuine native pipeDidDisconnect delegate calls this same helper.
    call = image.read(0x100106f10, '<I')
    assert call >> 26 == 0b100101
    imm = call & 0x3ffffff
    if imm & (1 << 25):
        imm -= 1 << 26
    assert 0x100106f10 + imm * 4 == start
    print('PASS: native candidate pipe cleanup fingerprint, direct ABI, fields and genuine disconnect call site')
