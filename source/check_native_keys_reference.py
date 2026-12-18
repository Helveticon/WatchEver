"""Verify pinned direct native-key helpers and metadata in the user's 22B91 image."""
from pathlib import Path
import hashlib
import json
import re
import struct

ROOT = Path(__file__).resolve().parent


def check(path):
    data = Path(path).read_bytes()
    segments, sections = [], {}
    cursor = 32
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        command, size = struct.unpack_from('<II', data, cursor)
        if command == 25:
            vm, _, offset, length = struct.unpack_from('<QQQQ', data, cursor + 24)
            segments.append((vm, offset, length))
            for j in range(struct.unpack_from('<I', data, cursor + 64)[0]):
                start = cursor + 72 + 80 * j
                name = data[start:start + 16].split(b'\0')[0].decode()
                sections[name] = struct.unpack_from('<QQ', data, start + 32)
        cursor += size

    def read(address, fmt='<Q'):
        for vm, offset, length in segments:
            if vm <= address and address + struct.calcsize(fmt) <= vm + length:
                return struct.unpack_from(fmt, data, offset + address - vm)[0]
        raise ValueError(f'Native reference outside image: {address:#x}')

    def pointer(address):
        value = read(address)
        return value if 0x100000000 <= value < 0x101000000 else 0x100000000 + (value & 0xFFFFFFFF) if value else 0

    def string(address):
        result = bytearray()
        while value := read(address + len(result), '<B'):
            result.append(value)
        return result.decode()

    profile = json.loads((ROOT / 'research/native-key-profile-22B91.json').read_text())
    compiled = {(int(rva, 16), int(length), digest) for rva, length, digest in re.findall(
        r'\{0x([0-9a-f]+),(\d+),"([0-9a-f]{64})"\}', (ROOT / 'NativeKeys.m').read_text())}
    expected = {(row['rva'], row['length'], row['sha256']) for row in profile.values()}
    assert compiled == expected
    for name, row in profile.items():
        code = bytes(read(0x100000000 + row['rva'] + i, '<B') for i in range(row['length']))
        assert hashlib.sha256(code).hexdigest() == row['sha256'], name
    classes = {}
    start, length = sections['__objc_classlist']
    for offset in range(0, length, 8):
        cls = pointer(start + offset)
        ro = pointer(cls + 32) & ~7
        classes[string(pointer(ro + 24))] = (cls, ro)
    for name, expected_size, fields in (
        ('NRDLocalDevice', 224, {'_isRegistered': 8, '_isEnabled': 9, '_nrUUID': 32, '_bluetoothUUID': 40,
                               '_remoteIdentity': 64, '_classDKeychainItems': 72, '_classCKeychainItems': 80}),
        ('NRDLDDataClassKeychainItems', 40, {'_sharedSecret': 24}),
        ('NRDLDKeychainItemData', 24, {'_secretData': 16}),
    ):
        _, ro = classes[name]
        assert read(ro + 8, '<I') == expected_size, name
        table = pointer(ro + 48)
        stride, count = read(table, '<I'), read(table + 4, '<I')
        actual = {}
        for j in range(count):
            item = table + 8 + j * stride
            actual[string(pointer(item + 8))] = read(pointer(item), '<I')
        assert all(actual.get(key) == value for key, value in fields.items()), (name, actual)
    cls, _ = classes['NRDLocalDevice']
    meta_ro = pointer(pointer(cls) + 32) & ~7
    table = pointer(meta_ro + 32)
    implementations = set()
    if table:
        flags, count = read(table, '<I'), read(table + 4, '<I')
        for j in range(count):
            item = table + 8 + j * (flags & 0xFFFC)
            implementations.add(item + 8 + read(item + 8, '<i'))
    assert not any(0x100000000 + row['rva'] in implementations for row in profile.values())
    # Direct ABI: block is x3, min data protection class is w2; it is compared
    # with Class C=3. Completion invoke is (block,D,C,A), not an NSError callback.
    assert read(0x100143188, '<I') == 0xAA0303F4
    assert read(0x100143824, '<I') == 0x71000F1F
    assert read(0x100143914, '<I') == 0xAA1603E1
    assert read(0x100143918, '<I') == 0xAA1903E2
    assert read(0x10014391C, '<I') == 0xAA1A03E3
    # Native unregister is Class/UUID/block, not an Objective-C selector call.
    assert read(0x100141c20,'<I') == 0xAA0203F3  # mov x19,x2 (completion block)
    assert read(0x100141c24,'<I') == 0xAA0003F4  # mov x20,x0 (Class)
    assert read(0x100141c28,'<I') == 0x94006986  # retain x1 (UUID)
    descriptor=pointer(0x1001c38e0+24)
    assert string(pointer(descriptor+16)) == 'v24@?0q8@"NSString"16'
    # Original registration invokes cleanup only for enabled && !registered.
    assert read(0x100109e84,'<I') == 0x39402728
    assert read(0x100109e8c,'<I') == 0x39402328
    print('PASS: eight native key/queue/reset helper fingerprints, direct ABI, reset callback, device flags and D/C/A layout')
