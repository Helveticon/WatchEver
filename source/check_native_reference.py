#!/usr/bin/env python3
"""Check the runtime APIs against an extracted 22B91 NetworkExtension image.

Shared-cache selector strings can live outside the extracted image, so method
identity is taken from its symbol table and membership from Objective-C metadata.
"""
from pathlib import Path
import argparse
import struct
import subprocess
import hashlib


def image_api(path):
    data = path.read_bytes()
    assert struct.unpack_from('<I', data)[0] == 0xFEEDFACF
    segments = []
    cursor = 32
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        command, size = struct.unpack_from('<II', data, cursor)
        if command == 0x19:
            address, _, offset, length = struct.unpack_from('<QQQQ', data, cursor + 24)
            segments.append((address, offset, length))
        cursor += size

    def read(address, fmt):
        for start, offset, length in segments:
            if start <= address and address + struct.calcsize(fmt) <= start + length:
                return struct.unpack_from(fmt, data, offset + address - start)[0]
        raise ValueError(f'Address outside extracted image: {address:#x}')

    def pointer(address):
        value = read(address, '<Q')
        if value >> 63 or value >> 48 == 0x10:
            return 0x180000000 + (value & 0xFFFFFFFF)
        return value

    def string(address):
        result = bytearray()
        while value := read(address + len(result), '<B'):
            result.append(value)
        return result.decode()

    lines = subprocess.check_output(['xcrun', 'nm', '-nm', str(path)], text=True).splitlines()

    def symbol(name):
        line, = [line for line in lines if line.endswith(' ' + name)]
        return int(line.split()[0], 16)

    def methods(name, meta=False):
        kind = 'METACLASS' if meta else 'CLASS'
        cls = symbol(f'_OBJC_{kind}_$_{name}')
        ro = pointer(cls + 32) & ~7
        table = pointer(ro + 32)
        if not table:
            return {}
        flags, count = read(table, '<I'), read(table + 4, '<I')
        assert flags & 0x80000000  # compact relative method entries
        stride = flags & 0xFFFC
        result = {}
        for index in range(count):
            entry = table + 8 + index * stride
            implementation = entry + 8 + read(entry + 8, '<i')
            types = string(entry + 4 + read(entry + 4, '<i'))
            result[implementation] = types
        return result

    return read, symbol, methods, segments


def check_corebluetooth(path):
    read, symbol, methods, _ = image_api(path)
    for cls, selector, encoding in (
        ('CBManager', 'sharedPairingAgent', '@16@0:8'),
        ('CBScalablePipeManager', 'registerEndpoint:type:priority:options:', 'v48@0:8@16q24q32@40'),
        ('CBScalablePipeManager', 'unregisterEndpoint:', 'v24@0:8@16'),
        ('CBManager', 'sendSyncMsg:args:', '@28@0:8S16@20'),
        ('CBManager', 'sendMsg:args:withReply:', 'B36@0:8S16@20@?28'),
        ('CBCentralManager', 'cancelPeripheralConnection:force:', 'v28@0:8@16B24'),
        ('CBPairingAgent', 'retrieveOOBDataForPeer:', '@24@0:8@16'),
        ('CBPairingAgent', 'setOOBPairingEnabled:forPeer:', 'v28@0:8B16@20'),
        ('CBPairingAgent', 'delegate', '@16@0:8'),
        ('CBPairingAgent', 'setDelegate:', 'v24@0:8@16'),
        ('CBPairingAgent', 'respondToPairingRequest:type:accept:data:', 'v44@0:8@16q24B32@36'),
        ('CBConnection', 'pairingAgent:peerDidRequestPairing:type:passkey:', 'v48@0:8@16@24q32@40'),
        ('CBConnection', 'pairingAgent:peerDidCompletePairing:', 'v32@0:8@16@24'),
        ('CBConnection', 'pairingAgent:peerDidFailToCompletePairing:error:', 'v40@0:8@16@24@32'),
        ('CBPairingAgent', 'pairPeer:useMITM:', 'v28@0:8@16B24'),
        ('CBPeer', 'pairingState', 'q16@0:8'),
        ('CBPeer', 'isLinkEncrypted', 'B16@0:8'),
    ):
        address = symbol(f'-[{cls} {selector}]')
        actual = methods(cls).get(address)
        assert actual == encoding, (cls, selector, actual, encoding)
        print(f'PASS: runtime {cls}.{selector} {encoding}')
    # The per-peer enable uses async XPC 14; retrieval uses sync XPC 15 on
    # that same parent manager. Keep both the native order and peer binding.
    enable = symbol('-[CBPairingAgent setOOBPairingEnabled:forPeer:]')
    retrieve = symbol('-[CBPairingAgent retrieveOOBDataForPeer:]')
    assert read(enable + 0xA8, '<I') == 0x528001C2  # mov w2,#14
    assert read(retrieve + 0x90, '<I') == 0x528001E2  # mov w2,#15, peer branch
    print('PASS: per-peer OOB enable/retrieve XPC IDs 14/15 in 22B91')
    def cache_cfstring(address):
        # This image's CFString character pointers use cache fixups with a
        # 32-bit cache-relative target plus flags above bit 31.
        chars = 0x180000000 + (read(address + 16, '<Q') & 0xFFFFFFFF)
        result = bytearray()
        while value := read(chars + len(result), '<B'):
            result.append(value)
        return result.decode()
    assert cache_cfstring(0x1EBB2D7E8) == 'delegate'
    assert cache_cfstring(0x1EBB37568) == 'kCBMsgArgProgrammaticPairing'
    assert cache_cfstring(0x1EBB374E8) == 'kCBMsgArgPairingOptionsUseMITMAuthentication'
    oob_symbol = symbol('_CBPairingAgentPairingDataOOBTKKey')
    oob_value = 0x180000000 + (read(oob_symbol, '<Q') & 0xFFFFFFFF)
    assert cache_cfstring(oob_value) == 'kCBMsgArgPairingData'
    # Native CBConnection accepts OOB only for type 5, packages its OOB under
    # this exported key, and calls respondToPairingRequest with accept=YES.
    assert read(0x1AB32E928, '<I') == 0xF100177F  # cmp x27,#5
    assert read(0x1AB32EBE4, '<I') == 0x528000A3  # mov w3,#5
    assert read(0x1AB32EBE8, '<I') == 0x52800024  # mov w4,#1
    registration = symbol('-[CBPairingAgent updateRegistration]')
    requested = symbol('-[CBPairingAgent handlePairingRequested:]')
    def selector_reference(pc):
        adrp, add = read(pc, '<I'), read(pc + 4, '<I')
        assert adrp & 0x9F00001F == 0x90000008  # adrp x8, ...
        assert add & 0xFFC003FF == 0x91000101  # add x1,x8,#imm
        displacement = ((adrp >> 29) & 3) | (((adrp >> 5) & 0x7FFFF) << 2)
        if displacement & (1 << 20):
            displacement -= 1 << 21
        return (pc & ~0xFFF) + (displacement << 12) + ((add >> 10) & 0xFFF)
    # Registration checks the same callback selector that is checked before
    # dispatching pairingAgent:peerDidRequestPairing:type:passkey: to the delegate.
    assert selector_reference(registration + 0x50) == selector_reference(requested + 0x9C)
    assert read(registration + 0xC0, '<I') == 0x52800102  # mov w2,#8
    print('PASS: delegate observation, programmatic flag, matching request selector and registration XPC 8')


def check(path):
    read, symbol, methods, segments = image_api(path)
    required = {
        ('NEIKEv2Session', 'state'): 'Q16@0:8',
        ('NEIKEv2Session', 'setStateUpdateBlock:'): 'v24@0:8@?16',
        ('NEIKEv2Session', 'setPrivateNotifyStatusEvent:'): 'v24@0:8@?16',
        ('NEIKEv2Session', 'invalidate'): 'v16@0:8',
        ('NEIKEv2Session', 'invalidateWithCompletionHandler:completionHandler:'): 'v28@0:8B16@?20',
        ('NEIKEv2SessionConfiguration', 'copyWithZone:'): '@24@0:8^{_NSZone=}16',
        ('NEIKEv2SessionConfiguration', 'localIdentifier'): '@16@0:8',
        ('NEIKEv2SessionConfiguration', 'setSharedSecret:'): 'v24@0:8@16',
        ('NEIKEv2SessionConfiguration', 'setSharedSecretReference:'): 'v24@0:8@16',
        ('NEIKEv2SessionConfiguration', 'setAuthenticationProtocol:'): 'v24@0:8@16',
        ('NEIKEv2SessionConfiguration', 'setRemoteAuthentication:'): 'v24@0:8@16',
        ('NEIKEv2SessionConfiguration', 'setRemoteIdentifier:'): 'v24@0:8@16',
        ('NEIKEv2AuthenticationProtocol', 'initWithMethod:'): '@24@0:8Q16',
        ('NEIKEv2AuthenticationProtocol', 'method'): 'Q16@0:8',
        ('NEIKEv2KeyIDIdentifier', 'initWithKeyIDString:'): '@24@0:8@16',
        ('NEIKEv2PrivateNotify', 'notifyStatus'): 'S16@0:8',
        ('NEIKEv2PrivateNotify', 'notifyData'): '@16@0:8',
        ('NEIKEv2PrivateNotify', 'initWithNotifyStatus:notifyData:'): '@28@0:8S16@20',
        ('NEIKEv2Session', 'sendPrivateNotifies:maxRetries:retryIntervalInMilliseconds:callbackQueue:callback:'): 'v52@0:8@16I24Q28@36@?44',
        ('NEIKEv2KEMProtocol', 'initWithMethod:'): '@24@0:8Q16',
        ('NEIKEv2KEMProtocol', 'method'): 'Q16@0:8',
        ('NEIKEv2IKESAConfiguration', 'proposals'): '@16@0:8',
        ('NEIKEv2IKESAConfiguration', 'copyWithZone:'): '@24@0:8^{_NSZone=}16',
        ('NEIKEv2IKESAProposal', 'copyWithZone:'): '@24@0:8^{_NSZone=}16',
        ('NEIKEv2IKESAConfiguration', 'setProposals:'): 'v24@0:8@16',
        ('NEIKEv2Listener', 'initWithListenerIKEConfig:kernelSASessionName:packetDelegate:listenerQueue:delegate:delegateQueue:'): '@64@0:8@16@24@32@40@48@56',
        ('NEIKEv2IKESAProposal', 'setAdditionalKEMProtocols:'): 'v24@0:8@16',
        ('NEIKEv2KeyExchangeHandler', 'processPeerPayload:'): 'B24@0:8@16',
        ('NEIKEv2Session', 'initWithIKEConfig:firstChildConfig:sessionConfig:queue:ipsecInterface:ikeSocketHandler:kernelSASessionName:packetDelegate:'):
            '@80@0:8@16@24@32@40^{NEVirtualInterface_s=}48@?56@64@72',
    }
    for (cls, selector), encoding in required.items():
        address = symbol(f'-[{cls} {selector}]')
        actual = methods(cls).get(address)
        assert actual == encoding, (cls, selector, actual, encoding)
        print(f'PASS: runtime {cls}.{selector} {encoding}')
    for cls, size, fields in (
        ('NEIKEv2Session', 400, (('_state', 40), ('_ikeSA', 336), ('_queue', 368))),
        ('NEIKEv2IKESA', 592, (('_state', 48),)),
    ):
        address = symbol(f'_OBJC_CLASS_$_{cls}')
        ro = read(address + 32, '<Q')
        if ro >> 63 or ro >> 48 == 0x10:
            ro = 0x180000000 + (ro & 0xFFFFFFFF)
        assert read((ro & ~7) + 8, '<I') == size
        for name, offset in fields:
            assert read(symbol(f'_OBJC_IVAR_$_{cls}.{name}'), '<I') == offset
    getter = symbol('-[NEIKEv2Session state]')
    assert read(getter, '<I') == 0xF9401400  # ldr x0,[x0,#40]: reported-state cache
    assert read(getter + 4, '<I') == 0xD65F03C0
    print('PASS: control teardown native SA layouts and cached Session.state getter')
    factory = symbol('+[NEIKEv2KeyExchangeHandler handlerForKEMethod:]')
    assert factory not in methods('NEIKEv2KeyExchangeHandler', meta=True)
    # Factory's first use of its argument is mov x20,x1, not x2 as in an IMP.
    assert read(factory + 0x1C, '<I') == 0xAA0103F4
    print('PASS: backend factory exists as direct code, absent from runtime methods')
    for selector, rva, length, digest in (
        ('handlerForKEMethod:', 0x9702c, 2664, '692178ab2600b665b2d8636d50ee0896163ad6d7ab23cc6a48ab3f391e5e989c'),
        ('handlerForKEMethod:peerPayload:', 0x97b30, 1036, '2a731904f98d6ec2218b235f958106f5b50f6d3f7f95aa0fa0a18239ddf9e118'),
    ):
        start = symbol(f'+[NEIKEv2KeyExchangeHandler {selector}]')
        base = min(a for a, _, _ in segments)
        assert start - base == rva
        code = bytes(read(start+i, '<B') for i in range(length))
        assert hashlib.sha256(code).hexdigest() == digest
        print(f'PASS: direct factory {selector} RVA, bounds, code fingerprint')
    for name, offset in (('_method', 8), ('_keyExchangeData', 16), ('_sharedSecret', 24)):
        assert read(symbol(f'_OBJC_IVAR_$_NEIKEv2KeyExchangeHandler.{name}'), '<I') == offset
    print('PASS: native handler ivar offsets 8/16/24')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('framework', type=Path)
    check(parser.parse_args().framework)
