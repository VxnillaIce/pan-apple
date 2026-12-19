#!/usr/bin/env python3
"""Write package/input/hid-device-24B156.json: the original IOHIDDevice ABI of iOS 27.2.1 (24B156, iPhone12,1), in the
format of UniXNU-sheng scripts/hid-device-24A446.json (gen-hid27-abi.py). Inputs (local, not in this repository): the
24B156 fileset kernelcache and pan-apple out/disp24b's legacy_extract.py / kc_image.py. Usage: gen-hid-device-24B156.py
KERNELCACHE OUT.json

Derivation (2026-12-19):
- IOHIDFamily's metaclass constructor call names "IOHIDDevice", super IOService::gMetaClass, size 208 (0xd0, as 24A446),
  metaclass object 0xfffffff00afad4d0.
- getMetaClass (0xfffffff0099c87e4/e8: adrp/add x0 of that object; ret) is slot 7 of exactly one vtable,
  0xfffffff008011f48; it has 207 authenticated slots and no 208th, and all 207 diversities equal the 24A446 record's.
- C2 0xfffffff0099c87a8 calls the IOService C2 and stores ZTV+0x10 signed with 0xcda1; D2 0xfffffff0099c87a0 is the tail
  call to the IOService D2 (bti c at ...879c), the same entry convention as legacy-display-24B156.json."""
import hashlib, json, sys
import legacy_extract
legacy_extract.BUNDLE = 'com.apple.iokit.IOHIDFamily'
from legacy_extract import Kc, md

kc = Kc(sys.argv[1])
META, VT, C2, D2 = 0xfffffff00afad4d0, 0xfffffff008011f48, 0xfffffff0099c87a8, 0xfffffff0099c87a0
getters, sites = kc.vtables_with(META)
assert sites == [VT + 8 * 7], [hex(s) for s in sites]
slots = kc.slots(VT, 207)
assert all(slots) and kc.slot_count(VT) == 207
c2 = [f'{i.mnemonic} {i.op_str}'.strip() for i in md.disasm(kc.read(C2, 4 * 10), C2)]
assert c2[0] == 'pacibsp' and c2[3].startswith('bl ') and c2[4:7] == ['adrp x16, #0xfffffff008011000', 'add x16, x16, #0xf38', 'add x16, x16, #0x10'], c2
d2 = [f'{i.mnemonic} {i.op_str}'.strip() for i in md.disasm(kc.read(D2 - 4, 8), D2 - 4)]
assert d2[0] == 'bti c' and d2[1].startswith('b #'), d2
abi = {'kernelcache_sha256': hashlib.sha256(kc.data).hexdigest(), 'collection_slide': '0x0',
       'vtable': hex(VT), 'instance_size': hex(0xd0), 'slots': [[hex(t), hex(d)] for t, d in slots],
       'bindings': {'__ZN11IOHIDDeviceC2EPK11OSMetaClass': hex(C2), '__ZN11IOHIDDeviceD2Ev': hex(D2),
                    '__ZN11IOHIDDevice10gMetaClassE': hex(META), '__ZTV11IOHIDDevice': hex(VT - 16)}}
open(sys.argv[2], 'w').write(json.dumps(abi, indent=1) + '\n')
print('wrote', sys.argv[2])
