#!/usr/bin/env python3
"""Write package/gpu/accelerator-24B156.json: the original IOAcceleratorES ABI of iOS 27.2.1 (24B156, iPhone12,1), in the
format of package/input/hid-device-24B156.json. Inputs (local, not in this repository): the 24B156 fileset kernelcache and
pan-apple out/disp24b's legacy_extract.py / kc_image.py. Usage: gen-accelerator-24B156.py KERNELCACHE OUT.json

Derivation (2026-12-20):
- com.apple.iokit.IOGPUFamily's metaclass constructor calls name "IOAcceleratorES", size 136 (0x88); the metaclass object
  is 0xfffffff00afab768 (also IOGPU's superclass).
- getMetaClass is slot 7 of exactly one vtable, 0xfffffff007ff7d30: 168 authenticated slots, every diversity equal to
  IOHIDDevice's first 168 (the IOService slots): IOAcceleratorES adds no virtual method.
- C2 0xfffffff00996095c (after bti c) calls the IOService meta constructor and stores ZTV+0x10 signed with 0xcda1; D2
  0xfffffff0099609cc is the tail call to the IOService D2 (bti c at ...09c8): the IOHIDDevice convention."""
import hashlib, json, sys
import legacy_extract
legacy_extract.BUNDLE = 'com.apple.iokit.IOGPUFamily'
from legacy_extract import Kc, md

kc = Kc(sys.argv[1])
META, VT, C2, D2, SLOTS = 0xfffffff00afab768, 0xfffffff007ff7d30, 0xfffffff00996095c, 0xfffffff0099609cc, 168
ctors = kc.metaclass('IOAcceleratorES')
assert ctors and all(c[3] == 0x88 for c in ctors), ctors
getters, sites = kc.vtables_with(META)
assert sites == [VT + 8 * 7], [hex(s) for s in sites]
slots = kc.slots(VT, SLOTS)
assert all(slots) and kc.slot_count(VT) == SLOTS
device = kc.slots(0xfffffff008011f48, 207)
assert all(device[i][1] == slots[i][1] for i in range(SLOTS))
asm = lambda at, n: [f'{i.mnemonic} {i.op_str}'.strip() for i in md.disasm(kc.read(at, 4 * n), at)]  # noqa: E731
c2 = asm(C2 - 4, 12)
assert c2[:2] == ['bti c', 'pacibsp'] and c2[5:8] == [
    'adrp x16, #0xfffffff007ff7000', 'add x16, x16, #0xd20', 'add x16, x16, #0x10'] and 'movk x17, #0xcda1, lsl #48' in c2, c2
d2 = asm(D2 - 4, 2)
assert d2[0] == 'bti c' and d2[1].startswith('b #'), d2
abi = {'kernelcache_sha256': hashlib.sha256(kc.data).hexdigest(), 'collection_slide': '0x0',
       'vtable': hex(VT), 'instance_size': hex(0x88), 'slots': [[hex(t), hex(d)] for t, d in slots],
       'bindings': {'__ZN15IOAcceleratorESC2EPK11OSMetaClass': hex(C2), '__ZN15IOAcceleratorESD2Ev': hex(D2),
                    '__ZN15IOAcceleratorES10gMetaClassE': hex(META), '__ZTV15IOAcceleratorES': hex(VT - 16)}}
open(sys.argv[2], 'w').write(json.dumps(abi, indent=1) + '\n')
print('wrote', sys.argv[2])
