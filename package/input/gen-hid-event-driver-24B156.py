#!/usr/bin/env python3
"""Write package/input/hid-event-driver-24B156.json: the original IOHIDEventDriver ABI of iOS 27.2.1 (24B156, iPhone12,1),
in the format of hid-device-24B156.json. Inputs (local, not in this repository): the 24B156 fileset kernelcache and
pan-apple out/disp24b's legacy_extract.py / kc_image.py. Usage: gen-hid-event-driver-24B156.py KERNELCACHE OUT.json

Derivation (2026-12-20):
- IOHIDFamily's metaclass constructor call names "IOHIDEventDriver", super IOHIDEventService::gMetaClass
  (0xfffffff00afad890), size 264 (0x108), metaclass object 0xfffffff00afadaf0.
- getMetaClass is slot 7 of exactly one vtable, 0xfffffff008017e18: 220 authenticated slots; its first 168 diversities
  equal IOHIDDevice's (the IOService slots).
- Slot 198 has the diversity of _ZN17IOHIDEventService13dispatchEventEP10IOHIDEventj (0x1134): IOHIDEventDriver's own
  dispatchEvent, 0xfffffff0099f8ee0 (bti c; pacibsp), the original that PandoraTouchDriver::dispatchEvent calls.
- C2 0xfffffff0099f5384 (after bti c) calls the IOHIDEventService C2 and stores ZTV+0x10 signed with 0xcda1; D2
  0xfffffff0099f53f4 is the tail call to the IOHIDEventService D2 (bti c at ...53f0): the IOHIDDevice convention.
- IOHIDEvent (for the edge marks): 37-slot vtable 0xfffffff0080186c8, size 0x50; getType slot 18, getIntegerValue 23,
  setIntegerValue 24 (each the diversity of its mangled name); appendChild (slot 15) stores the parent at +0x20 and
  reads _children at +0x18, the IOHIDFamily-2238.120.5 header layout."""
import hashlib, json, sys
import legacy_extract
legacy_extract.BUNDLE = 'com.apple.iokit.IOHIDFamily'
from legacy_extract import Kc, md

kc = Kc(sys.argv[1])
META, VT, C2, D2, DISPATCH = 0xfffffff00afadaf0, 0xfffffff008017e18, 0xfffffff0099f5384, 0xfffffff0099f53f4, 198
EVENT_VT = 0xfffffff0080186c8
ctors = [c for c in kc.metaclass('IOHIDEventDriver') if c[1] == META]
assert len(ctors) == 1 and ctors[0][2] == 0xfffffff00afad890 and ctors[0][3] == 0x108, ctors
getters, sites = kc.vtables_with(META)
assert sites == [VT + 8 * 7], [hex(s) for s in sites]
slots = kc.slots(VT, 220)
assert all(slots) and kc.slot_count(VT) == 220
device = kc.slots(0xfffffff008011f48, 207)
assert all(device[i][1] == slots[i][1] for i in range(168))
assert slots[DISPATCH][1] == 0x1134 and [i for i, s in enumerate(slots) if s[1] == 0x1134] == [DISPATCH]
asm = lambda at, n: [f'{i.mnemonic} {i.op_str}'.strip() for i in md.disasm(kc.read(at, 4 * n), at)]  # noqa: E731
assert asm(slots[DISPATCH][0], 2) == ['bti c', 'pacibsp']
c2 = asm(C2 - 4, 12)
assert c2[:2] == ['bti c', 'pacibsp'] and c2[4] == 'bl #0xfffffff0099ed870' and c2[5:8] == [
    'adrp x16, #0xfffffff008017000', 'add x16, x16, #0xe08', 'add x16, x16, #0x10'] and 'movk x17, #0xcda1, lsl #48' in c2, c2
assert asm(D2 - 4, 2) == ['bti c', 'b #0xfffffff0099ed8e0']
event = kc.slots(EVENT_VT, 37)
assert all(event) and kc.slot_count(EVENT_VT) == 37
assert [event[i][1] for i in (15, 18, 23, 24)] == [0x2c9e, 0x8758, 0x2c5, 0x130e]
append = asm(event[15][0], 14)
assert 'str x0, [x1, #0x20]' in append and 'ldr x0, [x0, #0x18]' in append, append
abi = {'kernelcache_sha256': hashlib.sha256(kc.data).hexdigest(), 'collection_slide': '0x0',
       'vtable': hex(VT), 'instance_size': hex(0x108), 'slots': [[hex(t), hex(d)] for t, d in slots],
       'bindings': {'__ZN16IOHIDEventDriverC2EPK11OSMetaClass': hex(C2), '__ZN16IOHIDEventDriverD2Ev': hex(D2),
                    '__ZN16IOHIDEventDriver10gMetaClassE': hex(META), '__ZTV16IOHIDEventDriver': hex(VT - 16),
                    '__ZN16IOHIDEventDriver13dispatchEventEP10IOHIDEventj': hex(slots[DISPATCH][0])},
       'event': {'vtable': hex(EVENT_VT), 'instance_size': '0x50', 'children_offset': '0x18',
                 'slots': {'getType': 18, 'getIntegerValue': 23, 'setIntegerValue': 24}}}
open(sys.argv[2], 'w').write(json.dumps(abi, indent=1) + '\n')
print('wrote', sys.argv[2])
