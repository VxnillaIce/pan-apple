# Derivation of legacy-display-24B156.json

The iOS 27.2.1 (24B156, iPhone12,1) IOMobileFramebufferLegacy ABI, derived on 2026-12-19 from the reviewed
`legacy-display-23E254.json` (itself derived from UniXNU-sheng's 24A446 fixture, see ../README.md). Inputs, not in this
repository: the 23E254 fileset kernelcache (kc-23E254) and the 24B156 one (kc-24B156, sha256 in the fixture), with
../legacy_extract.py, ../counterpart.py (its `__main__` pointed at kc-23E254/kc-24B156), XnuPrelink's kc_image.py, capstone,
and the builder (copied as build-gop-legacy-display-27.py, for `discriminator`).

- Class: metaclass size 0x1de0 (23E254: 0x1af8), vtable 0xfffffff00802e740 with 379 slots (23E254: 369; 24A446: 379).
- `slotmap24b.py`: 366 slots aligned by pointer-auth diversity; 23E254 slots 254, 270, 271 absent; 13 new slots, the same
  13 that 24A446 has beyond 23E254. All 10 non-pure methods have identical diversity and function similarity 0.99-1.00.
- `offsets24b.py`: field offsets from 636 aligned function pairs. Display +0x2b0/+0x2f0, request masks +0xa0 and
  surfaces/next/prev +0xc0. options/dims come from the request copy (`bind24b3.py`): 0x3e0/0x3ec/0x3f0 against
  0x340/0x34c/0x350.
- `bind24b*.py`: IOSurface getters byte-identical (through IOMFB stubs); C2 stores ZTV+0x10, D2 tail-calls the super D2;
  vsync_notify 0.99; set_refresh_properties by a full window (1.0); surface_create 1.00, allocate by its stub.
- `callers24b.py`: pure-slot call diversities; 0xbd70 is visible at a slot 216 call site.
- `make_fixture_24B156.py`: writes the fixture. Every name is checked against its slot's diversity; the two field
  checks (str x0,[x19,#0x1b40]; ldr x0,[x0,#0x1b58]) are asserted. Collection slide 0 (XnuPrelink 24B156).
