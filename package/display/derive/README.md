# Derivation of legacy-display-23E254.json

The iOS 26.4.1 (23E254) IOMobileFramebufferLegacy ABI, derived on 2026-12-09 from UniXNU-sheng's reviewed iPadOS 27
(24A446) fixture `scripts/legacy-display-24A446.json` at 279a5668eb42. The kernelcaches are not in this repository: the
inputs were the 23E254 fileset kernelcache that XnuPrelink takes (sha256 b30d42e2...) and the 24A446 one (38e6d9fa...).

- `legacy_extract.py`: finds the class (metaclass constructor naming IOMobileFramebufferLegacy, size 0x1af8), its vtable
  (369 slots) and every slot's target and pointer-auth diversity.
- `slotmap.json`: 24A446 slot -> 23E254 slot, aligned by diversity sequence (difflib) and checked by function similarity;
  13 24A446 slots have no counterpart, 254, 270 and 271 are new.
- `offsets.py` -> `offsets.json`: display and request field offsets from memory displacements at aligned instructions of
  matched functions.
- `counterpart.py`: instruction-shape window search for the 23E254 counterpart of a 24A446 code address (bindings).
- `make_fixture.py`: writes the fixture; every reviewed name is checked against its slot's diversity, new slots get
  opaque names searched for their diversity, and the pure (abstract) slots keep the callers' diversity.

Run with Python 3 and capstone from a folder holding the two kernelcaches, sheng's builder (for `discriminator`) and its
24A446 fixture.
