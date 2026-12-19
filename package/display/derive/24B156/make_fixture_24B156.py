"""Write legacy-display-24B156.json: the iOS 27.2.1 (24B156, iPhone12,1) IOMobileFramebufferLegacy ABI, derived from the
reviewed 23E254 fixture by diversity-aligned vtable matching (slotmap24b.py), instruction-aligned field offsets
(offsets24b.py) and verified bindings (bind24b*.py)."""
import sys, os, json, hashlib, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from legacy_extract import Kc

src = open('build-gop-legacy-display-27.py').read()
ns = {}
start = src.index('def discriminator')
exec(src[start:src.index('\n\n\n', start)], {'struct': struct}, ns)
disc = ns['discriminator']

fx = json.load(open('legacy-display-23E254.json'))
kb = Kc('kc-24B156')
VTABLE, COUNT, BASE = 0xfffffff00802e740, 379, 168
slots = kb.slots(VTABLE, COUNT)
assert all(slots) and kb.slot_count(VTABLE) == COUNT
smap = {int(k): v for k, v in json.load(open('slotmap-24B156.json'))['map'].items()}
inv = {v: k for k, v in smap.items()}
PURE = 0xfffffff00aa3ae90   # __cxa_pure_virtual

caller = {}
for old, rec in fx['caller_diversity'].items():
    new = smap[int(old)]
    assert slots[new][0] == PURE, (old, new)
    caller[str(new)] = dict(diversity=rec['diversity'], evidence=rec['evidence'] + f'; 23E254 slot {old} -> 24B156 slot {new} '
                            f'(same vtable diversity {slots[new][1]:#x}); 24B156 call site of slot 216 authenticates with 0xbd70')
    slots[new] = (slots[new][0], int(rec['diversity'], 16))

methods = {name: smap[s] for name, s in fx['methods'].items()}
leaves = [smap[s] for s in fx['leaves']]
names = {}
for key, (name, suffix) in fx['names'].items():
    old = fx['methods'][key] if key in fx['methods'] else int(key[len('opaque'):])
    if old not in smap:
        continue   # 23E254 slots 254, 270, 271: absent in 24B156
    new = smap[old]
    names[key if key in fx['methods'] else f'opaque{new}'] = [name, suffix]
for j in range(BASE, COUNT):
    if j in inv:
        continue
    target = slots[j][1]
    n = 0
    while disc(f'_ZN25IOMobileFramebufferLegacy{len(f"opaque{j}_{n}")}opaque{j}_{n}Ev') != target:
        n += 1
    names[f'opaque{j}'] = [f'opaque{j}_{n}', 'Ev']
for key, (name, suffix) in names.items():
    slot = methods.get(key) or int(key[len('opaque'):])
    assert disc(f'_ZN25IOMobileFramebufferLegacy{len(name)}{name}{suffix}') == slots[slot][1], key
assert len(names) == COUNT - BASE, (len(names), COUNT - BASE)

display = {'current': 6720, 'head': 6728, 'tail': 6736, 'vsync_clients': 6840, 'width': 7152, 'height': 7156,
           'default_surface': 7000, 'surface_root': 6976}
request = {'rect0': 17, 'rect1': 81, 'masks': 984, 'options': 996, 'dims': 1008, 'surfaces': 2944, 'next': 3384, 'prev': 3392}
bindings = {
    '__ZN25IOMobileFramebufferLegacyC2EPK11OSMetaClass': 0xfffffff009a703a0,
    '__ZN25IOMobileFramebufferLegacyD2Ev': 0xfffffff009a70398,
    '__ZN25IOMobileFramebufferLegacy10gMetaClassE': 0xfffffff00afb3168,
    '__ZTV25IOMobileFramebufferLegacy': VTABLE - 0x10,
    '_native_legacy_surface_descriptor': 0xfffffff009be5bf4,
    '_native_legacy_surface_width': 0xfffffff009be5cf8,
    '_native_legacy_surface_height': 0xfffffff009be5d04,
    '_native_legacy_surface_stride': 0xfffffff009be5d1c,
    '_native_legacy_surface_format': 0xfffffff009be5ce0,
    '_native_legacy_surface_planes': 0xfffffff009be5d4c,
    '_native_legacy_vsync_notify': 0xfffffff009a7a200,
    '_native_legacy_set_refresh_properties': 0xfffffff009a7e3d8,
    '_native_legacy_surface_create': 0xfffffff009bf75b8,
    '_native_legacy_surface_allocate': 0xfffffff009be1fb4,
}
check_sites = [bindings[n] for n in ('_native_legacy_surface_descriptor', '_native_legacy_surface_width',
               '_native_legacy_surface_height', '_native_legacy_surface_stride', '_native_legacy_surface_format',
               '_native_legacy_surface_planes', '_native_legacy_surface_create', '_native_legacy_surface_allocate')]
checks = [[hex(a), kb.read(a, 12).hex()] for a in check_sites]
checks += [['0xfffffff009a70f24', kb.read(0xfffffff009a70f24, 4).hex()],   # str x0, [x19, #0x1b40]: surface_root
           ['0xfffffff009a74690', kb.read(0xfffffff009a74690, 4).hex()]]   # ldr x0, [x0, #0x1b58]: default_surface
# str x0,[x19,#imm]: 0xf9000260 | (imm/8)<<10 ; ldr x0,[x0,#imm]: 0xf9400000 | (imm/8)<<10
assert checks[-2][1] == struct.pack('<I', 0xf9000260 | (0x1b40 // 8) << 10).hex()
assert checks[-1][1] == struct.pack('<I', 0xf9400000 | (0x1b58 // 8) << 10).hex()
fam = kb.text
out = {
    'kernelcache_sha256': hashlib.sha256(kb.data).hexdigest(),
    'collection_slide': '0x0',
    'vtable': hex(VTABLE),
    'instance_size': '0x1de0',
    'slots': [[hex(t), hex(d)] for t, d in slots],
    'pure_target': hex(PURE),
    'family_text': [hex(fam['va']), hex(fam['va'] + fam['filesize'])],
    'methods': methods,
    'leaves': leaves,
    'bindings': {k: hex(v) for k, v in bindings.items()},
    'checks': checks,
    'display': display,
    'request': request,
    'names': names,
    'caller_diversity': caller,
    'derivation': {
        'source': 'legacy-display-23E254.json (reviewed, itself from UniXNU-sheng 24A446) and kc-23E254 (sha b30d42e2)',
        'vtable': 'metaclass ctor names IOMobileFramebufferLegacy (size 0x1de0, gMetaClass 0xfffffff00afb3168); getMetaClass '
                  'is slot 7 of the only vtable whose entry returns it; 379 slots (as 24A446) against 369 in 23E254',
        'slots': '366 slots aligned by pointer-auth diversity (difflib); 23E254 slots 254, 270, 271 absent; 13 new '
                 '(169, 230, 232-235, 237, 238, 254, 280, 298, 317, 346: names searched for their diversities, the same 13 '
                 'that 24A446 has beyond 23E254); all 10 non-pure methods at similarity 0.99-1.00 with identical diversity',
        'offsets': 'memory displacements paired at aligned instructions of 636 matched function pairs; display fields +0x2b0 '
                   '(current/head/tail/vsync_clients) and +0x2f0 (width/height/default_surface/surface_root), one candidate '
                   'each; request masks +0xa0, surfaces/next/prev +0xc0; options/dims by the request copy at '
                   '0xfffffff009a75c5c (0x3e0/0x3ec/0x3f0 against 0x340/0x34c/0x350, the 24A446 values)',
        'bindings': 'IOSurface getters byte-identical (via IOMFB stubs); C2 stores ZTV+0x10, D2 tail-calls the super D2; '
                    'vsync_notify by aligned call targets (0.99); set_refresh_properties by a full 64-instruction window '
                    '(similarity 1.0); surface_create (1.00) and allocate (0.56 shape, the stubbed import of the same caller) '
                    'by IOMFB stub targets',
        'caller_diversity': 'pure slots keep the declared names\' diversities; 0xbd70 seen at a 24B156 slot 216 call site; '
                            '0xb486/0x358b are not visible in 23E254 or 24B156 code (sheng 24A446 evidence)',
        'collection_slide': 'XnuPrelink 24B156: collection_base 0xfffffff007004000, slide 0 (kexts at fileset addresses)',
        'date': '2026-12-19',
    },
}
json.dump(out, open('legacy-display-24B156.json', 'w'), indent=1)
print('fixture written:', len(out['slots']), 'slots,', len(names), 'names; new slot names',
      {k: v for k, v in names.items() if k.startswith('opaque') and int(k[6:]) in json.load(open('slotmap-24B156.json'))['new']})
