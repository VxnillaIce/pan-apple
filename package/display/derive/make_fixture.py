"""Write legacy-display-23E254.json: the iOS 26.4.1 (23E254) IOMobileFramebufferLegacy ABI, derived from the reviewed
24A446 fixture by diversity-aligned vtable matching, instruction-aligned field offsets and anchored bindings."""
import sys, os, json, hashlib, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from legacy_extract import Kc

src = open('build-gop-legacy-display-27.py').read()
ns = {}
start = src.index('def discriminator')
exec(src[start:src.index('\n\n\n', start)], {'struct': struct}, ns)
disc = ns['discriminator']

fx = json.load(open('legacy-display-24A446.json'))
kb = Kc('kc-23E254')
VTABLE, COUNT = 0xfffffe000818dc08, 369
slots = kb.slots(VTABLE, COUNT)
assert all(slots) and kb.slot_count(VTABLE) == COUNT
smap = {int(k): v for k, v in json.load(open('slotmap.json'))['map'].items()}
inv = {v: k for k, v in smap.items()}

# Pure slots: callers authenticate with the diversity of the declared name, not the __cxa_pure_virtual entry's.
caller = {}
for old, rec in fx['caller_diversity'].items():
    new = smap[int(old)]
    caller[str(new)] = dict(rec, evidence=rec['evidence'] + f'; 24A446 slot {old} (same vtable diversity {slots[new][1]:#x} '
                            f'in 23E254); the 23E254 call site of slot 215 authenticates with 0xbd70')
    slots[new] = (slots[new][0], int(rec['diversity'], 16))

methods = {name: smap[s] for name, s in fx['methods'].items()}
leaves = [smap[s] for s in fx['leaves']]
by_old_method = {s: n for n, s in fx['methods'].items()}
names = {}
for key, (name, suffix) in fx['names'].items():
    old = fx['methods'][key] if key in fx['methods'] else int(key[len('opaque'):])
    if old not in smap:
        continue   # a slot iOS 27 added
    new = smap[old]
    names[key if key in fx['methods'] else f'opaque{new}'] = [name, suffix]
BASE = 168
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
assert len(names) == COUNT - BASE

display = {'current': 6032, 'head': 6040, 'tail': 6048, 'vsync_clients': 6152, 'width': 6400, 'height': 6404,
           'default_surface': 6248, 'surface_root': 6224}
request = {'rect0': 17, 'rect1': 81, 'masks': 824, 'options': 836, 'dims': 848, 'surfaces': 2752, 'next': 3192, 'prev': 3200}
bindings = {
    '__ZN25IOMobileFramebufferLegacyC2EPK11OSMetaClass': 0xfffffe0009d2d304,
    '__ZN25IOMobileFramebufferLegacyD2Ev': 0xfffffe0009d2d2fc,
    '__ZN25IOMobileFramebufferLegacy10gMetaClassE': 0xfffffe000b435038,
    '__ZTV25IOMobileFramebufferLegacy': VTABLE - 0x10,
    '_native_legacy_surface_descriptor': 0xfffffe0009eba8a8,
    '_native_legacy_surface_width': 0xfffffe0009eba9a8,
    '_native_legacy_surface_height': 0xfffffe0009eba9b4,
    '_native_legacy_surface_stride': 0xfffffe0009eba9cc,
    '_native_legacy_surface_format': 0xfffffe0009eba990,
    '_native_legacy_surface_planes': 0xfffffe0009eba9fc,
    '_native_legacy_vsync_notify': 0xfffffe0009d370dc,
    '_native_legacy_set_refresh_properties': 0xfffffe0009d3b450,
    '_native_legacy_surface_create': 0xfffffe0009ecad0c,
    '_native_legacy_surface_allocate': 0xfffffe0009eb7574,
}
check_sites = [bindings[n] for n in ('_native_legacy_surface_descriptor', '_native_legacy_surface_width',
               '_native_legacy_surface_height', '_native_legacy_surface_stride', '_native_legacy_surface_format',
               '_native_legacy_surface_planes', '_native_legacy_surface_create', '_native_legacy_surface_allocate')]
checks = [[hex(a), kb.read(a, 12).hex()] for a in check_sites]
checks += [['0xfffffe0009d2dec4', kb.read(0xfffffe0009d2dec4, 4).hex()],   # str x0, [x19, #0x1850]: surface_root
           ['0xfffffe0009d316ec', kb.read(0xfffffe0009d316ec, 4).hex()]]   # ldr x0, [x0, #0x1868]: default_surface
assert checks[-2][1] == '602a0cf9' and checks[-1][1] == '00344cf9'
fam = kb.text
out = {
    'kernelcache_sha256': hashlib.sha256(kb.data).hexdigest(),
    'collection_slide': fx['collection_slide'],
    'vtable': hex(VTABLE),
    'instance_size': '0x1af8',
    'slots': [[hex(t), hex(d)] for t, d in slots],
    'pure_target': hex(0xfffffe000aed3f44),   # __cxa_pure_virtual: the entry of the 9 abstract slots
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
        'source': 'legacy-display-24A446.json (UniXNU-sheng 279a5668) and kc-ipad24A446 (sha 38e6d9fa)',
        'vtable': 'metaclass ctor names IOMobileFramebufferLegacy (size 0x1af8, gMetaClass 0xfffffe000b435038); getMetaClass '
                  'is slot 7 of the only vtable whose entry returns it; 369 slots against 379 in 24A446',
        'slots': '366 slots aligned by pointer-auth diversity (difflib); 13 24A446 slots absent, 3 new (254, 270, 271: '
                 'names searched for their diversities); all 13 methods and 6 leaves at similarity 0.99-1.00',
        'offsets': 'memory displacements paired at aligned instructions of 655 matched function pairs (one candidate each); '
                   'options/dims by the request copy at 0xfffffe0009d32c8c..c9c (0x340/0x34c/0x350 against 0x3e0/0x3ec/0x3f0)',
        'bindings': 'IOSurface getters byte-identical; C2/D2 by the only ZTV store; set_refresh_properties by the only '
                    'IOMFBDisplayRefresh reference; vsync_notify by aligned call targets; surface_create and allocate by '
                    'their importers (the same kexts as 24A446) and function similarity (allocate 0.69, next 0.25)',
        'date': '2026-12-09',
    },
}
json.dump(out, open('legacy-display-23E254.json', 'w'), indent=1)
print('fixture written:', len(out['slots']), 'slots,', len(names), 'names; new slot names',
      {k: v for k, v in names.items() if int(k[6:] if k.startswith('opaque') else -1) in (254, 270, 271)})
