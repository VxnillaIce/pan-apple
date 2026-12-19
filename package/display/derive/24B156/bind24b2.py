import json, difflib
from legacy_extract import Kc, md
fx = json.load(open('legacy-display-23E254.json'))
ka, kb = Kc('kc-23E254'), Kc('kc-24B156')
def body(kc, a, limit=400):
    out, seen = [], False
    for x in md.disasm(kc.read(a, 4 * limit), a):
        if out and seen and x.mnemonic in ('pacibsp', 'bti') and x.address != a: break
        out.append(x)
        if x.mnemonic in ('ret', 'retab'): seen = True
    return out
def cmp(name, a, b):
    ia, ib = body(ka, a), body(kb, b)
    r = difflib.SequenceMatcher(None, [x.mnemonic + x.op_str.split('#')[0] for x in ia], [x.mnemonic + x.op_str.split('#')[0] for x in ib], autojunk=False).ratio()
    same = ka.read(a, 4 * len(ia)) == kb.read(b, 4 * len(ib))
    print(f'{name:40} {a:#x} -> {b:#x} len {len(ia)}/{len(ib)} shape {r:.2f} bytes-identical {same}')
fmt = 0xfffffff009be5ce0
cand = {
 '_native_legacy_surface_descriptor': 0xfffffff009be5bf4, '_native_legacy_surface_format': fmt,
 '_native_legacy_surface_width': fmt + 0x18, '_native_legacy_surface_height': fmt + 0x24,
 '_native_legacy_surface_stride': fmt + 0x3c, '_native_legacy_surface_planes': fmt + 0x6c,
 '_native_legacy_surface_create': 0xfffffff009bf75b8, '_native_legacy_surface_allocate': 0xfffffff009be1fb4,
 '_native_legacy_vsync_notify': 0xfffffff009a7a200,
 '__ZN25IOMobileFramebufferLegacyD2Ev': 0xfffffff009a703e0 - 0x44 + 0x4 - 0x4,
 '__ZN25IOMobileFramebufferLegacyC2EPK11OSMetaClass': 0xfffffff009a703e0 - 0x3c,
}
# offsets of getter/C2/D2 in 23E254: getters 0x...340/344
print('23E254 C2-getter', 0xfffffe0009d2d340 - 0xfffffe0009d2d304, 'D2-getter', 0xfffffe0009d2d340 - 0xfffffe0009d2d2fc)
for g0 in (0xfffffff009a703dc,):
    cand['__ZN25IOMobileFramebufferLegacyC2EPK11OSMetaClass'] = g0 - 0x3c
    cand['__ZN25IOMobileFramebufferLegacyD2Ev'] = g0 - 0x44
for n, b in cand.items():
    cmp(n, int(fx['bindings'][n], 16), b)
# IOMFBDisplayRefresh references in IOMFB (24B156)
for kc, nm in ((ka, '23E254'), (kb, '24B156')):
    print(nm, 'IOMFBDisplayRefresh strings', [hex(x) for x in kc.cstrings('IOMFBDisplayRefresh')])
