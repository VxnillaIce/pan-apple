import json, struct
from legacy_extract import Kc, md
fx = json.load(open('legacy-display-23E254.json'))
ka, kb = Kc('kc-23E254'), Kc('kc-24B156')
def stub_target(kc, a):
    w = struct.unpack('<4I', kc.read(a, 16))
    if (w[0] & 0x9f00001f) == 0x90000011:  # adrp x17
        imm = ((w[0] >> 29) & 3) | (((w[0] >> 5) & 0x7ffff) << 2)
        if imm & (1 << 20): imm -= 1 << 21
        page = (a & ~0xfff) + (imm << 12)
        if (w[1] & 0xff8003ff) == 0x91000231:  # add x17, x17, #imm
            slot = page + ((w[1] >> 10) & 0xfff)
            f = kc.fix.get(slot)
            return slot, f[0] if f else None
    return None, None
def bundle(kc, a):
    from kc_image import Image
    for n, (_, at) in kc.cache.entries.items():
        for s in Image(kc.data, at).segments:
            if s['name'].startswith('__TEXT_EXEC') and s['va'] <= a < s['va'] + s['filesize']:
                return n
for a in ('0xfffffff009a8138c','0xfffffff009a812dc','0xfffffff009a812ec','0xfffffff009a812ac','0xfffffff009a7a200','0xfffffff009a80cfc','0xfffffff009a8120c'):
    a = int(a, 16); slot, t = stub_target(kb, a)
    print(hex(a), bundle(kb, a), 'stub->', hex(t) if t else None, bundle(kb, t) if t else '')
# 23E254 binding targets: bundle and first bytes
for n, v in fx['bindings'].items():
    v = int(v, 16); print('23E254', n, hex(v), bundle(ka, v))
