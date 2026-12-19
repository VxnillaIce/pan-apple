import json, struct, difflib
from legacy_extract import Kc, md
import counterpart
fx = json.load(open('legacy-display-23E254.json'))
ka, kb = Kc('kc-23E254'), Kc('kc-24B156')
a = int(fx['bindings']['_native_legacy_set_refresh_properties'], 16)
b, top = counterpart.find(ka, kb, a, before=0, after=64)
print('set_refresh', hex(a), [(hex(x), s, n) for x, s, n in top])
def body(kc, a, limit=800):
    out, seen = [], False
    for x in md.disasm(kc.read(a, 4 * limit), a):
        if out and seen and x.mnemonic in ('pacibsp', 'bti') and x.address != a: break
        out.append(x)
        if x.mnemonic in ('ret', 'retab'): seen = True
    return out
ia = body(ka, a)
for x, s, n in top[:2]:
    ib = body(kb, x)
    r = difflib.SequenceMatcher(None, [i.mnemonic for i in ia], [i.mnemonic for i in ib], autojunk=False).ratio()
    print('  cand', hex(x), 'len', len(ia), len(ib), 'sim', round(r, 2), 'first', kb.read(x, 8).hex())
# pure-slot caller diversity: scan IOMFB text for ldr x8,[x16,#slot*8]! ... movk x16,#div  (blraa pattern)
smap = {int(k): v for k, v in json.load(open('slotmap-24B156.json'))['map'].items()}
blob, base = kb.code()
ins = list(md.disasm(blob, base))
found = {}
for i, x in enumerate(ins):
    if x.mnemonic == 'ldr' and '!' in x.op_str and 'x16' in x.op_str:
        try: off = int(x.op_str.split('#')[1].split(']')[0], 16)
        except Exception: continue
        for y in ins[i+1:i+6]:
            if y.mnemonic == 'movk' and y.op_str.startswith('x16') and 'lsl #48' in y.op_str:
                found.setdefault(off // 8, set()).add(int(y.op_str.split('#')[1].split(',')[0], 16)); break
for old, rec in fx['caller_diversity'].items():
    new = smap[int(old)]
    print('pure slot', old, '->', new, 'fixture', rec['diversity'], '24B156 call sites', sorted(hex(d) for d in found.get(new, [])))
