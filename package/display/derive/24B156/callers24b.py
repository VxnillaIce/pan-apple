import json, re
from legacy_extract import Kc, md
fx = json.load(open('legacy-display-23E254.json'))
smap = {int(k): v for k, v in json.load(open('slotmap-24B156.json'))['map'].items()}
from kc_image import Image
def scan(kc):
    found = {}
    for name, (_, at) in kc.cache.entries.items():
        for s in Image(kc.data, at).segments:
            if not s['name'].startswith('__TEXT_EXEC'): continue
            ins = list(md.disasm(kc.data[s['fileoff']:s['fileoff'] + s['filesize']], s['va']))
            for i, x in enumerate(ins):
                if x.mnemonic != 'movk' or not x.op_str.startswith('x17') and not x.op_str.startswith('x16'): continue
                if 'lsl #48' not in x.op_str: continue
                div = int(x.op_str.split('#')[1].split(',')[0], 16)
                off = None
                for y in ins[max(0, i-5):i]:
                    m = re.match(r'(x16|x17|x8|x9), \[x16, #(0x[0-9a-f]+)\]!?$', y.op_str) if y.mnemonic == 'ldr' else None
                    if m: off = int(m.group(2), 16)
                    m = re.match(r'x16, x16, #(0x[0-9a-f]+)$', y.op_str) if y.mnemonic == 'add' else None
                    if m: off = int(m.group(1), 16)
                if off is not None and off % 8 == 0:
                    found.setdefault(off // 8, {}).setdefault(div, 0)
                    found[off // 8][div] += 1
    return found
import sys
for nm, slots in (('kc-23E254', [int(s) for s in fx['caller_diversity']]), ('kc-24B156', [smap[int(s)] for s in fx['caller_diversity']])):
    f = scan(Kc(nm))
    print(nm, {s: {hex(d): n for d, n in f.get(s, {}).items()} for s in slots})
