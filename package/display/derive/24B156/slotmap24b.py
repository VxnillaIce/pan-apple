"""23E254 -> 24B156 IOMobileFramebufferLegacy slot map by pointer-auth diversity (difflib), checked by function similarity."""
import json, difflib
from legacy_extract import Kc, md

fx = json.load(open('legacy-display-23E254.json'))
ka, kb = Kc('kc-23E254'), Kc('kc-24B156')
A = ka.slots(0xfffffe000818dc08, 369)
B = kb.slots(0xfffffff00802e740, 379)
assert all(A) and all(B)
sm = difflib.SequenceMatcher(None, [d for _, d in A], [d for _, d in B], autojunk=False)
m = {}
for tag, i1, i2, j1, j2 in sm.get_opcodes():
    if tag == 'equal':
        for k in range(i2 - i1):
            m[i1 + k] = j1 + k
    else:
        print(tag, 'A', list(range(i1, i2)), 'B', list(range(j1, j2)))
print('mapped', len(m), 'of', len(A), '; unmapped A', [i for i in range(len(A)) if i not in m])
newB = [j for j in range(len(B)) if j not in m.values()]
print('new in 24B156', newB)

def shapes(kc, a, limit=600):
    out, seen = [], False
    for x in md.disasm(kc.read(a, 4 * limit), a):
        if out and seen and x.mnemonic in ('pacibsp', 'bti') and x.address != a:
            break
        out.append(x.mnemonic)
        if x.mnemonic in ('ret', 'retab'):
            seen = True
    return out

pure_a = int(fx['pure_target'], 16)
for label, slot in list(fx['methods'].items()) + [('leaf', s) for s in fx['leaves']]:
    j = m.get(slot)
    if j is None:
        print('UNMAPPED', label, slot); continue
    ta, tb = A[slot][0], B[j][0]
    if ta == pure_a:
        print(f'{label:28} {slot:3} -> {j:3} pure in 23E254; 24B156 target {tb:#x}'); continue
    r = difflib.SequenceMatcher(None, shapes(ka, ta), shapes(kb, tb), autojunk=False).ratio()
    print(f'{label:28} {slot:3} -> {j:3} sim {r:.2f} div {A[slot][1]:#06x}/{B[j][1]:#06x}')
json.dump({'map': {str(k): v for k, v in m.items()}, 'new': newB}, open('slotmap-24B156.json', 'w'), indent=1)
