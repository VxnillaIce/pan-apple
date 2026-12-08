"""Map 24A446 field offsets to 23E254 by aligning matched functions' instructions and pairing memory displacements."""
import sys, os, json, difflib
from collections import Counter, defaultdict
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from legacy_extract import Kc, md
from capstone.arm64 import ARM64_OP_MEM, ARM64_OP_IMM

fx = json.load(open('legacy-display-24A446.json'))
ka, kb = Kc('kc-ipad24A446'), Kc('kc-23E254')
A = ka.slots(0xfffffe0008368e58, 379)
B = kb.slots(0xfffffe000818dc08, 369)
m = {int(k): v for k, v in json.load(open('slotmap.json'))['map'].items()}


def in_family(kc, a):
    t = kc.text
    return t['va'] <= a < t['va'] + t['filesize']


def body(kc, a, limit=3000):
    """Instructions of the function at A, linear until the last ret before the next pacibsp after a ret."""
    out = []
    seen_ret = False
    for x in md.disasm(kc.read(a, 4 * limit), a):
        if out and seen_ret and x.mnemonic in ('pacibsp', 'bti') and x.address != a:
            break
        out.append(x)
        if x.mnemonic in ('ret', 'retab'):
            seen_ret = True
    return out


def key(x):
    return x.mnemonic + ' ' + ','.join(str(o.type) for o in x.operands)


def disp(x):
    for o in x.operands:
        if o.type == ARM64_OP_MEM and o.mem.disp:
            return o.mem.disp
    if x.mnemonic == 'add' and len(x.operands) == 3 and x.operands[2].type == ARM64_OP_IMM:
        return x.operands[2].imm
    return None


pairs = defaultdict(Counter)
calls = defaultdict(Counter)
done = set()
work = [(A[s][0], B[t][0]) for s, t in m.items() if A[s] and B[t]]
depth = {w: 0 for w in work}
while work:
    fa, fb = work.pop()
    if (fa, fb) in done:
        continue
    done.add((fa, fb))
    ia, ib = body(ka, fa), body(kb, fb)
    sm = difflib.SequenceMatcher(None, [key(x) for x in ia], [key(x) for x in ib], autojunk=False)
    if sm.ratio() < 0.8:
        continue
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag != 'equal':
            continue
        for k in range(i2 - i1):
            xa, xb = ia[i1 + k], ib[j1 + k]
            da, db = disp(xa), disp(xb)
            if da is not None and db is not None:
                pairs[da][db] += 1
            if xa.mnemonic in ('bl', 'b') and xa.operands and xa.operands[0].type == ARM64_OP_IMM:
                calls[xa.operands[0].imm & ((1 << 64) - 1)][xb.operands[0].imm & ((1 << 64) - 1)] += 1
            if xa.mnemonic == 'bl' and depth.get((fa, fb), 0) < 2:
                ca, cb = xa.operands[0].imm & ((1 << 64) - 1), xb.operands[0].imm & ((1 << 64) - 1)
                depth[(ca, cb)] = depth.get((fa, fb), 0) + 1
                work.append((ca, cb))

print('function pairs aligned', len(done))
result = {}
for group in ('display', 'request'):
    result[group] = {}
    for name, off in fx[group].items():
        c = pairs.get(off)
        result[group][name] = (off, c.most_common(3) if c else None)
        print(group, name, off, hex(off), '->', c.most_common(3) if c else None)
json.dump({g: {n: v for n, v in d.items()} for g, d in result.items()}, open('offsets.json', 'w'), indent=1)

want = {k: int(v, 16) for k, v in fx['bindings'].items()}
for name, va in want.items():
    c = calls.get(va)
    print('binding', name, hex(va), '->', [(hex(t), n) for t, n in c.most_common(3)] if c else None)
