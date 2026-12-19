import json, struct
from legacy_extract import Kc, md
from capstone.arm64 import ARM64_OP_MEM, ARM64_OP_IMM
import counterpart
fx = json.load(open('legacy-display-23E254.json'))
ka, kb = Kc('kc-23E254'), Kc('kc-24B156')
M = (1 << 64) - 1
def dis(kc, a, n):
    return [f'{x.address:#x} {x.mnemonic} {x.op_str}' for x in md.disasm(kc.read(a, 4 * n), a)]
print('C2 24B156'); print('\n'.join(dis(kb, 0xfffffff009a703a0, 13)))
print('D2 24B156'); print('\n'.join(dis(kb, 0xfffffff009a70398, 3)))
# function referencing IOMFBDisplayRefresh string
def refs(kc, target):
    blob, base = kc.code(); regs = {}; hits = []
    for x in md.disasm(blob, base):
        if x.mnemonic == 'adrp': regs[x.operands[0].reg] = x.operands[1].imm & M
        elif x.mnemonic == 'add' and len(x.operands) == 3 and x.operands[2].type == ARM64_OP_IMM and x.operands[1].reg in regs:
            if (regs[x.operands[1].reg] + x.operands[2].imm) & M == target: hits.append(x.address)
    return hits
def fstart(kc, a):
    while True:
        w = struct.unpack('<I', kc.read(a, 4))[0]
        if w in (0xd503237f,): return a  # pacibsp
        a -= 4
for kc, s, nm in ((ka, 0xfffffe00078a6921, '23E254'), (kb, 0xfffffff007877127, '24B156')):
    h = refs(kc, s); print(nm, 'refs', [hex(x) for x in h], 'fn', [hex(fstart(kc, x)) for x in h])
print('23E254 set_refresh binding', fx['bindings']['_native_legacy_set_refresh_properties'])
# request copy (options/dims) and field check sites
for va in ('0xfffffe0009d32c8c', '0xfffffe0009d2dec4', '0xfffffe0009d316ec'):
    b, top = counterpart.find(ka, kb, int(va, 16))
    print('counterpart', va, b, [(hex(a), s, n) for a, s, n in top])
    print('  23E254:', ' | '.join(dis(ka, int(va, 16), 6)))
    print('  24B156:', ' | '.join(dis(kb, top[0][0], 6)))
