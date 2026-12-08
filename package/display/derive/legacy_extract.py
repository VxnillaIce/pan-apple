"""Locate IOMobileFramebufferLegacy in a fileset kernelcache: metaclass, instance size, vtable, slots (target, diversity)."""
import struct
import sys
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_REG, ARM64_OP_MEM
sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
from kc_image import Image

BUNDLE = 'com.apple.iokit.IOMobileGraphicsFamily'
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.detail = True
M = (1 << 64) - 1


class Kc:
    def __init__(self, path):
        self.data = open(path, 'rb').read()
        self.cache = Image(self.data)
        self.entry = Image(self.data, self.cache.entries[BUNDLE][1])
        self.fix = self.cache.fixups()
        self.text = [s for s in self.entry.segments if s['name'] == '__TEXT_EXEC'][0]

    def read(self, va, n):
        return self.cache.read(va, n)

    def cstrings(self, name):
        out = []
        for s in self.entry.segments:
            blob = self.data[s['fileoff']:s['fileoff'] + s['filesize']]
            i = blob.find(name.encode() + b'\0')
            while i >= 0:
                if i == 0 or blob[i - 1] == 0:
                    out.append(s['va'] + i)
                i = blob.find(name.encode() + b'\0', i + 1)
        return out

    def code(self):
        t = self.text
        return self.data[t['fileoff']:t['fileoff'] + t['filesize']], t['va']

    def metaclass(self, name):
        """The OSMetaClass constructor call naming NAME: (gMetaClass, superclass metaclass, instance size)."""
        targets = set(self.cstrings(name))
        blob, base = self.code()
        found = []
        # Track adrp/add/mov per register in straight-line windows.
        regs = {}
        for off in range(0, len(blob), 4):
            word, = struct.unpack_from('<I', blob, off)
            pc = base + off
            insns = list(md.disasm(blob[off:off + 4], pc))
            if not insns:
                regs = {}
                continue
            x = insns[0]
            m = x.mnemonic
            ops = x.operands
            if m == 'adrp':
                regs[ops[0].reg] = ops[1].imm & M
            elif m == 'add' and len(ops) == 3 and ops[2].type == ARM64_OP_IMM and ops[1].type == ARM64_OP_REG and isinstance(regs.get(ops[1].reg), int):
                regs[ops[0].reg] = (regs[ops[1].reg] + ops[2].imm) & M
            elif m in ('mov', 'movz') and len(ops) == 2 and ops[1].type == ARM64_OP_IMM:
                regs[ops[0].reg] = ops[1].imm
            elif m == 'ldr' and len(ops) == 2 and ops[1].type == ARM64_OP_MEM and isinstance(regs.get(ops[1].mem.base), int):
                regs[ops[0].reg] = ('load', regs[ops[1].mem.base] + ops[1].mem.disp)
            elif m == 'bl':
                r = {x.reg_name(k): v for k, v in regs.items()}
                if r.get('x1') in targets:
                    found.append((pc, r.get('x0'), r.get('x2'), r.get('w3', r.get('x3'))))
                regs = {}
            elif m in ('ret', 'b', 'br', 'blr', 'braa', 'blraa', 'retab', 'blraaz'):
                regs = {}
        return found

    def vtables_with(self, value):
        """Vtable address points whose getMetaClass entry returns VALUE: scan fixups to functions 'adrp x0; add x0; ret'."""
        getters = set()
        blob, base = self.code()
        for off in range(0, len(blob) - 12, 4):
            w = struct.unpack_from('<4I', blob, off)
            ins = list(md.disasm(blob[off:off + 16], base + off))
            if len(ins) < 3:
                continue
            seq = ins[0:3] if ins[0].mnemonic != 'pacibsp' and ins[0].mnemonic != 'bti' else ins[1:4]
            if len(seq) == 3 and seq[0].mnemonic == 'adrp' and seq[1].mnemonic == 'add' and seq[2].mnemonic in ('ret', 'retab'):
                if seq[0].operands[0].reg == seq[1].operands[0].reg and (seq[0].operands[1].imm + seq[1].operands[2].imm) & M == value:
                    getters.add(seq[0].address if ins[0] is seq[0] else ins[0].address)
        return getters, [site for site, f in self.fix.items() if f[0] in getters]

    def slots(self, vtable, count):
        out = []
        for i in range(count):
            f = self.fix.get(vtable + 8 * i)
            if f is None:
                out.append(None)
            else:
                out.append((f[0], f[3]))
        return out

    def slot_count(self, vtable, limit=600):
        n = 0
        while n < limit and (vtable + 8 * n) in self.fix and self.fix[vtable + 8 * n][1]:
            n += 1
        return n


if __name__ == '__main__':
    kc = Kc(sys.argv[1])
    for pc, meta, sup, size in kc.metaclass('IOMobileFramebufferLegacy'):
        print('metaclass ctor', hex(pc), 'gMetaClass', meta if not isinstance(meta, int) else hex(meta), 'super', sup if not isinstance(sup, int) else hex(sup), 'size', size if not isinstance(size, int) else hex(size))
