"""Find the 23E254 counterpart of a 24A446 code address by matching an instruction-shape window in the same bundle."""
import sys, os, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from legacy_extract import Kc, md
from kc_image import Image

M = (1 << 64) - 1


def bundle_of(kc, va):
    for name, (_, at) in kc.cache.entries.items():
        for s in Image(kc.data, at).segments:
            if s['name'].startswith('__TEXT_EXEC') and s['va'] <= va < s['va'] + s['filesize']:
                return name, s
    return None, None


def segment(kc, bundle):
    _, at = kc.cache.entries[bundle]
    return [s for s in Image(kc.data, at).segments if s['name'] == '__TEXT_EXEC'][0]


def shape(word):
    """Instruction class with immediates and PC-relative fields masked (registers kept)."""
    if word & 0x7c000000 == 0x14000000:      # b / bl
        return word & 0xfc000000
    if word & 0x9f000000 in (0x90000000, 0x10000000):   # adrp / adr
        return word & 0x9f00001f
    if word & 0xff000010 == 0x54000000:      # b.cond
        return word & 0xff00001f
    if word & 0x7e000000 == 0x34000000:      # cbz/cbnz
        return word & 0xff00001f
    if word & 0x3b000000 == 0x39000000:      # ldr/str unsigned imm: keep size, opc, regs, drop imm12
        return word & 0xffc003ff
    if word & 0x1f000000 == 0x11000000:      # add/sub imm
        return word & 0xffc003ff
    if word & 0x1f800000 == 0x12800000:      # movz/movn/movk
        return word & 0xff80001f
    return word


def words(kc, seg):
    blob = kc.data[seg['fileoff']:seg['fileoff'] + seg['filesize']]
    return [struct.unpack_from('<I', blob, i)[0] for i in range(0, len(blob) - 3, 4)]


def find(ka, kb, va, before=24, after=40):
    bundle, sa = bundle_of(ka, va)
    sb = segment(kb, bundle)
    wa, wb = words(ka, sa), words(kb, sb)
    i = (va - sa['va']) // 4
    pa = [shape(w) for w in wa[max(0, i - before):i + after]]
    k = i - max(0, i - before)
    sbw = [shape(w) for w in wb]
    best = []
    for j in range(0, len(sbw) - len(pa)):
        score = sum(1 for x, y in zip(pa, sbw[j:j + len(pa)]) if x == y)
        best.append((score, j))
    best.sort(reverse=True)
    top = best[:3]
    return bundle, [(sb['va'] + 4 * (j + k), s, len(pa)) for s, j in top]


if __name__ == '__main__':
    ka, kb = Kc('kc-ipad24A446'), Kc('kc-23E254')
    for arg in sys.argv[1:]:
        va = int(arg, 16)
        bundle, top = find(ka, kb, va)
        wa = ka.read(va, 12).hex()
        print(hex(va), bundle, wa, [(hex(a), s, n, kb.read(a, 12).hex()) for a, s, n in top])
