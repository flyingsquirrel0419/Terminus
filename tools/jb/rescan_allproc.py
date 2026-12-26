import struct, sys
from collections import Counter
f = open("resources/kernelcache.iphone16,1-24B119","rb").read()
inner = 0x8000
LC_SEGMENT_64 = 0x19
segs = []
off = 32
ncmds = struct.unpack_from("<I", f, inner+16)[0]
for _ in range(ncmds):
    cmd, sz = struct.unpack_from("<II", f, inner+off)
    if cmd == LC_SEGMENT_64:
        name = f[inner+off+8:inner+off+24].split(b"\x00")[0].decode()
        vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", f, inner+off+24)
        nsl = struct.unpack_from("<I", f, inner+off+64)[0]
        p = inner+off+72
        for si in range(nsl):
            sname = f[p:p+16].split(b"\x00")[0].decode()
            saddr, ssize = struct.unpack_from("<QQ", f, p+32)
            soffset = struct.unpack_from("<I", f, p+48)[0]
            sflags = struct.unpack_from("<I", f, p+64)[0]
            is_zero = bool(sflags & 1) or name == "__BOOTDATA"
            segs.append((name, sname, saddr, ssize, soffset, is_zero))
            p += 80
    off += sz
zero_ranges = [(sa, ss) for (sg, sn, sa, ss, so, iz) in segs if iz]
def is_zero_va(va):
    return any(za <= va < za+zs for za, zs in zero_ranges)
def content(va, n):
    for (sg, sn, saddr, ssize, soffset, is_zero) in segs:
        if saddr <= va < saddr+ssize:
            if is_zero: return b"\x00" * n
            fo = inner + soffset + (va - saddr)
            return f[fo:fo+n]
    return None
execs = [(saddr, ssize, soffset) for (sg, sn, saddr, ssize, soffset, iz) in segs if sg in ("__TEXT","__TEXT_EXEC")]
counts = Counter()
pairs = {}
for va, size, fo in execs:
    data = f[inner+fo:inner+fo+size]
    n = len(data) // 4
    for i in range(n-1):
        w1 = struct.unpack_from("<I", data, 4*i)[0]
        w2 = struct.unpack_from("<I", data, 4*i+4)[0]
        if (w1 >> 24) != 0x90: continue
        if (w2 >> 24) != 0x91: continue
        rd = w1 & 31
        rn = w2 & 31
        if rd != rn: continue
        if ((w2 >> 22) & 3) != 0: continue
        immhi = ((w1 >> 5) & 0x7FFFF) << 2
        immlo = (w1 >> 29) & 3
        adrp_imm = (immhi | immlo) << 12
        if adrp_imm >= (1 << 33): adrp_imm -= (1 << 34)
        page = ((va + 4*i) & ~0xFFF) + adrp_imm
        imm12 = (w2 >> 10) & 0xFFF
        addr = page + imm12
        counts[addr] += 1
        pairs.setdefault(addr, []).append(va + 4*i)
def seg_of(va):
    for (sg, sn, saddr, ssize, soffset, iz) in segs:
        if saddr <= va < saddr+ssize: return sg + "," + sn
    return "?"
print("== zero-content candidates reachable from code, 8<=refs<=100 ==")
for addr, n in counts.most_common(8000):
    if 8 <= n <= 100 and is_zero_va(addr):
        c = content(addr, 16)
        if c == b"\x00"*16:
            print(f"  {addr:#x} refs={n} seg={seg_of(addr)} next16={content(addr+0x10,16).hex()}")
print("== top 30 refs regardless of content ==")
for addr, n in counts.most_common(30):
    c = content(addr, 16)
    z16 = (c == b"\x00"*16) if c is not None else None
    print(f"  {addr:#x} refs={n} seg={seg_of(addr)} zero16={z16}")
print("done")
