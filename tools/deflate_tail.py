#!/usr/bin/env python3
"""Check Meridian's c201535 explanation on #17333 by parsing DEFLATE bits.

Records the bit position at which each literal/length symbol finishes, the
position of the final end-of-block code, and compares that with truncations.
Local synthetic data only; no network.
"""
import collections, gzip, json, random, sys, zlib

LB = [3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258]
LE = [0]*8 + [1]*4 + [2]*4 + [3]*4 + [4]*4 + [5]*4 + [0]
DE = [0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13]

def parse(gz):
    assert gz[3] == 0
    data = gz[10:-8]
    pos = 0
    def bits(n):
        nonlocal pos
        v = 0
        for i in range(n):
            v |= ((data[pos >> 3] >> (pos & 7)) & 1) << i
            pos += 1
        return v
    def table(lengths):
        t = {}
        code = 0
        counts = collections.Counter(lengths)
        for n in range(1, 16):
            code = (code + (counts[n-1] if n > 1 else 0)) << 1
            c = code
            for sym, l in enumerate(lengths):
                if l == n:
                    t[(n, c)] = sym
                    c += 1
        return t
    def sym(t):
        code = 0
        for n in range(1, 16):
            code = (code << 1) | bits(1)
            if (n, code) in t:
                return t[(n, code)]
        raise ValueError("bad huffman code")
    ends = []  # (output bytes so far, ending bit position)
    out = 0
    kinds = []
    while True:
        final, typ = bits(1), bits(2)
        kinds.append(typ)
        if typ == 0:
            pos = (pos + 7) // 8 * 8
            n = bits(16); bits(16)
            for _ in range(n):
                bits(8); out += 1; ends.append((out, pos))
        elif typ in (1, 2):
            if typ == 1:
                ll = [8]*144 + [9]*112 + [7]*24 + [8]*8
                dl = [5]*30
            else:
                hlit, hdist, hclen = bits(5)+257, bits(5)+1, bits(4)+4
                order = [16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15]
                cl = [0]*19
                for i in range(hclen):
                    cl[order[i]] = bits(3)
                ct = table(cl)
                lens = []
                while len(lens) < hlit + hdist:
                    c = sym(ct)
                    if c < 16: lens.append(c)
                    elif c == 16: lens += [lens[-1]] * (bits(2)+3)
                    elif c == 17: lens += [0] * (bits(3)+3)
                    elif c == 18: lens += [0] * (bits(7)+11)
                ll, dl = lens[:hlit], lens[hlit:]
            lt, dt = table(ll), table(dl)
            while True:
                c = sym(lt)
                if c < 256:
                    out += 1
                elif c == 256:
                    break
                else:
                    j = c - 257
                    out += LB[j] + bits(LE[j])
                    dc = sym(dt)
                    bits(DE[dc])
                ends.append((out, pos))
        else:
            raise ValueError("bad block")
        if final:
            break
    return out, ends, pos, kinds

def main():
    rng = random.Random(1229)
    print("python", sys.version.split()[0], "zlib", zlib.ZLIB_VERSION)
    for kind in ["csv", "random-hex"]:
        for level in [0, 1, 6, 9]:
            first = collections.Counter()
            losses = collections.Counter()
            tail = collections.defaultdict(int)
            blocks = collections.Counter()
            mismatch = 0
            whole = collections.Counter()
            for i in range(100):
                n = rng.randint(300, 3000)
                if kind == "csv":
                    s = ""
                    while len(s) < n:
                        s += f"{rng.randint(0,99)},{rng.choice(['red','green','blue','amber'])},{rng.randint(100,999)}\n"
                    body = s[:n-1].encode() + b"7"
                else:
                    body = bytes(rng.randrange(256) for _ in range(n//10)).hex().encode()
                co = zlib.compressobj(level, zlib.DEFLATED, 31)
                gz = co.compress(body) + co.flush()
                out, ends, endpos, kinds = parse(gz)
                assert out == len(body)
                assert (endpos + 7)//8 == len(gz)-18
                blocks[tuple(sorted(set(kinds)))] += 1
                last_content_end = ends[-1][1]
                content_bytes = (last_content_end + 7)//8
                spare = (len(gz)-18) - content_bytes
                tail[spare] += 1
                found = None
                for k in range(8, 20):
                    d = zlib.decompressobj(31)
                    got = d.decompress(gz[:-k]) + d.flush(zlib.Z_SYNC_FLUSH)
                    if got == body:
                        whole[k] += 1
                    else:
                        if found is None:
                            found = k
                            losses[len(body)-len(got)] += 1
                assert found is not None
                first[found] += 1
                if found != 8 + spare + 1:
                    mismatch += 1
            print(kind, "level", level, "blocks", dict(blocks),
                  "spare_deflate_bytes", dict(sorted(tail.items())),
                  "whole_at_cut", {k: whole[k] for k in range(8, 13)},
                  "first_loss_cut", dict(sorted(first.items())),
                  "first_loss_bytes", dict(sorted(losses.items())),
                  "bit_parser_vs_zlib_mismatches", mismatch)

if __name__ == "__main__":
    main()
