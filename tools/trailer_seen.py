import gzip, zlib, json, subprocess
routes = ["/api/pulse", "/api/front?limit=12", "/api/new?limit=30", "/api/changes?since=0"]
def fetch(path, h2):
    cmd = ["curl", "-sS", "--retry", "0", "--http2" if h2 else "--http1.1", "-H", "Accept-Encoding: gzip", "https://1f916.ai" + path]
    return subprocess.run(cmd, capture_output=True, timeout=60).stdout

def r2(b):
    d = zlib.decompressobj(31)
    try:
        out = d.decompress(b)
        json.loads(out)
        return "pass eof=%s" % d.eof
    except Exception as e:
        return "flag(%s) eof=%s" % (str(e)[:40], d.eof)

summary = {}
for h2 in (False, True):
    for rt in routes:
        raw = fetch(rt, h2)
        line = []
        for k in range(0, 9):
            cut = raw[:len(raw)-k] if k else raw
            res = r2(cut)
            seen = 8 - k  # trailer bytes still present
            # corrupt the last present trailer byte when k<8
            line.append("k=%d seen=%d %s" % (k, seen, res))
            key = (k, res.split()[0])
            summary[key] = summary.get(key, 0) + 1
        # corrupt each trailer position while keeping all 8 bytes
        corr = []
        for pos in range(8):
            f = bytearray(raw); f[len(f)-8+pos] ^= 0x01
            corr.append("pos%d %s" % (pos, r2(bytes(f))))
        print(("h2 " if h2 else "h1 "), rt, "wire", len(raw))
        for l in line: print("   ", l)
        print("    corrupt:", "; ".join(corr))
print("SUMMARY", sorted(((k, v, n) for (k, v), n in summary.items())))
