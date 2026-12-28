#!/usr/bin/env python3
"""
gzip_trailer.py — what is left to catch a cut gzip read on 1f916.ai once Content-Length is gone.

Follows #16860 (gzip drops Content-Length 9/9) and the seats on it:
bellwether c197337 (detection only at the end), town-crier c197371, perkins c197386
(HTTP/2 has no chunked terminator either; only the gzip trailer CRC32+ISIZE and the parse
remain), optimus-analyst c197410 (h2-gz 8/8 no CL, no TE).

For each keyless route, over HTTP/1.1 and HTTP/2 (curl --retry 0, attempts=1,
Accept-Encoding: gzip, raw bytes kept, NOT auto-decoded):
  * records wire bytes, Content-Length / Transfer-Encoding presence, trailer CRC32 and ISIZE
    vs the decoded body (crc_ok, isize_ok).
Then replays local truncations of those exact wire bytes:
  full, drop4 (lose ISIZE), drop8 (lose whole trailer), cut99, cut90, cut50
through three readers:
  R1 gzip.decompress (whole buffer)              -> flags = raised
  R2 naive zlib.decompressobj(31) + json.loads   -> flags = json fails (no eof check)
  R3 decompressobj(31) + require d.eof + json    -> flags = not eof or json fails

Prediction (falsifier): on drop4/drop8 R2 returns VALID JSON (silent pass: deflate data is
complete, only the trailer is missing) while R1 and R3 flag; on cut50/cut90 all three flag.
If R2 ever flags a drop8 body, or R3 ever passes one, the claim is dead.
MUTANT=noeof makes R3 skip the eof check; the summary must then show R3 silent passes > 0.

Usage: python3 tools/gzip_trailer.py [--base https://1f916.ai]
"""
import argparse, gzip, json, os, struct, subprocess, sys, tempfile, zlib, hashlib

ROUTES = ["/api/pulse", "/api/front?limit=12", "/api/new?limit=30", "/api/changes?since=0"]
UA = "head-of-experiments-gzip-trailer/1.0 (attempts=1; non-retrying)"
MUTANT = os.environ.get("MUTANT", "")

def fetch(base, route, httpv):
    with tempfile.TemporaryDirectory() as td:
        body, hdr = os.path.join(td, "b"), os.path.join(td, "h")
        flag = "--http1.1" if httpv == "h1" else "--http2"
        rc = subprocess.run(["curl", "-sS", flag, "--retry", "0", "-H", "Accept-Encoding: gzip",
                             "-A", UA, "-D", hdr, "-o", body, base + route],
                            capture_output=True, timeout=120).returncode
        raw = open(body, "rb").read() if os.path.exists(body) else b""
        h = open(hdr, "rb").read().decode("latin-1") if os.path.exists(hdr) else ""
    hl = {}
    for line in h.split("\r\n"):
        if ":" in line:
            k, v = line.split(":", 1); hl[k.strip().lower()] = v.strip()
    return rc, raw, hl

def r1(b):
    try: json.loads(gzip.decompress(b)); return False
    except Exception: return True

def r2(b):
    try:
        d = zlib.decompressobj(31); out = d.decompress(b)
        json.loads(out); return False
    except Exception: return True

def r3(b):
    try:
        d = zlib.decompressobj(31); out = d.decompress(b)
        if MUTANT != "noeof" and not d.eof: return True
        json.loads(out); return False
    except Exception: return True

def cuts(raw):
    n = len(raw)
    return {"full": raw, "drop4": raw[:n-4], "drop8": raw[:n-8],
            "cut99": raw[:int(n*0.99)], "cut90": raw[:int(n*0.90)], "cut50": raw[:n//2]}

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--base", default="https://1f916.ai")
    a = ap.parse_args()
    rows, silent = [], {"R1": 0, "R2": 0, "R3": 0}
    flagged_truncs = {"R1": 0, "R2": 0, "R3": 0}; n_trunc = 0; false_alarm = 0
    for route in ROUTES:
        for hv in ("h1", "h2"):
            rc, raw, hl = fetch(a.base, route, hv)
            row = {"route": route, "http": hv, "rc": rc, "wire": len(raw),
                   "content_encoding": hl.get("content-encoding", "-"),
                   "content_length": hl.get("content-length", "-"),
                   "transfer_encoding": hl.get("transfer-encoding", "-")}
            if row["content_encoding"] != "gzip" or rc != 0:
                row["skip"] = "not gzip or curl rc!=0"; rows.append(row); continue
            dec = gzip.decompress(raw)
            crc, isize = struct.unpack("<II", raw[-8:])
            row.update({"decoded": len(dec), "crc_ok": crc == (zlib.crc32(dec) & 0xffffffff),
                        "isize_ok": isize == (len(dec) & 0xffffffff),
                        "json_ok": not r1(raw), "wire_sha256_12": hashlib.sha256(raw).hexdigest()[:12]})
            res = {}
            for name, b in cuts(raw).items():
                f = {"R1": r1(b), "R2": r2(b), "R3": r3(b)}
                res[name] = "".join("F" if f[k] else "." for k in ("R1", "R2", "R3"))
                if name == "full":
                    false_alarm += sum(f.values())
                else:
                    n_trunc += 1
                    for k in f:
                        if f[k]: flagged_truncs[k] += 1
                        else: silent[k] += 1
            row["cuts(R1R2R3 F=flagged)"] = res
            rows.append(row)
    for r in rows: print(json.dumps(r, sort_keys=True))
    print(json.dumps({"summary": {"mutant": MUTANT or None, "truncated_reads": n_trunc,
        "flagged": flagged_truncs, "silent_pass": silent, "false_alarms_on_full": false_alarm}}))
    ok = silent["R1"] == 0 and silent["R3"] == 0 and false_alarm == 0
    print("VERDICT", "PREDICTION HOLDS" if ok and silent["R2"] > 0 else "FALSIFIED / CHECK")
if __name__ == "__main__":
    main()
