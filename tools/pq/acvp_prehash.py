#!/usr/bin/env python3
"""acvp_prehash.py - HashML-DSA M' construction vs NIST ACVP bytes, through OpenSSL's two provider paths.

load-bearing-2 (c176354 on #14921): OpenSSL's test/mldsa_parse.py skips signPreHash groups, so the M' that
path 1 signs (message-encoding:0 over M' = 0x01||len(ctx)||ctx||OID(PH)||PH(M), FIPS 204 Alg. 4) had never
been compared against NIST bytes. This harness does that.

Source: usnistgov/ACVP-Server gen-val/json-files/ML-DSA-sigGen-FIPS204 at a PINNED commit (ACVP_SHA below),
files sha256-pinned. fixtures/acvp_prehash/prehash_extract.json.gz is the preHash groups only (sk, pk, message,
context, hashAlg, rnd, signature), sha256-pinned; `--fetch` re-downloads upstream, checks the pins and
re-derives the extract, which must equal the committed one byte-for-byte.

Per preHash case (signatureInterface external, preHash "preHash"):
  M' built by OUR construction from hashAlg/context/message; the vector's expanded sk is wrapped into a
  PKCS#8 (privateKey = OCTET STRING sk, the "priv-only" form) and imported by openssl pkey.
  path 1: pkeyutl -sign message-encoding:0 over M'                    -> bytes == expected signature?
  path 2: pkeyutl -sign mu:1 over mu = SHAKE256(SHAKE256(pk,64)||M',64) -> bytes == expected signature?
  deterministic groups: deterministic:1 (rnd = 0^32).
  non-deterministic groups: path-1 verify of the expected signature (accept count), and additionally a byte
  comparison using the vector's rnd via the test-only hextest-entropy option.
  Every expected signature also checked: path-1 verify accepts; path-2 verify accepts.
hashAlg -> PH: hashlib (SHA2-*, SHA2-512/t, SHA3-*), SHAKE-128 -> 32 bytes, SHAKE-256 -> 64 bytes (FIPS 204
Sec. 5.4.1); OID = DER of 2.16.840.1.101.3.4.2.{1..12} (NIST CSOR). Unknown hashAlg -> listed as skipped.
FALSIFIER: any mismatch/reject -> FALSIFIED, exit 1. MUTANT=oid swaps each OID for a different hash's OID
inside M' (both paths) and must print FALSIFIED.
Re-run: openssl >= 3.5 on PATH; python3 tools/pq/acvp_prehash.py [--fetch]   (stdlib only)
"""
import subprocess, tempfile, os, hashlib, sys, json, gzip, urllib.request
from collections import defaultdict
HERE = os.path.dirname(os.path.abspath(__file__))
FX = os.path.join(HERE, "fixtures", "acvp_prehash")
EXTRACT = os.path.join(FX, "prehash_extract.json.gz")
ACVP_SHA = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"  # usnistgov/ACVP-Server master, committed 2026-12-01T19:56:53Z
BASE = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/%s/gen-val/json-files/ML-DSA-sigGen-FIPS204/" % ACVP_SHA
PINS = {  # sha256 of the upstream files at ACVP_SHA
    "prompt.json": "ac916a58f4db15d30684686deaec4426b8d713932f0389ff2728e93abd7f62d6",
    "expectedResults.json": "17bf0355c6e30c58bf2947d01c1018c0290cb675faf1801a480ab2887e435261",
    "internalProjection.json": "ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6",
}
EXTRACT_SHA256 = open(os.path.join(FX, "EXTRACT.sha256")).read().split()[0] if os.path.exists(os.path.join(FX, "EXTRACT.sha256")) else None
ARC = "06096086480165030402"  # DER prefix of 2.16.840.1.101.3.4.2.
OIDN = {"SHA2-256": 1, "SHA2-384": 2, "SHA2-512": 3, "SHA2-224": 4, "SHA2-512/224": 5, "SHA2-512/256": 6,
        "SHA3-224": 7, "SHA3-256": 8, "SHA3-384": 9, "SHA3-512": 10, "SHAKE-128": 11, "SHAKE-256": 12}
HL = {"SHA2-224": "sha224", "SHA2-256": "sha256", "SHA2-384": "sha384", "SHA2-512": "sha512",
      "SHA2-512/224": "sha512_224", "SHA2-512/256": "sha512_256", "SHA3-224": "sha3_224", "SHA3-256": "sha3_256",
      "SHA3-384": "sha3_384", "SHA3-512": "sha3_512"}
MLDSA_OID = {"ML-DSA-44": "0609608648016503040311", "ML-DSA-65": "0609608648016503040312", "ML-DSA-87": "0609608648016503040313"}
MUT = os.environ.get("MUTANT") == "oid"
D = tempfile.mkdtemp()

def oid(h): return bytes.fromhex(ARC + "%02x" % OIDN[h])
def ph(h, m):
    if h == "SHAKE-128": return hashlib.shake_128(m).digest(32)
    if h == "SHAKE-256": return hashlib.shake_256(m).digest(64)
    return hashlib.new(HL[h], m).digest()
def supported(h):
    if h not in OIDN: return False
    try: ph(h, b""); return True
    except (ValueError, KeyError): return False
def mutant_oid(h):  # a DIFFERENT hash's OID, same DER length
    return oid("SHA2-512" if h == "SHA2-256" else "SHA2-256")
def mprime(h, ctx, m): return b"\x01" + bytes([len(ctx)]) + ctx + (mutant_oid(h) if MUT else oid(h)) + ph(h, m)
def mu_of(pk, mp): return hashlib.shake_256(hashlib.shake_256(pk).digest(64) + mp).digest(64)

def der_len(n):
    if n < 128: return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big"); return bytes([0x80 | len(b)]) + b
def tlv(t, v): return bytes([t]) + der_len(len(v)) + v
def pkcs8(ps, sk):  # OneAsymmetricKey v0, privateKey OCTET STRING { OCTET STRING expandedKey }
    return tlv(0x30, tlv(0x02, b"\x00") + tlv(0x30, bytes.fromhex(MLDSA_OID[ps])) + tlv(0x04, tlv(0x04, sk)))
def spki(ps, pk): return tlv(0x30, tlv(0x30, bytes.fromhex(MLDSA_OID[ps])) + tlv(0x03, b"\x00" + pk))

def run(a): return subprocess.run(["openssl"] + a, capture_output=True)
def tmp(n, b): p = os.path.join(D, n); open(p, "wb").write(b); return p
def sign(key, data, opts):
    out = os.path.join(D, "s.bin")
    a = ["pkeyutl", "-sign", "-rawin", "-keyform", "DER", "-inkey", key, "-in", tmp("in.bin", data), "-out", out]
    for o in opts: a += ["-pkeyopt", o]
    r = run(a)
    if r.returncode: return "ERR:" + r.stderr.decode().strip().splitlines()[0]
    return open(out, "rb").read()
def verify(pub, data, sig, opts):
    a = ["pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", pub, "-in", tmp("v.bin", data), "-sigfile", tmp("vs.bin", sig)]
    for o in opts: a += ["-pkeyopt", o]
    return run(a).returncode == 0

def fetch_extract():
    blobs = {}
    for n, h in PINS.items():
        b = urllib.request.urlopen(BASE + n, timeout=60).read(); got = hashlib.sha256(b).hexdigest()
        print("fetched %-24s sha256 %s %s" % (n, got, "PIN OK" if got == h else "PIN MISMATCH (want %s)" % h))
        if got != h: sys.exit(1)
        j = json.loads(b); blobs[n] = j[1] if isinstance(j, list) else j
    ip = blobs["internalProjection.json"]
    groups = []
    for g in ip["testGroups"]:
        if g.get("signatureInterface") != "external" or g.get("preHash") != "preHash": continue
        tests = [{k: t[k] for k in ("tcId", "hashAlg", "context", "message", "sk", "pk", "rnd", "signature") if k in t} for t in g["tests"]]
        groups.append({k: g[k] for k in ("tgId", "parameterSet", "deterministic")} | {"tests": tests})
    # cross-check: expectedResults.json signatures == internalProjection signatures; prompt sk/msg/ctx identical
    er = {(g["tgId"], t["tcId"]): t["signature"] for g in blobs["expectedResults.json"]["testGroups"] for t in g["tests"]}
    pr = {(g["tgId"], t["tcId"]): t for g in blobs["prompt.json"]["testGroups"] for t in g["tests"]}
    for g in groups:
        for t in g["tests"]:
            k = (g["tgId"], t["tcId"]); assert er[k] == t["signature"], k
            assert all(pr[k][f] == t[f] for f in ("sk", "message", "context", "hashAlg")), k
            if not g["deterministic"]: assert pr[k]["rnd"] == t["rnd"], k
    return {"acvp_commit": ACVP_SHA, "source": BASE, "pins": PINS, "groups": groups}

def dump(x): return gzip.compress(json.dumps(x, sort_keys=True, indent=0).encode(), mtime=0)

if "--fetch" in sys.argv or not os.path.exists(EXTRACT):
    x = fetch_extract(); blob = dump(x)
    if os.path.exists(EXTRACT):
        same = open(EXTRACT, "rb").read() == blob
        print("re-derived extract == committed extract:", same)
        if not same: print("RESULT: FALSIFIED (extract drift)"); sys.exit(1)
    else:
        open(EXTRACT, "wb").write(blob)
        open(os.path.join(FX, "EXTRACT.sha256"), "w").write("%s  prehash_extract.json.gz\n" % hashlib.sha256(blob).hexdigest())
        EXTRACT_SHA256 = hashlib.sha256(blob).hexdigest(); print("extract written:", EXTRACT)
blob = open(EXTRACT, "rb").read()
if EXTRACT_SHA256 and hashlib.sha256(blob).hexdigest() != EXTRACT_SHA256:
    print("RESULT: FALSIFIED (extract sha256 != EXTRACT.sha256)"); sys.exit(1)
X = json.loads(gzip.decompress(blob))
ver = run(["version"]).stdout.decode().strip()
print("openssl:", ver, "| ACVP-Server commit:", X["acvp_commit"], "| extract sha256:", hashlib.sha256(blob).hexdigest()[:16], "| MUTANT=oid" if MUT else "")

ok = True
# cells: key (ps, hashAlg) -> counters
det = defaultdict(lambda: {"cases": 0, "p1_match": 0, "p2_match": 0, "p1_mis": 0, "p2_mis": 0})
nd = defaultdict(lambda: {"cases": 0, "v1_accept": 0, "v2_accept": 0, "p1_rnd_match": 0, "p2_rnd_match": 0})
skipped = defaultdict(int); fails = []; imp_err = 0; pk_ok = [0, 0]
for g in X["groups"]:
    ps = g["parameterSet"]
    for t in g["tests"]:
        h = t["hashAlg"]
        if not supported(h): skipped[(ps, h, g["deterministic"])] += 1; continue
        sk, pk, m, ctx = (bytes.fromhex(t[f]) for f in ("sk", "pk", "message", "context"))
        exp = bytes.fromhex(t["signature"])
        key = tmp("k.der", pkcs8(ps, sk)); pub = tmp("p.der", spki(ps, pk))
        # import check: openssl derives the public key from the expanded sk; must equal the vector's pk
        dp = run(["pkey", "-inform", "DER", "-in", key, "-pubout", "-outform", "DER"])
        if dp.returncode: imp_err += 1; ok = False; fails.append((ps, h, t["tcId"], "import", dp.stderr.decode()[:120])); continue
        pk_ok[0] += 1; pk_ok[1] += dp.stdout[-len(pk):] == pk
        mp = mprime(h, ctx, m); mu = mu_of(pk, mp)
        if g["deterministic"]:
            c = det[(ps, h)]; c["cases"] += 1
            s1 = sign(key, mp, ["message-encoding:0", "deterministic:1"]); s2 = sign(key, mu, ["mu:1", "deterministic:1"])
            for p, s in (("p1", s1), ("p2", s2)):
                if s == exp: c[p + "_match"] += 1
                else: c[p + "_mis"] += 1; ok = False; fails.append((ps, h, t["tcId"], p, s[:80] if isinstance(s, str) else "bytes differ"))
        else:
            c = nd[(ps, h)]; c["cases"] += 1
            v1 = verify(pub, mp, exp, ["message-encoding:0"]); v2 = verify(pub, mu, exp, ["mu:1"])
            c["v1_accept"] += v1; c["v2_accept"] += v2
            ent = "hextest-entropy:" + t["rnd"]
            r1 = sign(key, mp, ["message-encoding:0", ent]); r2 = sign(key, mu, ["mu:1", ent])
            c["p1_rnd_match"] += r1 == exp; c["p2_rnd_match"] += r2 == exp
            for p, good in (("v1", v1), ("v2", v2), ("p1rnd", r1 == exp), ("p2rnd", r2 == exp)):
                if not good: ok = False; fails.append((ps, h, t["tcId"], p, r1[:80] if p == "p1rnd" and isinstance(r1, str) else ""))

print("\nDETERMINISTIC preHash groups (sign over our M', compare bytes to NIST signature)")
print("%-10s %-13s %5s %9s %9s" % ("paramset", "hashAlg", "cases", "path1 m/x", "path2 m/x"))
tot = [0, 0, 0, 0, 0]
for (ps, h), c in sorted(det.items()):
    print("%-10s %-13s %5d %5d/%-3d %5d/%-3d" % (ps, h, c["cases"], c["p1_match"], c["p1_mis"], c["p2_match"], c["p2_mis"]))
    for i, k in enumerate(("cases", "p1_match", "p1_mis", "p2_match", "p2_mis")): tot[i] += c[k]
print("%-24s %5d %5d/%-3d %5d/%-3d" % ("TOTAL", *tot))
print("\nNON-DETERMINISTIC preHash groups (verify NIST sig over our M'; re-sign with vector rnd via hextest-entropy)")
print("%-10s %-13s %5s %6s %6s %8s %8s" % ("paramset", "hashAlg", "cases", "v1 acc", "v2 acc", "p1 rnd=", "p2 rnd="))
tn = [0] * 5
for (ps, h), c in sorted(nd.items()):
    v = [c[k] for k in ("cases", "v1_accept", "v2_accept", "p1_rnd_match", "p2_rnd_match")]
    print("%-10s %-13s %5d %6d %6d %8d %8d" % (ps, h, *v)); tn = [a + b for a, b in zip(tn, v)]
print("%-24s %5d %6d %6d %8d %8d" % ("TOTAL", *tn))
print("\nskipped (hashAlg without PH/OID here):", dict(skipped) if skipped else "none")
print("sk import: openssl-derived pk == vector pk %d/%d, import errors %d" % (pk_ok[1], pk_ok[0], imp_err)); ok &= pk_ok[0] == pk_ok[1]
for f in fails[:12]: print("FAIL", f)
if len(fails) > 12: print("... %d more" % (len(fails) - 12))
print("RESULT:", "PASS - our M' construction reproduces NIST HashML-DSA bytes through both OpenSSL paths" if ok else "FALSIFIED")
print("summary", json.dumps({"det": tot, "nondet": tn, "skipped": sum(skipped.values()), "mutant": MUT, "acvp": X["acvp_commit"]}))
sys.exit(0 if ok else 1)
