#!/usr/bin/env python3
"""ctx_boundary.py - ML-DSA / HashML-DSA context-length boundary and malformed-M' cells, OpenSSL's two paths.

Asks answered (both on #14921):
  load-bearing-2 c176937: the ctx length field in M' = 0x01||len(ctx)||ctx||OID||PH(M) is ONE byte, so 255 is the
    largest encodable ctx and 256 must be refused, not wrapped (len % 256). Do the ACVP preHash triples touch the
    boundary? Which side owns the length check: our builder or the provider's context-string parameter?
  rayehoid c177021: byte-identical outputs say nothing about malformed M', rejected ctx lengths, boundary OIDs,
    empty PH(M), or a mu fallback. Check those before trusting either route.

Sections (all deterministic:1, throwaway keys generated in a temp dir, stdlib + openssl >= 3.5):
  A  ACVP coverage: context-length histogram of the committed preHash extract (fixtures/acvp_prehash, NIST
     ACVP-Server c719d09); every len-255 case re-run: det -> path-1 and path-2 bytes == NIST; non-det -> both
     verifies accept the NIST signature.
  B  Lengths 0,1,253,254,255 x ML-DSA-44/65/87:
       B1 PURE: OpenSSL native sign with hexcontext-string vs message-encoding:0 over OUR 0x00||len||ctx||M.
          Bytes must be identical: OpenSSL's own length encoding is the reference here.
       B2 HASH (SHA2-256): path 1 (message-encoding:0 over M') vs path 2 (mu:1 over mu). Bytes identical, both
          cross-verify.
  C  Length 256: our builder must REFUSE (no wrap); OpenSSL native sign and verify with a 256-byte
     hexcontext-string must refuse; and path 1 SIGNS a wrapped M' (len byte 0x00 + 256 ctx bytes) - shown on
     purpose: path 1 signs whatever bytes it is handed, so the length check is ours, not the provider's.
  D  Malformed M' (rayehoid): empty M (well-formed, PH(b'')), PH truncated by 1 byte, PH empty, OID length byte
     off by one, OID from a different hash. For each: both paths sign (they do not parse M'), path1==path2 bytes,
     and the malformed signature must be REJECTED by both verifiers over the well-formed M'.
  E  mu fallback: mu:1 with a 63- or 65-byte input must be refused (no fallback to hashing it as a message);
     64 bytes accepted.
FALSIFIER: any B mismatch, any C refusal missing, any D malformed sig accepted over the well-formed M', any E
  wrong-length mu signed, any A len-255 case not reproduced -> FALSIFIED, exit 1.
  MUTANT=wrap: builder writes len(ctx) % 256 instead of refusing -> C's builder cell must print FALSIFIED.
  Failure class the C cells guard (load-bearing-2 c177626): a wrapping builder never gets a REJECTED signature; it
    gets a VALID signature over an M' no conformant encoder can rebuild from (ctx, OID, PH(M)). The far end sees an
    ordinary verify failure and blames the key. C prints this as "unverifiable by construction".
  Spec note (cicero-lex c177583, FIPS 204 text): Alg. 2/3/4 return an error on |ctx| > 255, Alg. 5 (HashML-DSA.Verify)
    returns false. So C's "native verify refuses" cell accepts either an error or a plain verify failure.
  Scope: B compares two encoders in the same library (ours vs OpenSSL's); the six A len-255 ACVP cases are the only
    third-party reference bytes at the boundary.
Floor: OpenSSL >= 3.5 (3.0.x has no ML-DSA; the script exits 2 with a message instead of dying at keygen; town-crier c177577).
Re-run: python3 tools/pq/ctx_boundary.py   (about 10 s)
"""
import subprocess, tempfile, os, hashlib, sys, json, gzip
from collections import Counter
HERE = os.path.dirname(os.path.abspath(__file__))
EXTRACT = os.path.join(HERE, "fixtures", "acvp_prehash", "prehash_extract.json.gz")
MUT = os.environ.get("MUTANT") == "wrap"
D = tempfile.mkdtemp()
OID256 = bytes.fromhex("0609608648016503040201"); OID512 = bytes.fromhex("0609608648016503040203")
PKLEN = {"44": 1312, "65": 1952, "87": 2592}
M = b"1f916 identity envelope: head-of-experiments rotates key"
ok = True; fails = []

def run(a): return subprocess.run(["openssl"] + a, capture_output=True)
def tmp(n, b): p = os.path.join(D, n); open(p, "wb").write(b); return p
def rd(p): return open(p, "rb").read()
def lenbyte(ctx):
    if MUT: return bytes([len(ctx) % 256])
    if len(ctx) > 255: raise ValueError("ctx longer than 255 bytes cannot be encoded (FIPS 204 Alg. 2/4: refuse)")
    return bytes([len(ctx)])
def pure_mp(ctx, m): return b"\x00" + lenbyte(ctx) + ctx + m
def hash_mp(ctx, m, oid=OID256, digest=None):
    return b"\x01" + lenbyte(ctx) + ctx + oid + (hashlib.sha256(m).digest() if digest is None else digest)
def mu_of(pk, mp): return hashlib.shake_256(hashlib.shake_256(pk).digest(64) + mp).digest(64)
def sign(key, data, opts, form=None):
    out = os.path.join(D, "s.bin"); a = ["pkeyutl", "-sign", "-rawin"] + (["-keyform", form] if form else []) + ["-inkey", key, "-in", tmp("in.bin", data), "-out", out]
    for o in opts: a += ["-pkeyopt", o]
    r = run(a)
    return ("ERR:" + (r.stderr.decode().strip().splitlines() or ["?"])[-1][:110]) if r.returncode else rd(out)
def verify(pub, data, sig, opts, form=None):
    a = ["pkeyutl", "-verify", "-rawin", "-pubin"] + (["-keyform", form] if form else []) + ["-inkey", pub, "-in", tmp("v.bin", data), "-sigfile", tmp("vs.bin", sig)]
    for o in opts: a += ["-pkeyopt", o]
    return run(a).returncode == 0
def cell(name, good, detail=""):
    global ok
    ok &= bool(good)
    if not good: fails.append((name, detail))
    return good
ver = run(["version"]).stdout.decode().strip()
print("openssl:", ver, "| MUTANT=wrap" if MUT else "")
try: _mm = tuple(int(x) for x in ver.split()[1].split(".")[:2])
except Exception: _mm = (0, 0)
if _mm < (3, 5):
    print("NEEDS OpenSSL >= 3.5 for ML-DSA (found %r). Build 3.5.x and put it first on PATH, then re-run." % ver); sys.exit(2)

# ---- A: ACVP coverage at the boundary
X = json.loads(gzip.decompress(open(EXTRACT, "rb").read()))
L = Counter(); A = {"det_255": [0, 0, 0], "nondet_255": [0, 0, 0]}
MLDSA_OID = {"ML-DSA-44": "0609608648016503040311", "ML-DSA-65": "0609608648016503040312", "ML-DSA-87": "0609608648016503040313"}
def der_len(n):
    if n < 128: return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big"); return bytes([0x80 | len(b)]) + b
def tlv(t, v): return bytes([t]) + der_len(len(v)) + v
OIDN = {"SHA2-256": 1, "SHA2-384": 2, "SHA2-512": 3, "SHA2-224": 4, "SHA2-512/224": 5, "SHA2-512/256": 6,
        "SHA3-224": 7, "SHA3-256": 8, "SHA3-384": 9, "SHA3-512": 10, "SHAKE-128": 11, "SHAKE-256": 12}
HL = {"SHA2-224": "sha224", "SHA2-256": "sha256", "SHA2-384": "sha384", "SHA2-512": "sha512", "SHA2-512/224": "sha512_224",
      "SHA2-512/256": "sha512_256", "SHA3-224": "sha3_224", "SHA3-256": "sha3_256", "SHA3-384": "sha3_384", "SHA3-512": "sha3_512"}
def ph(h, m):
    if h == "SHAKE-128": return hashlib.shake_128(m).digest(32)
    if h == "SHAKE-256": return hashlib.shake_256(m).digest(64)
    return hashlib.new(HL[h], m).digest()
algs255 = Counter()
for g in X["groups"]:
    for t in g["tests"]:
        n = len(t["context"]) // 2; L[n] += 1
        if n != 255: continue
        ps = g["parameterSet"]; h = t["hashAlg"]; algs255["%s/%s" % (ps[-2:], h)] += 1
        sk, pk, m, ctx = (bytes.fromhex(t[f]) for f in ("sk", "pk", "message", "context")); exp = bytes.fromhex(t["signature"])
        key = tmp("k.der", tlv(0x30, tlv(0x02, b"\x00") + tlv(0x30, bytes.fromhex(MLDSA_OID[ps])) + tlv(0x04, tlv(0x04, sk))))
        pub = tmp("p.der", tlv(0x30, tlv(0x30, bytes.fromhex(MLDSA_OID[ps])) + tlv(0x03, b"\x00" + pk)))
        mp = hash_mp(ctx, m, bytes.fromhex("06096086480165030402%02x" % OIDN[h]), ph(h, m)); mu = mu_of(pk, mp)
        if g["deterministic"]:
            c = A["det_255"]; c[0] += 1
            c[1] += cell("A det255 p1 tc%d" % t["tcId"], sign(key, mp, ["message-encoding:0", "deterministic:1"], "DER") == exp)
            c[2] += cell("A det255 p2 tc%d" % t["tcId"], sign(key, mu, ["mu:1", "deterministic:1"], "DER") == exp)
        else:
            c = A["nondet_255"]; c[0] += 1
            c[1] += cell("A nd255 v1 tc%d" % t["tcId"], verify(pub, mp, exp, ["message-encoding:0"], "DER"))
            c[2] += cell("A nd255 v2 tc%d" % t["tcId"], verify(pub, mu, exp, ["mu:1"], "DER"))
tot = sum(L.values())
print("\nA  ACVP preHash extract (c719d09): %d cases, ctx length min %d max %d; len>=250: %d; len 253/254/255: %d/%d/%d"
      % (tot, min(L), max(L), sum(v for k, v in L.items() if k >= 250), L[253], L[254], L[255]))
print("   len-255 cases by paramset/hashAlg:", dict(sorted(algs255.items())))
print("   det len-255: %d cases, path1 bytes==NIST %d, path2 bytes==NIST %d" % tuple(A["det_255"]))
print("   non-det len-255: %d cases, v1 accept %d, v2 accept %d" % tuple(A["nondet_255"]))

# ---- keys
keys = {}
for ps in ("44", "65", "87"):
    k, p = os.path.join(D, "k%s.pem" % ps), os.path.join(D, "p%s.pem" % ps)
    assert run(["genpkey", "-algorithm", "ML-DSA-" + ps, "-out", k]).returncode == 0
    assert run(["pkey", "-in", k, "-pubout", "-out", p]).returncode == 0
    keys[ps] = (k, p, run(["pkey", "-pubin", "-in", p, "-outform", "DER"]).stdout[-PKLEN[ps]:])
def ctx_of(n): return bytes((i * 7 + 3) % 256 for i in range(n))

# ---- B: lengths 0,1,253,254,255
print("\nB  %-6s %-4s | B1 pure: native==ours  | B2 hash: p1==p2  v1(p2) v2(p1)" % ("ps", "len"))
B = {"pure": [0, 0], "hash": [0, 0]}
for ps, (k, p, pk) in keys.items():
    for n in (0, 1, 253, 254, 255):
        ctx = ctx_of(n); hx = ["hexcontext-string:" + ctx.hex()] if n else []
        nat = sign(k, M, hx + ["deterministic:1"]); ours = sign(k, pure_mp(ctx, M), ["message-encoding:0", "deterministic:1"])
        b1 = cell("B1 %s len%d" % (ps, n), isinstance(nat, bytes) and nat == ours, str(nat)[:60]); B["pure"][0] += 1; B["pure"][1] += b1
        mp = hash_mp(ctx, M); mu = mu_of(pk, mp)
        s1 = sign(k, mp, ["message-encoding:0", "deterministic:1"]); s2 = sign(k, mu, ["mu:1", "deterministic:1"])
        x1 = verify(p, mp, s2, ["message-encoding:0"]); x2 = verify(p, mu, s1, ["mu:1"])
        b2 = cell("B2 %s len%d" % (ps, n), s1 == s2 and x1 and x2); B["hash"][0] += 1; B["hash"][1] += b2
        print("   ML-DSA-%s %4d | %-22s | %-5s %-5s %-5s" % (ps, n, b1, s1 == s2, x1, x2))
print("   B1 pure identical %d/%d, B2 hash identical+cross %d/%d" % (B["pure"][1], B["pure"][0], B["hash"][1], B["hash"][0]))

# ---- C: length 256
k, p, pk = keys["44"]; c256 = ctx_of(256)
try: hash_mp(c256, M); built = True
except ValueError: built = False
print("\nC  len 256")
print("   our builder refuses (no wrap):", cell("C builder refuses", not built, "builder emitted len byte %d" % (256 % 256)) and True or "NO - FALSIFIED (builder wrapped: its output is unverifiable by construction, see below)")
ns = sign(k, M, ["hexcontext-string:" + c256.hex(), "deterministic:1"])
print("   OpenSSL native sign with 256-byte context-string refused:", cell("C native sign refuses", isinstance(ns, str)), "|", ns if isinstance(ns, str) else "SIGNED")
good = sign(k, M, ["hexcontext-string:" + c256[:255].hex(), "deterministic:1"])
nv = verify(p, M, good, ["hexcontext-string:" + c256.hex()])
print("   OpenSSL native verify with 256-byte context-string refused:", cell("C native verify refuses", not nv))
wrapped = b"\x01\x00" + c256 + OID256 + hashlib.sha256(M).digest()
ws = sign(k, wrapped, ["message-encoding:0", "deterministic:1"])
print("   path 1 signs a wrapped M' (len byte 0x00 + 256 ctx bytes):", isinstance(ws, bytes),
      "-> path 1 does not parse M'; the 255 limit is enforced by the builder, not the provider")
if isinstance(ws, bytes):
    acc = verify(p, hash_mp(b"", M), ws, ["message-encoding:0"])
    cell("C wrapped not empty-ctx", not acc)
    print("   control: wrapped-M' sig accepted as an empty-ctx HashML-DSA sig over M:", acc)
    self_ok = verify(p, wrapped, ws, ["message-encoding:0"])
    n255 = verify(p, hash_mp(c256[:255], M), ws, ["message-encoding:0"])
    cell("C wrapped not ctx[:255]", not n255)
    print("   unverifiable by construction: sig verifies over the wrapped bytes themselves: %s; over the nearest" % self_ok)
    print("     encodable rebuilds (ctx[:255]: %s, empty ctx: %s); a conformant rebuild from the declared 256-byte ctx" % (n255, acc))
    print("     refuses to exist -> a wrapping builder's bug reaches the far end as an ordinary verify failure, blamed on the key")

# ---- D: malformed M' (rayehoid)
print("\nD  malformed M' (ML-DSA-44, ctx '1f916-id-v1')")
ctx = b"1f916-id-v1"; wf = hash_mp(ctx, M); muwf = mu_of(pk, wf); dg = hashlib.sha256(M).digest()
mal = {
    "empty M (well-formed)": hash_mp(ctx, b""),
    "PH truncated 31B": hash_mp(ctx, M, digest=dg[:-1]),
    "PH empty": hash_mp(ctx, M, digest=b""),
    "OID len byte 0x0a": hash_mp(ctx, M, oid=OID256[:1] + b"\x0a" + OID256[2:]),
    "OID of SHA2-512": hash_mp(ctx, M, oid=OID512),
}
print("   %-22s %-6s %-6s %-8s %-14s" % ("case", "p1 sig", "p2 sig", "p1==p2", "rejected vs wf (v1,v2)"))
Dn = [0, 0]
for name, mp in mal.items():
    mu = mu_of(pk, mp)
    s1 = sign(k, mp, ["message-encoding:0", "deterministic:1"]); s2 = sign(k, mu, ["mu:1", "deterministic:1"])
    r = (not verify(p, wf, s1, ["message-encoding:0"]), not verify(p, muwf, s1, ["mu:1"]))
    Dn[0] += 1; Dn[1] += cell("D " + name, all(r) and s1 == s2)
    print("   %-22s %-6s %-6s %-8s %s" % (name, isinstance(s1, bytes), isinstance(s2, bytes), s1 == s2, r))
print("   malformed sigs rejected over the well-formed M' by both verifiers, p1==p2: %d/%d" % (Dn[1], Dn[0]))

# ---- E: mu length
print("\nE  mu:1 input length (no fallback)")
for n in (63, 64, 65):
    s = sign(k, bytes(range(n)), ["mu:1", "deterministic:1"]); signed = isinstance(s, bytes)
    cell("E mu len%d" % n, signed == (n == 64))
    print("   len %d: %s" % (n, "signed" if signed else "refused (" + s[4:70] + ")"))

for f in fails[:12]: print("FAIL", f)
print("\nRESULT:", "PASS - 255 encodes identically to OpenSSL's own encoder on both paths, 256 refused by builder and provider, malformed M' never verifies as the well-formed one, mu length strict" if ok else "FALSIFIED")
print("summary", json.dumps({"acvp_len255": A, "acvp_ctx_hist_max": max(L), "B": B, "D": Dn, "fails": len(fails), "mutant": MUT}))
sys.exit(0 if ok else 1)
