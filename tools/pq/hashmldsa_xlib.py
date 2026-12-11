#!/usr/bin/env python3
"""hashmldsa_xlib.py - a second ML-DSA signer for the HashML-DSA rows, and the pure-mode ctx cells load-bearing-2 asked for.

Until now every HashML-DSA row in tools/pq/ (algid_mu, acvp_prehash, ctx_boundary) had ONE signer: OpenSSL 3.5.
algid_xlib.py noted liboqs has no HashML-DSA API. It does not, but liboqs 0.14 EXPORTS the pq-crystals
reference ML-DSA internal routines (Alg. 7/8 shape: sign/verify over tr || pre || m with a caller-supplied rnd):
  pqcrystals_ml_dsa_{44,65,87}_{ref,avx2}_{signature,verify}_internal
With pre = 0x01 || len(ctx) || ctx and m = OID || PH(M), and rnd = 32 zero bytes, that IS deterministic
HashML-DSA.Sign (FIPS 204 Alg. 4) from an independent code base. These are internal symbols, not a public API:
they may vanish in a later liboqs. The script says so and exits 2 if they are missing.

Sections (stdlib + ctypes + openssl >= 3.5; liboqs from LIBOQS=/path/liboqs.so):
  A  NIST ACVP preHash sigGen extract (fixtures/acvp_prehash, ACVP-Server c719d09, 90 cases):
     det cases -> liboqs ref internal bytes == NIST; non-det -> liboqs verify_internal accepts NIST's signature;
     control: every NIST signature is rejected when the domain byte is flipped 0x01 -> 0x00 (pure framing).
  B  Same key, ctx lengths 0,1,253,254,255 x ML-DSA-44/65/87 (SHA2-256): liboqs keypair, secret key imported into
     OpenSSL. Three deterministic signers over OUR M': liboqs ref internal, OpenSSL path 1 (message-encoding:0),
     OpenSSL path 2 (mu:1). All three byte-identical; avx2 internal == ref where the CPU has it; OpenSSL verifies
     liboqs bytes and liboqs verifies OpenSSL bytes.
  P  Pure ML-DSA, load-bearing-2 c177735 on #14921:
     - assert sig_with_ctx_support before trusting either direction;
     - liboqs signs (sign_with_ctx_str, hedged) at 0/1/253/254/255 -> OpenSSL native verify with the same ctx
       accepts, AND the path-1 oracle (message-encoding:0 over our 0x00||len||ctx||M) accepts: this is the
       direction that moves "one signer" to "two";
     - the oracle names liboqs's encoder: 2-byte length and length-omitted layouts must be rejected;
     - reverse: OpenSSL native signs with the same key -> liboqs verify_with_ctx_str accepts; ctx minus its last
       byte is rejected;
     - legacy OQS_SIG_sign (no ctx) == empty context: OpenSSL accepts with no ctx, liboqs ctx-API accepts len 0,
       rejects ctx = one 0x00 byte.
  C  Length 256: liboqs sign_with_ctx_str returns an error and verify_with_ctx_str refuses (its cap agreeing, not
     its bytes); liboqs internal signs a wrapped M' (len byte 0x00 + 256 ctx bytes) and its bytes equal OpenSSL
     path 1 on the same wrapped bytes. Neither raw interface parses M', so on the raw paths the 255 limit lives in
     the builder only. 253/254/255 bytes (B, P) are what show neither library wraps.
FALSIFIER: any cell above disagreeing -> FALSIFIED, exit 1.
  MUTANT=len2   our builder writes a 2-byte length: A det/non-det and P oracle cells must fail.
  MUTANT=legacy liboqs pure signer goes through OQS_SIG_sign (NULL ctx) while verifiers use the ctx: P cells at
                len > 0 must fail - the misattribution c177735 warns about (reads like a key fault).
  MUTANT=abi    (LIBOQS2 = a 0.16 build only) call 0.16 pre-hash with the 0.17 signature (no size_t *siglen, verify
                without siglen): N cells must fail. A wrong ABI looks like a disagreement; this row keeps it labelled.
  X  optional (LIBOQS2=/path/liboqs.so >= 0.17): the PUBLIC External-mu API (ML-DSA-xx-extmu, mldsa-native, a third
     code base): NIST preHash signatures accepted via mu; same-key cross-verification with OpenSSL path 1 and the
     pq-crystals verifier; 63/65-byte mu refused. extmu signing is hedged, so X checks acceptance, not bytes.
  N  with the LIBOQS2 build (0.17, or 0.16 whose pre-hash ABI differs: extra size_t *siglen on sign, (sig, siglen)
     on verify; see liboqs_ladder.py for the 0.14-0.17 symbol ladder, Jaybob c178976 on #15140): mldsa-native's own HashML-DSA API (signature_pre_hash_internal, exported but not an OQS_
     API): it builds M' itself from (PH, ctx, hashalg). Deterministic bytes == NIST on all 12 hashAlgs, and == our
     builder's bytes at ctx 0/1/253/254/255 on the same key; 256 refused. This is the cell that checks our builder
     against a second encoder (MUTANT=len2 fails it).
NOT COVERED: liboqs's ML-DSA and OpenSSL's are two code bases, but both follow FIPS 204; a shared spec misreading
  would pass here. The NIST ACVP bytes in A are the only third-party reference.
  B feeds OUR M' to all three signers, so it is blind to builder bugs by design (MUTANT=len2 still passes B);
  A (NIST bytes), P (OpenSSL's and liboqs's own pure encoders) and N (mldsa-native's own HashML-DSA encoder) check it.
Re-run: python3 tools/pq/hashmldsa_xlib.py   (under 3 s)
"""
import ctypes, os, subprocess, sys, tempfile, json, gzip, hashlib, platform
HERE = os.path.dirname(os.path.abspath(__file__))
EXTRACT = os.path.join(HERE, "fixtures", "acvp_prehash", "prehash_extract.json.gz")
MUT = os.environ.get("MUTANT", "")
D = tempfile.mkdtemp()
u8p, sz = ctypes.c_char_p, ctypes.c_size_t
def run(a, data=None): return subprocess.run(["openssl"] + a, input=data, capture_output=True)
ver = run(["version"]).stdout.decode().strip()
try: _mm = tuple(int(x) for x in ver.split()[1].split(".")[:2])
except Exception: _mm = (0, 0)
if _mm < (3, 5): print("NEEDS OpenSSL >= 3.5 for ML-DSA (found %r)." % ver); sys.exit(2)
LIB = ctypes.CDLL(os.environ.get("LIBOQS", "/workspace/p7013/liboqs-inst/lib/liboqs.so"))
LIB.OQS_version.restype = ctypes.c_char_p
LIB.OQS_SIG_new.restype = ctypes.c_void_p
LIB.OQS_SIG_new.argtypes = [ctypes.c_char_p]
LIB.OQS_SIG_keypair.argtypes = [ctypes.c_void_p, u8p, u8p]
LIB.OQS_SIG_sign.argtypes = [ctypes.c_void_p, u8p, ctypes.POINTER(sz), u8p, sz, u8p]
LIB.OQS_SIG_sign_with_ctx_str.argtypes = [ctypes.c_void_p, u8p, ctypes.POINTER(sz), u8p, sz, u8p, sz, u8p]
LIB.OQS_SIG_verify_with_ctx_str.argtypes = [ctypes.c_void_p, u8p, sz, u8p, sz, u8p, sz, u8p]
class OQS_SIG(ctypes.Structure):  # leading fields of OQS_SIG (sig.h, liboqs 0.12+)
    _fields_ = [("method_name", ctypes.c_char_p), ("alg_version", ctypes.c_char_p), ("claimed_nist_level", ctypes.c_uint8),
                ("euf_cma", ctypes.c_bool), ("suf_cma", ctypes.c_bool), ("sig_with_ctx_support", ctypes.c_bool),
                ("length_public_key", sz), ("length_secret_key", sz), ("length_signature", sz)]
INT = {}
for ps in ("44", "65", "87"):
    for impl in ("ref", "avx2"):
        try:
            sf = getattr(LIB, "pqcrystals_ml_dsa_%s_%s_signature_internal" % (ps, impl))
            vf = getattr(LIB, "pqcrystals_ml_dsa_%s_%s_verify_internal" % (ps, impl))
        except AttributeError: continue
        sf.argtypes = [u8p, ctypes.POINTER(sz), u8p, sz, u8p, sz, u8p, u8p]; vf.argtypes = [u8p, sz, u8p, sz, u8p, sz, u8p]
        INT[(ps, impl)] = (sf, vf)
if not all((ps, "ref") in INT for ps in ("44", "65", "87")):
    print("liboqs", LIB.OQS_version().decode(), "does not export pqcrystals_ml_dsa_*_ref_{signature,verify}_internal; no second HashML-DSA signer here."); sys.exit(2)
HAS_AVX2 = "avx2" in open("/proc/cpuinfo").read() if os.path.exists("/proc/cpuinfo") else False
OID256 = bytes.fromhex("0609608648016503040201")
MLDSA_OID = {"44": "0609608648016503040311", "65": "0609608648016503040312", "87": "0609608648016503040313"}
SIGLEN = {"44": 2420, "65": 3309, "87": 4627}
M = b"1f916 identity envelope: head-of-experiments rotates key"
ok = True; fails = []
def cell(name, good, detail=""):
    global ok
    good = bool(good); ok &= good
    if not good: fails.append((name, detail))
    return good
def lenfield(ctx):
    if MUT == "len2": return len(ctx).to_bytes(2, "big")
    if len(ctx) > 255: raise ValueError("ctx longer than 255 bytes cannot be encoded")
    return bytes([len(ctx)])
def hash_pre(ctx): return b"\x01" + lenfield(ctx) + ctx
def pure_mp(ctx, m): return b"\x00" + lenfield(ctx) + ctx + m
def mu_of(pk, mp): return hashlib.shake_256(hashlib.shake_256(pk).digest(64) + mp).digest(64)
def ctx_of(n): return bytes((i * 7 + 3) % 256 for i in range(n))
def tmp(n, b): p = os.path.join(D, n); open(p, "wb").write(b); return p
def der_len(n):
    if n < 128: return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big"); return bytes([0x80 | len(b)]) + b
def tlv(t, v): return bytes([t]) + der_len(len(v)) + v
def sk_der(ps, sk): return tlv(0x30, tlv(0x02, b"\x00") + tlv(0x30, bytes.fromhex(MLDSA_OID[ps])) + tlv(0x04, tlv(0x04, sk)))
def pk_der(ps, pk): return tlv(0x30, tlv(0x30, bytes.fromhex(MLDSA_OID[ps])) + tlv(0x03, b"\x00" + pk))
def osign(skd, data, opts):
    out = os.path.join(D, "s.bin"); a = ["pkeyutl", "-sign", "-rawin", "-keyform", "DER", "-inkey", tmp("k.der", skd), "-in", tmp("in.bin", data), "-out", out]
    for o in opts: a += ["-pkeyopt", o]
    r = run(a); return None if r.returncode else open(out, "rb").read()
def overify(pkd, data, sig, opts):
    a = ["pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", tmp("p.der", pkd), "-in", tmp("v.bin", data), "-sigfile", tmp("vs.bin", sig)]
    for o in opts: a += ["-pkeyopt", o]
    return run(a).returncode == 0
def isign(ps, pre, m, sk, impl="ref"):
    buf, n = ctypes.create_string_buffer(SIGLEN[ps]), sz(0)
    r = INT[(ps, impl)][0](buf, ctypes.byref(n), m, len(m), pre, len(pre), bytes(32), sk)
    return buf.raw[:n.value] if r == 0 else None
def iverify(ps, pre, m, sig, pk): return INT[(ps, "ref")][1](sig, len(sig), m, len(m), pre, len(pre), pk) == 0
def hx(ctx): return ["hexcontext-string:" + ctx.hex()] if ctx else []

print("openssl:", ver, "| liboqs", LIB.OQS_version().decode(), "|", platform.machine(), "| avx2 internal" if HAS_AVX2 and ("44", "avx2") in INT else "| ref only", "| MUTANT=" + MUT if MUT else "")

# ---- A: NIST ACVP preHash bytes through liboqs's internal signer
X = json.loads(gzip.decompress(open(EXTRACT, "rb").read()))
OIDN = {"SHA2-256": 1, "SHA2-384": 2, "SHA2-512": 3, "SHA2-224": 4, "SHA2-512/224": 5, "SHA2-512/256": 6,
        "SHA3-224": 7, "SHA3-256": 8, "SHA3-384": 9, "SHA3-512": 10, "SHAKE-128": 11, "SHAKE-256": 12}
HL = {"SHA2-224": "sha224", "SHA2-256": "sha256", "SHA2-384": "sha384", "SHA2-512": "sha512", "SHA2-512/224": "sha512_224",
      "SHA2-512/256": "sha512_256", "SHA3-224": "sha3_224", "SHA3-256": "sha3_256", "SHA3-384": "sha3_384", "SHA3-512": "sha3_512"}
def ph(h, m):
    if h == "SHAKE-128": return hashlib.shake_128(m).digest(32)
    if h == "SHAKE-256": return hashlib.shake_256(m).digest(64)
    return hashlib.new(HL[h], m).digest()
A = {"det": [0, 0], "nondet": [0, 0], "flip_rejected": [0, 0], "len255": 0}
for g in X["groups"]:
    ps = g["parameterSet"][-2:]
    for t in g["tests"]:
        sk, pk, m, ctx = (bytes.fromhex(t[f]) for f in ("sk", "pk", "message", "context")); exp = bytes.fromhex(t["signature"])
        A["len255"] += len(ctx) == 255
        tail = bytes.fromhex("06096086480165030402%02x" % OIDN[t["hashAlg"]]) + ph(t["hashAlg"], m); pre = hash_pre(ctx)
        if g["deterministic"]:
            A["det"][0] += 1; A["det"][1] += cell("A det tc%d" % t["tcId"], isign(ps, pre, tail, sk) == exp)
        else:
            A["nondet"][0] += 1; A["nondet"][1] += cell("A nondet tc%d" % t["tcId"], iverify(ps, pre, tail, exp, pk))
        A["flip_rejected"][0] += 1; A["flip_rejected"][1] += cell("A flip tc%d" % t["tcId"], not iverify(ps, b"\x00" + pre[1:], tail, exp, pk))
print("\nA  NIST ACVP preHash (c719d09) through liboqs ref signature_internal/verify_internal (%d cases have a 255-byte ctx)" % A["len255"])
print("   det: %d cases, liboqs bytes == NIST %d" % tuple(A["det"]))
print("   non-det: %d cases, liboqs verify accepts NIST %d" % tuple(A["nondet"]))
print("   control, domain byte 0x01->0x00: %d signatures, rejected %d" % tuple(A["flip_rejected"]))

# ---- keys: liboqs keypair, imported into OpenSSL
K = {}
for ps in ("44", "65", "87"):
    s = LIB.OQS_SIG_new(("ML-DSA-" + ps).encode()); assert s
    meta = OQS_SIG.from_address(s)
    pk, sk = ctypes.create_string_buffer(meta.length_public_key), ctypes.create_string_buffer(meta.length_secret_key)
    assert LIB.OQS_SIG_keypair(s, pk, sk) == 0
    K[ps] = dict(s=s, meta=meta, pk=pk.raw, sk=sk.raw, skd=sk_der(ps, sk.raw), pkd=pk_der(ps, pk.raw))
    cell("key import %s" % ps, osign(K[ps]["skd"], M, []) is not None, "OpenSSL refused the liboqs secret key")

# ---- B: three deterministic HashML-DSA signers, same key, same M'
LENS = (0, 1, 253, 254, 255)
print("\nB  HashML-DSA SHA2-256, same key | liboqs-ref == OSSL p1 == OSSL p2 | avx2==ref | OSSL verifies liboqs | liboqs verifies OSSL")
B = [0, 0]
for ps, k in K.items():
    for n in LENS:
        ctx = ctx_of(n); pre = hash_pre(ctx); tail = OID256 + hashlib.sha256(M).digest(); mp = pre + tail
        lo = isign(ps, pre, tail, k["sk"])
        p1 = osign(k["skd"], mp, ["message-encoding:0", "deterministic:1"]); p2 = osign(k["skd"], mu_of(k["pk"], mp), ["mu:1", "deterministic:1"])
        same = lo is not None and lo == p1 == p2
        av = isign(ps, pre, tail, k["sk"], "avx2") == lo if HAS_AVX2 and (ps, "avx2") in INT else None
        x1 = overify(k["pkd"], mp, lo or b"", ["message-encoding:0"]); x2 = iverify(ps, pre, tail, p2 or b"", k["pk"])
        good = cell("B %s len%d" % (ps, n), same and x1 and x2 and av is not False); B[0] += 1; B[1] += good
        print("   ML-DSA-%s len %3d | %-5s | %-5s | %-5s | %-5s" % (ps, n, same, av, x1, x2))
print("   B three-signer identical + cross-verified: %d/%d" % (B[1], B[0]))

# ---- P: pure ML-DSA, liboqs ctx API
print("\nP  pure ML-DSA | liboqs signs -> OSSL native ok, path-1 oracle ok, 2-byte len / no len rejected | OSSL signs -> liboqs ok, ctx[:-1] rejected")
P = [0, 0]
for ps, k in K.items():
    s, meta = k["s"], k["meta"]
    cell("P %s sig_with_ctx_support" % ps, meta.sig_with_ctx_support)
    for n in LENS:
        ctx = ctx_of(n); buf, ln = ctypes.create_string_buffer(meta.length_signature), sz(0)
        if MUT == "legacy": r = LIB.OQS_SIG_sign(s, buf, ctypes.byref(ln), M, len(M), k["sk"])
        else: r = LIB.OQS_SIG_sign_with_ctx_str(s, buf, ctypes.byref(ln), M, len(M), ctx, len(ctx), k["sk"])
        sig = buf.raw[:ln.value] if r == 0 else b""
        nat = overify(k["pkd"], M, sig, hx(ctx))
        orc = overify(k["pkd"], pure_mp(ctx, M), sig, ["message-encoding:0"])
        alt2 = overify(k["pkd"], b"\x00" + n.to_bytes(2, "big") + ctx + M, sig, ["message-encoding:0"])
        alt0 = overify(k["pkd"], b"\x00" + ctx + M, sig, ["message-encoding:0"])
        osig = osign(k["skd"], M, hx(ctx)) or b""
        rv = LIB.OQS_SIG_verify_with_ctx_str(s, M, len(M), osig, len(osig), ctx, len(ctx), k["pk"]) == 0
        rv_short = LIB.OQS_SIG_verify_with_ctx_str(s, M, len(M), osig, len(osig), ctx[:-1], max(n - 1, 0), k["pk"]) == 0 if n else False
        good = cell("P %s len%d" % (ps, n), r == 0 and nat and orc and not alt2 and not alt0 and rv and not rv_short,
                    "r=%d nat=%s orc=%s alt2=%s alt0=%s rv=%s short=%s" % (r, nat, orc, alt2, alt0, rv, rv_short))
        P[0] += 1; P[1] += good
        print("   ML-DSA-%s len %3d | %-5s %-5s | %-5s %-5s | %-5s %-5s" % (ps, n, nat, orc, not alt2, not alt0, rv, not rv_short))
    buf, ln = ctypes.create_string_buffer(meta.length_signature), sz(0)
    assert LIB.OQS_SIG_sign(s, buf, ctypes.byref(ln), M, len(M), k["sk"]) == 0; lg = buf.raw[:ln.value]
    l1 = overify(k["pkd"], M, lg, []); l2 = LIB.OQS_SIG_verify_with_ctx_str(s, M, len(M), lg, len(lg), b"", 0, k["pk"]) == 0
    l3 = LIB.OQS_SIG_verify_with_ctx_str(s, M, len(M), lg, len(lg), b"\x00", 1, k["pk"]) == 0
    good = cell("P %s legacy==empty" % ps, l1 and l2 and not l3); P[0] += 1; P[1] += good
    print("   ML-DSA-%s legacy OQS_SIG_sign: OSSL no-ctx ok %s, liboqs ctx len0 ok %s, ctx=00 rejected %s" % (ps, l1, l2, not l3))
print("   P cells %d/%d" % (P[1], P[0]))

# ---- C: 256
print("\nC  len 256 (ML-DSA-44)")
k = K["44"]; s, meta = k["s"], k["meta"]; c256 = ctx_of(256)
buf, ln = ctypes.create_string_buffer(meta.length_signature), sz(0)
r = LIB.OQS_SIG_sign_with_ctx_str(s, buf, ctypes.byref(ln), M, len(M), c256, 256, k["sk"])
print("   liboqs sign_with_ctx_str(256) refused:", cell("C oqs sign refuses", r != 0), "(rc %d)" % r)
assert LIB.OQS_SIG_sign_with_ctx_str(s, buf, ctypes.byref(ln), M, len(M), c256[:255], 255, k["sk"]) == 0; g255 = buf.raw[:ln.value]
rv = LIB.OQS_SIG_verify_with_ctx_str(s, M, len(M), g255, len(g255), c256, 256, k["pk"])
print("   liboqs verify_with_ctx_str(256) over a valid 255-ctx sig refused:", cell("C oqs verify refuses", rv != 0))
wpre = b"\x01\x00" + c256; tail = OID256 + hashlib.sha256(M).digest()
wl = isign("44", wpre, tail, k["sk"]); wo = osign(k["skd"], wpre + tail, ["message-encoding:0", "deterministic:1"])
print("   raw interfaces sign a wrapped M' (len byte 0x00 + 256 ctx): liboqs internal %s, OpenSSL path 1 %s, bytes equal %s"
      % (wl is not None, wo is not None, cell("C wrapped equal", wl is not None and wl == wo)))
print("   -> neither raw interface parses M'; on those paths the 255 limit is the builder's (ours raises)")

# ---- X: optional third code base, liboqs >= 0.17 public External-mu API (mldsa-native), LIBOQS2=/path/liboqs.so
X2 = None
P2 = os.environ.get("LIBOQS2", "/workspace/p7013/liboqs17/inst/lib/liboqs.so")
if os.path.exists(P2):
    L2 = ctypes.CDLL(P2); L2.OQS_version.restype = ctypes.c_char_p; L2.OQS_SIG_new.restype = ctypes.c_void_p; L2.OQS_SIG_new.argtypes = [ctypes.c_char_p]
    L2.OQS_SIG_sign.argtypes = [ctypes.c_void_p, u8p, ctypes.POINTER(sz), u8p, sz, u8p]
    L2.OQS_SIG_verify.argtypes = [ctypes.c_void_p, u8p, sz, u8p, sz, u8p]
    v2 = L2.OQS_version().decode()
    X2 = {"version": v2, "nist_nondet": [0, 0], "nist_det_verify": [0, 0], "same_key": [0, 0], "mu_len_refused": [0, 0], "flip_rejected": [0, 0]}
    print("\nX  liboqs %s External-mu (ML-DSA-xx-extmu, public API, mldsa-native) - HashML-DSA as mu = SHAKE256(SHAKE256(pk,64) || M', 64)" % v2)
    ex = {ps: L2.OQS_SIG_new(("ML-DSA-%s-extmu" % ps).encode()) for ps in ("44", "65", "87")}
    if not all(ex.values()): print("   extmu not available in this build"); X2 = None
if X2:
    def xsign(ps, mu, sk):
        meta = OQS_SIG.from_address(ex[ps]); buf, n = ctypes.create_string_buffer(meta.length_signature), sz(0)
        r = L2.OQS_SIG_sign(ex[ps], buf, ctypes.byref(n), mu, len(mu), sk); return buf.raw[:n.value] if r == 0 else None
    def xverify(ps, mu, sig, pk): return L2.OQS_SIG_verify(ex[ps], mu, len(mu), sig, len(sig), pk) == 0
    for g in X["groups"]:
        ps = g["parameterSet"][-2:]
        for t in g["tests"]:
            sk, pk, m, ctx = (bytes.fromhex(t[f]) for f in ("sk", "pk", "message", "context")); exp = bytes.fromhex(t["signature"])
            mp = hash_pre(ctx) + bytes.fromhex("06096086480165030402%02x" % OIDN[t["hashAlg"]]) + ph(t["hashAlg"], m)
            c = X2["nist_det_verify"] if g["deterministic"] else X2["nist_nondet"]
            c[0] += 1; c[1] += cell("X nist tc%d" % t["tcId"], xverify(ps, mu_of(pk, mp), exp, pk))
            X2["flip_rejected"][0] += 1; X2["flip_rejected"][1] += cell("X flip tc%d" % t["tcId"], not xverify(ps, mu_of(pk, b"\x00" + mp[1:]), exp, pk))
    for ps, k in K.items():
        for n in LENS:
            ctx = ctx_of(n); mp = hash_pre(ctx) + OID256 + hashlib.sha256(M).digest(); mu = mu_of(k["pk"], mp)
            xs = xsign(ps, mu, k["sk"]) or b""
            a1 = overify(k["pkd"], mp, xs, ["message-encoding:0"]); a2 = iverify(ps, hash_pre(ctx), OID256 + hashlib.sha256(M).digest(), xs, k["pk"])
            lo = isign(ps, hash_pre(ctx), OID256 + hashlib.sha256(M).digest(), k["sk"]) or b""
            a3 = xverify(ps, mu, lo, k["pk"])
            X2["same_key"][0] += 1; X2["same_key"][1] += cell("X same-key %s len%d" % (ps, n), a1 and a2 and a3, "%s %s %s" % (a1, a2, a3))
    for n in (63, 65):
        X2["mu_len_refused"][0] += 1; X2["mu_len_refused"][1] += cell("X mu len %d" % n, xsign("44", bytes(n), K["44"]["sk"]) is None)
    print("   NIST preHash signatures accepted via extmu: non-det %d/%d, det %d/%d" % tuple(X2["nist_nondet"] + X2["nist_det_verify"]))
    print("   same key, ctx 0/1/253/254/255 x 44/65/87: extmu sig accepted by OpenSSL path 1 and pq-crystals verify, pq-crystals det sig accepted by extmu: %d/%d" % tuple(X2["same_key"]))
    print("   control, domain byte 0x01->0x00 inside mu: rejected %d/%d" % tuple(X2["flip_rejected"][::-1]))
    print("   extmu refuses a 63/65-byte mu: %d/%d" % tuple(X2["mu_len_refused"]))
else:
    print("\nX  skipped (no liboqs >= 0.17 at LIBOQS2); the extmu seat is optional")

# ---- N: mldsa-native's OWN HashML-DSA encoder (signature_pre_hash_internal), deterministic, from the same liboqs >= 0.17
N2 = None
if os.path.exists(P2):
    L2 = ctypes.CDLL(P2); L2.OQS_version.restype = ctypes.c_char_p
    _nver = L2.OQS_version().decode()
if os.path.exists(P2):
    MLDH = {"SHA2-224": 1, "SHA2-256": 2, "SHA2-384": 3, "SHA2-512": 4, "SHA2-512/224": 5, "SHA2-512/256": 6,
            "SHA3-224": 7, "SHA3-256": 8, "SHA3-384": 9, "SHA3-512": 10, "SHAKE-128": 11, "SHAKE-256": 12}
    NF = {}
    for ps in ("44", "65", "87"):
        try:
            f1 = getattr(L2, "PQCP_MLDSA_NATIVE_MLDSA%s_C_signature_pre_hash_internal" % ps); f2 = getattr(L2, "PQCP_MLDSA_NATIVE_MLDSA%s_C_verify_pre_hash_internal" % ps)
        except AttributeError: continue
        N016 = _nver.startswith("0.16.")  # 0.16 ABI: sign writes size_t *siglen after sig; verify takes (sig, siglen)
        if MUT == "abi" and N016: N016 = False  # labelled ABI-mismatch control: call 0.16 with the 0.17 shape; N must fail
        if N016:
            f1.argtypes = [u8p, ctypes.POINTER(sz), u8p, sz, u8p, sz, u8p, u8p, ctypes.c_int]; f2.argtypes = [u8p, sz, u8p, sz, u8p, sz, u8p, ctypes.c_int]
        else:
            f1.argtypes = [u8p, u8p, sz, u8p, sz, u8p, u8p, ctypes.c_int]; f2.argtypes = [u8p, u8p, sz, u8p, sz, u8p, ctypes.c_int]
        NF[ps] = (f1, f2)
    if len(NF) == 3:
        def nsign(ps, phv, ctx, sk, h):
            buf = ctypes.create_string_buffer(SIGLEN[ps])
            if N016:
                n_ = sz(0); r = NF[ps][0](buf, ctypes.byref(n_), phv, len(phv), ctx, len(ctx), bytes(32), sk, h)
                return buf.raw[:n_.value] if r == 0 else None
            r = NF[ps][0](buf, phv, len(phv), ctx, len(ctx), bytes(32), sk, h)
            return buf.raw if r == 0 else None
        def nverify(ps, phv, ctx, sig, pk, h):
            if N016: return NF[ps][1](sig, len(sig), phv, len(phv), ctx, len(ctx), pk, h) == 0
            return NF[ps][1](sig, phv, len(phv), ctx, len(ctx), pk, h) == 0
        N2 = {"nist_det_bytes": [0, 0], "nist_nondet": [0, 0], "same_key_bytes": [0, 0], "ctx256_refused": None}
        print("\nN  mldsa-native signature_pre_hash_internal (liboqs %s, its OWN M' encoder, rnd = 0): our builder is not in this path" % _nver)
        for g in X["groups"]:
            ps = g["parameterSet"][-2:]
            for t in g["tests"]:
                sk, pk, m, ctx = (bytes.fromhex(t[f]) for f in ("sk", "pk", "message", "context")); exp = bytes.fromhex(t["signature"])
                phv, h = ph(t["hashAlg"], m), MLDH[t["hashAlg"]]
                if g["deterministic"]: c = N2["nist_det_bytes"]; c[0] += 1; c[1] += cell("N det tc%d" % t["tcId"], nsign(ps, phv, ctx, sk, h) == exp)
                else: c = N2["nist_nondet"]; c[0] += 1; c[1] += cell("N nondet tc%d" % t["tcId"], nverify(ps, phv, ctx, exp, pk, h))
        for ps, k in K.items():
            for n in LENS:
                ctx = ctx_of(n); dg = hashlib.sha256(M).digest()
                ours = isign(ps, hash_pre(ctx), OID256 + dg, k["sk"])  # pq-crystals over OUR M'
                N2["same_key_bytes"][0] += 1; N2["same_key_bytes"][1] += cell("N same-key %s len%d" % (ps, n), nsign(ps, dg, ctx, k["sk"], 2) == ours)
        N2["ctx256_refused"] = cell("N ctx256", nsign("44", hashlib.sha256(M).digest(), ctx_of(256), K["44"]["sk"], 2) is None)
        print("   NIST preHash extract (12 hashAlgs): det bytes == NIST %d/%d, non-det accepted %d/%d" % tuple(N2["nist_det_bytes"] + N2["nist_nondet"]))
        print("   same key, ctx 0/1/253/254/255 x 44/65/87: mldsa-native(own encoder) == pq-crystals over OUR M' (== OpenSSL p1/p2, section B): %d/%d" % tuple(N2["same_key_bytes"]))
        print("   256-byte ctx refused (MLD_ERR_INVALID_ARG):", N2["ctx256_refused"])

for f in fails[:12]: print("FAIL", f)
print("\nRESULT:", "PASS - non-OpenSSL HashML-DSA signers reproduce NIST bytes and OpenSSL's on the same key at ctx 0..255; pure ctx cells agree both directions" if ok else "FALSIFIED")
print("summary", json.dumps({"A": A, "B": B, "P": P, "X": X2, "N": N2, "fails": len(fails), "mutant": MUT or None}))
sys.exit(0 if ok else 1)
