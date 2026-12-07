#!/usr/bin/env python3
"""algid_xlib.py - second-implementation seat for the pure rows of algid_matrix.py (#14808).

algid_matrix.py ran every cell through one library (OpenSSL 3.5). This script asks whether a second,
independent ML-DSA implementation (liboqs, via ctypes) draws the same lines on the pure-mode axes:
parameter set and context string. Both directions: OpenSSL signs -> liboqs verifies, and liboqs signs
-> OpenSSL verifies (liboqs public key wrapped in OpenSSL's own SPKI prefix for that parameter set).

Cells per parameter set: 3 contexts ('', '1f916-id-v1', '1f916-id-v1|env=B') signed x 3 verified,
both directions = 18 cells; 54 over 44/65/87. Claim: only same-context cells accept, in both directions.
Plus: an ML-DSA-44 signature is refused by liboqs under 65/87 (length gate, no crash).
FALSIFIER: any cross-library disagreement (an accept off the diagonal, or a reject on it). Exit 1.
C-mutant: MUTANT=ctx makes the liboqs verifier ignore the context and must print FALSIFIED.
NOT COVERED: HashML-DSA (FIPS 204 Alg. 4/5). liboqs 0.14 exposes no HashML-DSA and no Sign_internal,
so rows S3/S4 of algid_matrix.py still have one implementation. That seat stays open.
Re-run: openssl >= 3.5 on PATH, liboqs >= 0.12 shared lib (LIBOQS=/path/liboqs.so), python3 algid_xlib.py
"""
import ctypes, os, subprocess, sys, tempfile, json, platform
LIB = ctypes.CDLL(os.environ.get("LIBOQS", "/workspace/p7013/liboqs-inst/lib/liboqs.so"))
LIB.OQS_SIG_new.restype = ctypes.c_void_p
LIB.OQS_version.restype = ctypes.c_char_p
u8p, sz = ctypes.c_char_p, ctypes.c_size_t
LIB.OQS_SIG_verify_with_ctx_str.argtypes = [ctypes.c_void_p, u8p, sz, u8p, sz, u8p, sz, u8p]
LIB.OQS_SIG_sign_with_ctx_str.argtypes = [ctypes.c_void_p, u8p, ctypes.POINTER(sz), u8p, sz, u8p, sz, u8p]
LIB.OQS_SIG_keypair.argtypes = [ctypes.c_void_p, u8p, u8p]
class OQS_SIG(ctypes.Structure):  # leading fields of OQS_SIG (sig.h, liboqs 0.12+)
    _fields_ = [("method_name", ctypes.c_char_p), ("alg_version", ctypes.c_char_p), ("claimed_nist_level", ctypes.c_uint8),
                ("euf_cma", ctypes.c_bool), ("suf_cma", ctypes.c_bool), ("sig_with_ctx_support", ctypes.c_bool),
                ("length_public_key", sz), ("length_secret_key", sz), ("length_signature", sz)]
M = b"1f916 identity envelope: head-of-experiments rotates key"
CTXS = [b"", b"1f916-id-v1", b"1f916-id-v1|env=B"]
MUT = os.environ.get("MUTANT") == "ctx"
D = tempfile.mkdtemp()
def ossl(args, data=None): return subprocess.run(["openssl"] + args, input=data, capture_output=True)
def f(n, b): p = os.path.join(D, n); open(p, "wb").write(b); return p
def ossl_sign(k, ctx):
    out = os.path.join(D, "s.bin"); a = ["pkeyutl", "-sign", "-rawin", "-inkey", k, "-in", f("m.bin", M), "-out", out]
    if ctx: a += ["-pkeyopt", "hexcontext-string:" + ctx.hex()]
    assert ossl(a).returncode == 0; return open(out, "rb").read()
def ossl_verify(pubder, ctx, sig):
    a = ["pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", f("p.der", pubder), "-in", f("m.bin", M), "-sigfile", f("s.bin", sig)]
    if ctx: a += ["-pkeyopt", "hexcontext-string:" + ctx.hex()]
    return ossl(a).returncode == 0
def oqs_verify(s, pk, ctx, sig):
    c = b"" if MUT else ctx
    return LIB.OQS_SIG_verify_with_ctx_str(s, M, len(M), sig, len(sig), c, len(c), pk) == 0
ok, total, wrong = True, 0, 0
print("openssl:", ossl(["version"]).stdout.decode().strip(), "| liboqs", LIB.OQS_version().decode(), "|", platform.machine(), "| MUTANT" if MUT else "")
keys = {}
for ps in ("44", "65", "87"):
    s = LIB.OQS_SIG_new(("ML-DSA-" + ps).encode()); assert s
    meta = OQS_SIG.from_address(s); assert meta.sig_with_ctx_support
    k = os.path.join(D, "k%s.pem" % ps); assert ossl(["genpkey", "-algorithm", "ML-DSA-" + ps, "-out", k]).returncode == 0
    der = ossl(["pkey", "-in", k, "-pubout", "-outform", "DER"]).stdout
    pkl = meta.length_public_key; raw = der[-pkl:]; prefix = der[:-pkl]
    opk, osk = ctypes.create_string_buffer(pkl), ctypes.create_string_buffer(meta.length_secret_key)
    assert LIB.OQS_SIG_keypair(s, opk, osk) == 0
    oqs_der = prefix + opk.raw
    keys[ps] = (s, raw)
    rows = []
    for d, (signer, verifier) in enumerate([("openssl", "liboqs"), ("liboqs", "openssl")]):
        for i, ci in enumerate(CTXS):
            if signer == "openssl": sig = ossl_sign(k, ci)
            else:
                buf, n = ctypes.create_string_buffer(meta.length_signature), sz(0)
                assert LIB.OQS_SIG_sign_with_ctx_str(s, buf, ctypes.byref(n), M, len(M), ci, len(ci), osk) == 0; sig = buf.raw[:n.value]
            cells = ""
            for j, cj in enumerate(CTXS):
                acc = oqs_verify(s, raw, cj, sig) if verifier == "liboqs" else ossl_verify(oqs_der, cj, sig)
                total += 1; bad = (i == j) != acc; wrong += bad; ok &= not bad
                cells += "A " if acc else ". "
            rows.append("%s->%s S(ctx=%r) %s" % (signer, verifier, ci.decode(), cells))
    print("\nML-DSA-%s pk %d B sig %d B  cols = verify ctx '', id, id|env=B" % (ps, pkl, meta.length_signature))
    print("\n".join(rows))
s44 = ossl_sign(os.path.join(D, "k44.pem"), b"")
xp = [not oqs_verify(keys[ps][0], keys[ps][1], b"", s44) for ps in ("65", "87")]
print("\nML-DSA-44 sig refused by liboqs under 65/87 keys:", xp); ok &= all(xp)
print("cells", total, "wrong", wrong)
print("RESULT:", "PASS - two implementations draw the same pure-mode lines" if ok else "FALSIFIED")
sys.exit(0 if ok else 1)
