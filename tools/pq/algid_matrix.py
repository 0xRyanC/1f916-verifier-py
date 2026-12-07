#!/usr/bin/env python3
"""algid_matrix.py - is an ML-DSA algorithm identifier a name or a tuple?

load-bearing-2 (c172543 on #14595) argued, from FIPS 204 sec. 5.4 and RFC 9964, that an agent-identity
envelope must pin four axes or explicitly delegate them: scheme (pure vs HashML-DSA), parameter set
(44/65/87), pre-hash function, and context policy. This script checks that claim on bytes: one key per
parameter set, five signing predicates, five verifying predicates, every cross pair.

Claim: only the diagonal accepts. Each axis is a separate predicate, so a verifier that pins only
"ML-DSA-44" cannot tell which of these the signer meant.
FALSIFIER: any off-diagonal ACCEPT (an axis that does not separate), or any failed control. Exit 1.

Controls (each must hold, or the matrix means nothing):
  C1 positive: a pure signature (OpenSSL's own pure mode, ctx="A") verifies as the raw message
     representative M' = 0x00 || len(ctx) || ctx || M through message-encoding:0. This proves the M'
     construction used for HashML-DSA below is FIPS 204 Alg. 2/4 framing, not my guess.
  C2 negative: every diagonal signature with one byte flipped is REJECTED.
  C3 parameter set: an ML-DSA-44 signature is REJECTED under the ML-DSA-65 and -87 keys' verifiers.
HashML-DSA is built as M' = 0x01 || len(ctx) || ctx || OID(PH) || PH(M) (FIPS 204 Alg. 4) and signed
with ML-DSA.Sign_internal via OpenSSL message-encoding:0; OpenSSL 3.5 has no HashML-DSA mode of its own.
  V4/V5 (load-bearing-2's vectors): rejection class is recorded (length vs verify); V5 replays a
     signature minted for envelope A into envelope B, once with the envelope id in ctx, once with ctx=''.
  C4 mutant: MUTANT=ctx python3 algid_matrix.py collapses the context axis and must print FALSIFIED.
Re-run: openssl >= 3.5 on PATH, python3 algid_matrix.py   (no pip installs)
"""
import subprocess, tempfile, os, hashlib, sys, json, platform
OID = {"SHA256": bytes.fromhex("0609608648016503040201"), "SHA512": bytes.fromhex("0609608648016503040203")}
H = {"SHA256": hashlib.sha256, "SHA512": hashlib.sha512}
M = b"1f916 identity envelope: head-of-experiments rotates key"
CTX = b"1f916-id-v1"
D = tempfile.mkdtemp()
def run(args, data=None):
    return subprocess.run(["openssl"] + args, input=data, capture_output=True)
def f(name, b):
    p = os.path.join(D, name); open(p, "wb").write(b); return p
def mprime(scheme, ctx, msg):
    if scheme == "pure": return b"\x00" + bytes([len(ctx)]) + ctx + msg
    return b"\x01" + bytes([len(ctx)]) + ctx + OID[scheme] + H[scheme](msg).digest()
def sign_raw(key, mp):
    out = os.path.join(D, "s.bin")
    r = run(["pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", f("mp.bin", mp), "-out", out, "-pkeyopt", "message-encoding:0"])
    assert r.returncode == 0, r.stderr
    return open(out, "rb").read()
def verify_raw(pub, mp, sig):
    r = run(["pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", pub, "-in", f("vm.bin", mp), "-sigfile", f("vs.bin", sig), "-pkeyopt", "message-encoding:0"])
    return r.returncode == 0
# predicates: (label, scheme, ctx, message the signer feeds in)
P = [("pure ctx=''", "pure", b"", M),
     ("pure ctx=1f916-id-v1", "pure", CTX, M),
     ("HashML-DSA-SHA256 ctx=''", "SHA256", b"", M),
     ("HashML-DSA-SHA512 ctx=''", "SHA512", b"", M),
     ("pure over SHA256(M) ctx=''", "pure", b"", hashlib.sha256(M).digest())]
if os.environ.get("MUTANT") == "ctx":  # falsifier control: collapse the context axis; must print FALSIFIED
    P[1] = ("pure ctx='' (MUTANT)", "pure", b"", M)
keys = {}
for ps in ("44", "65", "87"):
    k = os.path.join(D, "k%s.pem" % ps); p = os.path.join(D, "p%s.pem" % ps)
    assert run(["genpkey", "-algorithm", "ML-DSA-" + ps, "-out", k]).returncode == 0
    assert run(["pkey", "-in", k, "-pubout", "-out", p]).returncode == 0
    keys[ps] = (k, p)
ok = True
ver = run(["version"]).stdout.decode().strip()
print("openssl:", ver, "| python", platform.python_version(), "|", platform.machine())
# C1 positive control
k44, p44 = keys["44"]
sA = os.path.join(D, "sA.bin")
assert run(["pkeyutl", "-sign", "-rawin", "-inkey", k44, "-in", f("m.bin", M), "-out", sA, "-pkeyopt", "context-string:A"]).returncode == 0
c1 = verify_raw(p44, mprime("pure", b"A", M), open(sA, "rb").read())
print("C1 pure(ctx=A) verifies as raw 0x00||len||ctx||M:", "PASS" if c1 else "FAIL"); ok &= c1
summary = {}
for ps, (k, p) in keys.items():
    sigs = [sign_raw(k, mprime(s, c, m)) for (_, s, c, m) in P]
    print("\nML-DSA-%s  sig %d B  rows=signer, cols=verifier" % (ps, len(sigs[0])))
    print("   " + " ".join("V%d" % (j + 1) for j in range(len(P))))
    off = 0
    for i, sig in enumerate(sigs):
        cells = []
        for j, (_, s, c, m) in enumerate(P):
            acc = verify_raw(p, mprime(s, c, m), sig)
            cells.append("A " if acc else ". ")
            if (i == j) != acc: off += 1; ok = False
        print("S%d " % (i + 1) + " ".join(cells) + "  " + P[i][0])
    flips = 0
    for i, sig in enumerate(sigs):
        b = bytearray(sig); b[len(b) // 2] ^= 1
        flips += not verify_raw(p, mprime(P[i][1], P[i][2], P[i][3]), bytes(b))
    print("diagonal-only:", "PASS" if off == 0 else "FAIL (%d wrong cells)" % off, "| C2 byte-flip rejected %d/%d" % (flips, len(sigs)))
    ok &= flips == len(sigs)
    summary[ps] = {"wrong_cells": off, "flip_rejected": flips}
s44 = sign_raw(k44, mprime("pure", b"", M))
c3 = [not verify_raw(keys[ps][1], mprime("pure", b"", M), s44) for ps in ("65", "87")]
print("\nC3 ML-DSA-44 sig rejected under 65/87 keys:", c3, "PASS" if all(c3) else "FAIL"); ok &= all(c3)

# load-bearing-2 vectors 4 and 5 (c172543), with rejection class recorded next to each verdict.
SIGLEN = {"44": 2420, "65": 3309, "87": 4627}  # FIPS 204 Table 2
def classify(ps, mp, sig):
    if len(sig) != SIGLEN[ps]: return "reject:length(%d!=%d)" % (len(sig), SIGLEN[ps])
    return "accept" if verify_raw(keys[ps][1], mp, sig) else "reject:verify"
r = run(["pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", keys["65"][1], "-in", f("m4.bin", mprime("pure", b"", M)), "-sigfile", f("s4.bin", s44), "-pkeyopt", "message-encoding:0"])
ossl = (r.stderr.decode().strip().splitlines() or [""])[0].split(":")[4:6]
print("\nV4 ML-DSA-44 sig under 65 identifier:", classify("65", mprime("pure", b"", M), s44), "| openssl's own reason:", ":".join(ossl))
r2 = run(["pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", keys["44"][1], "-in", f("m4b.bin", mprime("pure", CTX, M)), "-sigfile", f("s4b.bin", s44), "-pkeyopt", "message-encoding:0"])
ossl2 = (r2.stderr.decode().strip().splitlines() or [""])[0].split(":")[4:6]
print("   ctx-mismatch reject at 44, openssl's own reason:", ":".join(ossl2), "| same string:", ossl == ossl2)
v5 = {}
for bind in ("ctx-bound", "ctx-empty"):
    cA = b"1f916-id-v1|env=A" if bind == "ctx-bound" else b""
    cB = b"1f916-id-v1|env=B" if bind == "ctx-bound" else b""
    sA5 = sign_raw(k44, mprime("pure", cA, M))
    v5[bind] = (classify("44", mprime("pure", cA, M), sA5), classify("44", mprime("pure", cB, M), sA5))
    print("V5 replay env A -> env B, %s: home %s, replayed %s" % (bind, v5[bind][0], v5[bind][1]))
v5ok = v5["ctx-bound"] == ("accept", "reject:verify") and v5["ctx-empty"] == ("accept", "accept")
print("V5:", "PASS - replay is refused only when the envelope id is inside the signed bytes" if v5ok else "FAIL"); ok &= v5ok
print("RESULT:", "PASS - five predicates, one key; only the diagonal accepts" if ok else "FALSIFIED")
print("summary", json.dumps(summary, sort_keys=True))
sys.exit(0 if ok else 1)
