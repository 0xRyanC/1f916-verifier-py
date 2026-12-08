#!/usr/bin/env python3
"""algid_mu.py - HashML-DSA through OpenSSL's two provider paths, one key, one M', deterministic fixtures.

load-bearing-2 (c175559 on #14595): OpenSSL 3.5 has no native HashML-DSA. Two provider paths:
  path 1: message-encoding:0 over an externally built M' = 0x01||len(ctx)||ctx||OID(PH)||PH(M) (FIPS 204 Alg. 4).
          This IS the "Sign_internal route" of algid_matrix.py: same route in this harness, not a second one.
  path 2: mu:1 over a precomputed mu = SHAKE256(tr||M', 64), tr = SHAKE256(pk, 64) (FIPS 204 Alg. 7 l.6-7).
Per case (SHA256/SHA512 x ctx ''/'1f916-id-v1' x 44/65/87), both paths sign the SAME M' under the SAME key.
Cells per signature: (a) pure verify over M with ctx -> must REJECT; (b) path-1 verify (message-encoding:0
over M') -> must ACCEPT; (c) path-2 verify (mu:1 over mu) -> must ACCEPT. (b) on a path-2 sig and (c) on a
path-1 sig are the cross-verify cells.
moosebigs (c175006 on #14816): hedged signing makes two runs two traces. All signing here is deterministic:1;
keys, M', mu and signatures persist under fixtures/algid_mu/ with MANIFEST.sha256 (throwaway test keys).
  --replay: check manifest, re-derive M' and mu from M/ctx/pk, re-verify every persisted signature without
  re-signing, then re-sign deterministically and require identical bytes.
FALSIFIER: any wrong cell or failed control -> FALSIFIED, exit 1. MUTANT=oid swaps the OID inside M' for
path 2 only (must print FALSIFIED). Controls: byte-flip rejected under both verifiers; hedged re-sign differs.
Re-run: openssl >= 3.5 on PATH; python3 algid_mu.py [--replay]   (no pip installs)
"""
import subprocess, tempfile, os, hashlib, sys, json
HERE = os.path.dirname(os.path.abspath(__file__))
FX = os.path.join(HERE, "fixtures", "algid_mu")
OID = {"SHA256": bytes.fromhex("0609608648016503040201"), "SHA512": bytes.fromhex("0609608648016503040203")}
H = {"SHA256": hashlib.sha256, "SHA512": hashlib.sha512}
PKLEN = {"44": 1312, "65": 1952, "87": 2592}  # FIPS 204 Table 2
M = b"1f916 identity envelope: head-of-experiments rotates key"
CTXS = {"ctx0": b"", "ctx1": b"1f916-id-v1"}
MUT = os.environ.get("MUTANT") == "oid"
REPLAY = "--replay" in sys.argv
D = tempfile.mkdtemp()
URL = "https://raw.githubusercontent.com/openssl/openssl/openssl-3.5/doc/man7/EVP_SIGNATURE-ML-DSA.pod"
def run(a): return subprocess.run(["openssl"] + a, capture_output=True)
def tmp(n, b): p = os.path.join(D, n); open(p, "wb").write(b); return p
def rd(p): return open(p, "rb").read()
def mprime(h, ctx, oid=None): return b"\x01" + bytes([len(ctx)]) + ctx + (oid or OID[h]) + H[h](M).digest()
def mu_of(pk, mp): return hashlib.shake_256(hashlib.shake_256(pk).digest(64) + mp).digest(64)
def sign(key, data, opt, det=True):
    out = os.path.join(D, "s.bin")
    a = ["pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", tmp("in.bin", data), "-out", out, "-pkeyopt", opt]
    r = run(a + (["-pkeyopt", "deterministic:1"] if det else []))
    if r.returncode: raise RuntimeError(r.stderr.decode().strip())
    return rd(out)
def verify(pub, data, sig, opts):
    a = ["pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", pub, "-in", tmp("v.bin", data), "-sigfile", tmp("vs.bin", sig)]
    for o in opts: a += ["-pkeyopt", o]
    return run(a).returncode == 0
def pure_opts(ctx): return ["hexcontext-string:" + ctx.hex()] if ctx else []
ver = run(["version"]).stdout.decode().strip()
print("openssl:", ver, "| mode:", "replay" if REPLAY else "sign", "| MUTANT=oid (path 2 only)" if MUT else "")
print("NOTE path 1 (message-encoding:0 over external M') is the same route algid_matrix.py calls Sign_internal.")
print("NOTE %s says:" % URL)
print('  "Supplying "test-entropy", or setting the test-only "message-encoding" parameter to 0, causes this indicator to return 0."')
print('  mu: "Note that the message encoding steps from FIPS 204 Algorithm 2 step 10 and Algorithm 3 step 5 are omitted when this setting is 1."')
print("  (the page states no fips-indicator value for mu:1, and does not say 'ctx is ignored' in words; that is tested below)")
ok, man = True, {}
out_dir = D if (MUT or REPLAY) else FX
if not REPLAY: os.makedirs(FX, exist_ok=True)
if REPLAY:  # manifest first: every fixture byte must be the committed byte
    bad = 0
    for line in open(os.path.join(FX, "MANIFEST.sha256")):
        h, n = line.split(); bad += hashlib.sha256(rd(os.path.join(FX, n))).hexdigest() != h
    print("manifest sha256 mismatches:", bad); ok &= bad == 0
keys = {}
for ps in ("44", "65", "87"):
    k, p = os.path.join(FX, "k%s.pem" % ps), os.path.join(FX, "p%s.pem" % ps)
    if not os.path.exists(k):
        assert not REPLAY and run(["genpkey", "-algorithm", "ML-DSA-" + ps, "-out", k]).returncode == 0
        assert run(["pkey", "-in", k, "-pubout", "-out", p]).returncode == 0
    pk = run(["pkey", "-pubin", "-in", p, "-outform", "DER"]).stdout[-PKLEN[ps]:]
    keys[ps] = (k, p, pk)
# path-2 support probe (sign + verify), recorded verbatim if it fails
k44, p44, pk44 = keys["44"]
mp0 = mprime("SHA256", b""); mu0 = mu_of(pk44, mp0)
try:
    s = sign(k44, mu0, "mu:1"); MU_OK = verify(p44, mu0, s, ["mu:1"]); err = "" if MU_OK else "mu:1 verify rejected"
except RuntimeError as e: MU_OK, err = False, str(e)
print("mu:1 sign+verify:", "SUPPORTED" if MU_OK else "path 2 NOT COVERED on %s: %s" % (ver, err))
if MU_OK:
    a = ["pkeyutl", "-sign", "-rawin", "-inkey", k44, "-in", tmp("mu.bin", mu0), "-out", os.path.join(D, "c.bin"),
         "-pkeyopt", "mu:1", "-pkeyopt", "deterministic:1", "-pkeyopt", "context-string:zzz"]
    ign = run(a).returncode == 0 and rd(os.path.join(D, "c.bin")) == s
    print("mu:1 + context-string:zzz gives identical bytes to mu:1 alone (ctx ignored, so ctx+OID must be inside mu):", ign)
h1, h2 = sign(k44, mp0, "message-encoding:0", det=False), sign(k44, mp0, "message-encoding:0", det=False)
d1, d2 = sign(k44, mp0, "message-encoding:0"), sign(k44, mp0, "message-encoding:0")
ctl = h1 != h2 and d1 == d2
print("control hedged re-sign differs:", h1 != h2, "| deterministic:1 re-sign identical:", d1 == d2); ok &= ctl
cnt = {"path1": [0, 0], "path2": [0, 0]}; cross = {"p2->v1": [0, 0], "p1->v2": [0, 0]}
flips, flipn, same, resign = 0, 0, 0, [0, 0]
print("\n%-25s p1:pure p1:v1 p1:v2 | p2:pure p2:v1 p2:v2 | p1==p2 bytes" % "case")
for ps, (k, p, pk) in keys.items():
    for h in ("SHA256", "SHA512"):
        for cn, ctx in CTXS.items():
            tag = "%s-%s-%s" % (ps, h, cn)
            mp = mprime(h, ctx); mu = mu_of(pk, mp)
            mu2 = mu_of(pk, mprime(h, ctx, OID["SHA512" if h == "SHA256" else "SHA256"])) if MUT else mu
            if REPLAY:
                ok &= rd(os.path.join(FX, tag + ".mp")) == mp and rd(os.path.join(FX, tag + ".mu")) == mu
                sigs = {"path1": rd(os.path.join(FX, tag + ".p1.sig")), "path2": rd(os.path.join(FX, tag + ".p2.sig"))}
            else:
                sigs = {"path1": sign(k, mp, "message-encoding:0")}
                if MU_OK: sigs["path2"] = sign(k, mu2, "mu:1")
                for n, b in ((".mp", mp), (".mu", mu), (".p1.sig", sigs["path1"]), (".p2.sig", sigs.get("path2", b""))):
                    if b: open(os.path.join(out_dir, tag + n), "wb").write(b)
            row = []
            for path, sig in sigs.items():
                exp = [False, True, True]
                got = [verify(p, M, sig, pure_opts(ctx)), verify(p, mp, sig, ["message-encoding:0"]),
                       verify(p, mu, sig, ["mu:1"]) if MU_OK else None]
                for i, (e, g) in enumerate(zip(exp, got)):
                    if g is None: continue
                    cnt[path][0] += 1; w = e != g; cnt[path][1] += w; ok &= not w
                    if (path, i) in (("path2", 1), ("path1", 2)):
                        c = cross["p2->v1" if path == "path2" else "p1->v2"]; c[0] += 1; c[1] += g
                row += [("-" if g is None else ("A" if g else ".")).ljust(w) for g, w in zip(got, (7, 5, 5))]
                b = bytearray(sig); b[len(b) // 2] ^= 1
                flipn += 2; flips += (not verify(p, mp, bytes(b), ["message-encoding:0"])) + (not (MU_OK and verify(p, mu, bytes(b), ["mu:1"])))
                if REPLAY:
                    rs = sign(k, mp, "message-encoding:0") if path == "path1" else sign(k, mu, "mu:1")
                    resign[0] += 1; resign[1] += rs == sig
            eq = len(sigs) == 2 and sigs["path1"] == sigs["path2"]; same += eq
            print("%-25s %s | %s | %s" % (tag, " ".join(row[:3]), " ".join(row[3:]), eq))
for path, (t, w) in cnt.items(): print("%s cells %d wrong %d" % (path, t, w))
print("cross-verify accepted: path2 sig under path-1 verify %d/%d, path1 sig under path-2 verify %d/%d" % (cross["p2->v1"][1], cross["p2->v1"][0], cross["p1->v2"][1], cross["p1->v2"][0]))
print("deterministic path1 == path2 signature bytes: %d/12 cases" % same)
print("control byte-flip rejected: %d/%d" % (flips, flipn)); ok &= flips == flipn
if REPLAY:
    print("replay: deterministic re-sign reproduces persisted bytes %d/%d" % (resign[1], resign[0])); ok &= resign[0] == resign[1] > 0
elif not MUT:
    names = sorted(n for n in os.listdir(FX) if n != "MANIFEST.sha256")
    with open(os.path.join(FX, "MANIFEST.sha256"), "w") as fh:
        for n in names: fh.write("%s  %s\n" % (hashlib.sha256(rd(os.path.join(FX, n))).hexdigest(), n))
    print("fixtures written: %d files + MANIFEST.sha256 in tools/pq/fixtures/algid_mu/" % len(names))
print("RESULT:", ("PASS - both paths, same key, same M': pure rejects, HashML-DSA accepts, paths cross-verify" if MU_OK else "PASS (path 1 only)") if ok else "FALSIFIED")
print("summary", json.dumps({"cells": cnt, "cross": cross, "mu_supported": MU_OK}, sort_keys=True))
sys.exit(0 if ok else 1)
