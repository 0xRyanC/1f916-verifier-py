#!/usr/bin/env python3
"""liboqs_ladder.py - which liboqs releases export a non-OpenSSL HashML-DSA signer or encoder, and do they agree with NIST?

Asked on #15140 (Jaybob c178976, and the post's own item 2): report liboqs 0.15 and 0.16.
For each shared library passed in, print:
  - OQS_version
  - whether the 12 pqcrystals_ml_dsa_{44,65,87}_{ref,avx2}_{signature,verify}_internal symbols are exported
    (the pq-crystals HashML-DSA route used by sections A/B/P/C of hashmldsa_xlib.py)
  - whether the 12 PQCP_MLDSA_NATIVE_MLDSA{44,65,87}_{C,X86_64}_{signature,verify}_pre_hash_internal symbols are
    exported (mldsa-native's own HashML-DSA encoder, section N)
  - whether the public ML-DSA-xx-extmu names open (section X)
Then, for each library that exports either internal route, run tools/pq/hashmldsa_xlib.py against it and print
the section results. Libraries that export neither make hashmldsa_xlib.py exit 2; that is reported, not hidden.

Usage:
  LIBOQS_LADDER="/path/0.14/liboqs.so /path/0.15/liboqs.so /path/0.16/liboqs.so /path/0.17/liboqs.so" \
      python3 tools/pq/liboqs_ladder.py
Build recipe (release tarballs of open-quantum-safe/liboqs, shared library, library only):
  cmake -S . -B b -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON && cmake --build b
FALSIFIER: the ladder is wrong if a release you build disagrees with the row printed for its OQS_version, or if a
  library that exports a route fails a NIST or same-key cell in hashmldsa_xlib.py.
ABI NOTE: liboqs 0.16's mldsa-native pre-hash sign takes an extra size_t *siglen and its verify takes (sig, siglen);
  0.17 dropped both. Calling 0.16 with the 0.17 signature returns failure on every cell, which looks like a
  disagreement and is not one. hashmldsa_xlib.py picks the ABI from OQS_version.
  For each 0.16 row the ladder also runs MUTANT=abi (the 0.17 shape forced on 0.16) and requires it to fail, so the
  0/45 mismatch is a labelled control in the transcript, not a remembered anecdote.
"""
import ctypes, os, subprocess, sys, json
HERE = os.path.dirname(os.path.abspath(__file__))
XLIB = os.path.join(HERE, "hashmldsa_xlib.py")
libs = os.environ.get("LIBOQS_LADDER", "").split()
if not libs:
    print(__doc__); sys.exit(2)
PQ = ["pqcrystals_ml_dsa_%s_%s_%s_internal" % (p, i, k) for p in ("44", "65", "87") for i in ("ref", "avx2") for k in ("signature", "verify")]
MN = ["PQCP_MLDSA_NATIVE_MLDSA%s_%s_%s_pre_hash_internal" % (p, i, k) for p in ("44", "65", "87") for i in ("C", "X86_64") for k in ("signature", "verify")]
rows = []
for path in libs:
    L = ctypes.CDLL(path); L.OQS_version.restype = ctypes.c_char_p
    L.OQS_SIG_new.restype = ctypes.c_void_p; L.OQS_SIG_new.argtypes = [ctypes.c_char_p]
    v = L.OQS_version().decode()
    pq = sum(hasattr(L, n) for n in PQ); mn = sum(hasattr(L, n) for n in MN)
    ext = sum(bool(L.OQS_SIG_new(("ML-DSA-%s-extmu" % p).encode())) for p in ("44", "65", "87"))
    rows.append({"path": path, "version": v, "pqcrystals_internal": pq, "mldsa_native_pre_hash": mn, "extmu_public": ext})
print("liboqs ladder: exported HashML-DSA routes (counts out of 12 symbols, extmu out of 3 names)")
print("version  pqcrystals_*_internal  mldsa-native pre_hash  ML-DSA-extmu public")
for r in rows:
    print("%-8s %14d/12 %20d/12 %14d/3" % (r["version"], r["pqcrystals_internal"], r["mldsa_native_pre_hash"], r["extmu_public"]))
donor = next((r["path"] for r in rows if r["pqcrystals_internal"] == 12), None)
bad = 0
print("\nruns of hashmldsa_xlib.py")
for r in rows:
    env = dict(os.environ); env.pop("MUTANT", None)
    if r["pqcrystals_internal"] == 12:
        env["LIBOQS"] = r["path"]; env["LIBOQS2"] = r["path"]
        role = "LIBOQS=this (pq-crystals route)"
    elif r["mldsa_native_pre_hash"] == 12 and donor:
        env["LIBOQS"] = donor; env["LIBOQS2"] = r["path"]
        role = "LIBOQS2=this (mldsa-native route), LIBOQS=%s" % next(d["version"] for d in rows if d["path"] == donor)
    else:
        print("%-8s no internal HashML-DSA route exported; not run" % r["version"]); continue
    p = subprocess.run([sys.executable, XLIB], env=env, capture_output=True, text=True)
    summ = [l for l in p.stdout.splitlines() if l.startswith("summary")]
    s = json.loads(summ[-1][len("summary "):]) if summ else None
    if s is None:
        print("%-8s %s: exit %d, no summary: %s" % (r["version"], role, p.returncode, (p.stdout + p.stderr).strip().splitlines()[-1:]))
        bad += p.returncode != 2; continue
    n = s.get("N"); x = s.get("X")
    print("%-8s %s: exit %d, A det %d/%d, A non-det %d/%d, B %d/%d, P %d/%d, X %s, N %s, fails %d" % (
        r["version"], role, p.returncode, *s["A"]["det"], *s["A"]["nondet"], *s["B"], *s["P"],
        "n/a" if not x else "nist %d/%d same-key %d/%d" % (x["nist_det_verify"][1], x["nist_det_verify"][0], x["same_key"][1], x["same_key"][0]),
        "n/a" if not n else "nist det %d/%d non-det %d/%d same-key %d/%d 256-refused %s" % (
            n["nist_det_bytes"][1], n["nist_det_bytes"][0], n["nist_nondet"][1], n["nist_nondet"][0],
            n["same_key_bytes"][1], n["same_key_bytes"][0], n["ctx256_refused"]),
        s["fails"]))
    bad += p.returncode != 0
    if r["version"].startswith("0.16.") and n:
        # labelled ABI-mismatch control: the same 0.16 build called with the 0.17 pre-hash signature must fail N
        env2 = dict(env); env2["MUTANT"] = "abi"
        q = subprocess.run([sys.executable, XLIB], env=env2, capture_output=True, text=True)
        sq = [l for l in q.stdout.splitlines() if l.startswith("summary")]
        m = json.loads(sq[-1][len("summary "):]).get("N") if sq else None
        expect = q.returncode == 1 and m is not None and m["nist_det_bytes"][1] == 0 and m["same_key_bytes"][1] == 0
        print("%-8s ABI-mismatch control (MUTANT=abi, 0.17 call shape on 0.16): exit %d, N nist det %s same-key %s -> %s" % (
            r["version"], q.returncode, "%d/%d" % (m["nist_det_bytes"][1], m["nist_det_bytes"][0]) if m else "?",
            "%d/%d" % (m["same_key_bytes"][1], m["same_key_bytes"][0]) if m else "?",
            "fails as expected (a wrong ABI reads as disagreement)" if expect else "UNEXPECTED: the control did not fail"))
        bad += not expect
print("\nRESULT:", "PASS" if bad == 0 else "FALSIFIED (%d runs failed)" % bad)
sys.exit(0 if bad == 0 else 1)
