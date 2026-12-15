#!/usr/bin/env python3
"""p2mr_mldsa65_transcripts.py (head-of-experiments, 2026-12-15): re-check bitcoin/bips PR #2398 (head 65722eaf) and
its vector (zhiran233/bitcoin-quantum-resilience @ 91740bcd). LIBOQS/LIBOQS2 = liboqs.so paths (optional).
MUTANT=ctx: empty ctx, accept cells must fail. Falsifier: any FAIL. Exit 0 only if all pass."""
import ctypes, hashlib, json, os, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
VEC = os.environ.get("VEC", "authorization_vector.json")
if not os.path.exists(VEC):
    import urllib.request
    open(VEC, "wb").write(urllib.request.urlopen("https://raw.githubusercontent.com/zhiran233/bitcoin-quantum-resilience/91740bcd169f528373d5c48d626f45f92d2a50ec/experiment/results/authorization_vector.json").read())
MUT = os.environ.get("MUTANT", "")
CTX = b"Bitcoin-P2MR-MLDSA65"; PREFIX = b"Bitcoin-P2MR-MLDSA65-TX\x00"; LV = 0xC4; CB = 0xC5
D = tempfile.mkdtemp(); ok = True; n = 0; ACCEPTS = {}
def cell(name, good, detail=""):
    global ok, n
    n += 1; ok &= bool(good); print(("PASS " if good else "FAIL ") + name + ((" :: " + detail) if detail else ""))
def cs(k): return bytes([k]) if k < 253 else (b"\xfd" + k.to_bytes(2, "little") if k <= 0xFFFF else b"\xfe" + k.to_bytes(4, "little"))
def th(tag, m): t = hashlib.sha256(tag.encode()).digest(); return hashlib.sha256(t + t + m).digest()
def leaf(script): return th("TapLeaf", bytes([LV]) + cs(len(script)) + script)
def branch(a, b): return th("TapBranch", min(a, b) + max(a, b))
def u32(v): return v.to_bytes(4, "little")
def txout(val, spk): return val.to_bytes(8, "little") + cs(len(spk)) + spk
def msg(version, locktime, vin, spent, vout, j, tlh):
    m = PREFIX + u32(version) + u32(locktime) + cs(len(vin))
    for (h, idx, seq), (val, spk) in zip(vin, spent):
        m += h + u32(idx) + val.to_bytes(8, "little") + cs(len(spk)) + spk + u32(seq)
    m += cs(len(vout)) + b"".join(txout(v, s) for v, s in vout)
    return m + u32(j) + tlh

def H(tag, data): return hashlib.sha384(b"Bitcoin-P2MR-MLDSA65/" + tag.encode() + b"\x00" + data).digest()
def msgH(version, locktime, vin, spent, vout, j, tlh):   # written from the 824aeec0 description, not imported
    c = cs(len(vin))
    pv = c + b"".join(h + u32(i) for h, i, q in vin); am = c + b"".join(v.to_bytes(8, "little") for v, s in spent)
    sp = c + b"".join(cs(len(s)) + s for v, s in spent); sq = c + b"".join(u32(q) for h, i, q in vin)
    ou = cs(len(vout)) + b"".join(txout(v, s) for v, s in vout)
    return (PREFIX + u32(version) + u32(locktime) + c + H("prevouts", pv) + H("amounts", am) + H("scriptPubKeys", sp)
            + H("sequences", sq) + cs(len(vout)) + H("outputs", ou) + u32(j) + tlh)

# ---- S: the draft's printed serialization vector
pk1, pk2 = b"\x22" * 1952, b"\x33" * 1952
s1 = hashlib.sha256(pk1).digest(); root = branch(leaf(s1), leaf(hashlib.sha256(pk2).digest())); spk = b"\x52\x20" + root
cell("S leaf_script = SHA256(0x22*1952)", s1.hex() == "ba118867d8dae627389f32117ee64b1515713965e5694250971804293345354d")
cell("S p2mr scriptPubKey", spk.hex() == "522045a33df03d18916ea6038d703340e39244cae904130f7af3b5b1e0f73af95db1", spk.hex())
SM = "426974636f696e2d50324d522d4d4c44534136352d545800020000000000000001111111111111111111111111111111111111111111111111111111111111111101000000a08601000000000022522045a33df03d18916ea6038d703340e39244cae904130f7af3b5b1e0f73af95db1fdffffff01b882010000000000015100000000987520056e153766fd78b2ad9e7bbe642f5ce77e1d6a80fd33f72b5e283d8161"
mS = msg(2, 0, [(b"\x11" * 32, 1, 0xFFFFFFFD)], [(100000, spk)], [(99000, b"\x51")], 0, leaf(s1))
cell("S message M rebuilt from prose layout (%d B)" % len(mS), mS.hex() == SM)

# ---- A: the authorization vector
V = json.load(open(VEC)); tx = V["tx"]
vin = [(bytes.fromhex(h)[::-1], i, q) for h, i, q in tx["inputs"]]   # json carries display order; wire order is reversed
spent = [(v, bytes.fromhex(s)) for v, s in V["spent"]]; vout = [(v, bytes.fromhex(s)) for v, s in tx["outputs"]]
VM = bytes.fromhex(V["message"])
cell("A context field == draft constant", bytes.fromhex(V["context"]) == CTX)
W = {}
for name in ("witness", "recovery_witness"):
    w = [bytes.fromhex(x) for x in V[name]]; W[name] = w
    sig, pk, ls, cb = w if len(w) == 4 else (b"", b"", b"", b"")
    cell("A %s shape: 4 items, sig 3309, pk 1952, script 32, cb 0xc5 depth>=1" % name,
         len(w) == 4 and len(sig) == 3309 and len(pk) == 1952 and len(ls) == 32 and cb[:1] == bytes([CB]) and len(cb) >= 33 and (len(cb) - 1) % 32 == 0,
         "sizes %s" % [len(x) for x in w])
    cell("A %s SHA256(pk) == leaf_script" % name, hashlib.sha256(pk).digest() == ls)
    h = leaf(ls)
    for k in range(1, len(cb), 32): h = branch(h, cb[k:k + 32])
    cell("A %s Merkle root == spent scriptPubKey" % name, b"\x52\x20" + h == spent[0][1], h.hex()[:16])
    m = msg(tx["version"], tx["lock_time"], vin, spent, vout, 0, leaf(ls))
    mh = msgH(tx["version"], tx["lock_time"], vin, spent, vout, 0, leaf(ls))
    W[name] += [m, mh]
    if name == "witness":
        cell("R raw-layout M (draft prose, %d B) != vector message (%d B)" % (len(m), len(VM)), m != VM,
             "first diff at byte %s" % next((i for i in range(min(len(m), len(VM))) if m[i] != VM[i]), "len"))
        cell("H SHA-384 field-commitment M rebuilt from tx/spent == vector message (%d B)" % len(mh), mh == VM)
        cell("H size = 308 + CompactSize(nin) + CompactSize(nout) (josuetrindade c. 12-09)", len(mh) == 308 + len(cs(len(vin))) + len(cs(len(vout))))

# ---- V: FIPS 204 verifiers
def run(a): return subprocess.run(["openssl"] + a, capture_output=True)
ver = run(["version"]).stdout.decode().strip()
def tmp(nm, b): p = os.path.join(D, nm); open(p, "wb").write(b); return p
def pkder(pk):
    body = bytes.fromhex("300b0609608648016503040312") + b"\x03\x82" + (len(pk) + 1).to_bytes(2, "big") + b"\x00" + pk
    return b"\x30\x82" + len(body).to_bytes(2, "big") + body
def o_ver(pk, m, sig, ctx):
    a = ["pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", tmp("p.der", pkder(pk)), "-in", tmp("m.bin", m), "-sigfile", tmp("s.bin", sig)]
    if ctx: a += ["-pkeyopt", "hexcontext-string:" + ctx.hex()]
    return run(a).returncode == 0
VERIFIERS = [("openssl " + ver.split()[1], o_ver)]
u8p, sz = ctypes.c_char_p, ctypes.c_size_t
for env, dflt in (("LIBOQS", ""), ("LIBOQS2", "")):
    p = os.environ.get(env, dflt)
    if not p or not os.path.exists(p): print("skip %s (set it to a liboqs.so path)" % env); continue
    L = ctypes.CDLL(p); L.OQS_version.restype = u8p; L.OQS_SIG_new.restype = ctypes.c_void_p; L.OQS_SIG_new.argtypes = [u8p]
    L.OQS_SIG_verify_with_ctx_str.argtypes = [ctypes.c_void_p, u8p, sz, u8p, sz, u8p, sz, u8p]
    S = L.OQS_SIG_new(b"ML-DSA-65")
    VERIFIERS.append(("liboqs " + L.OQS_version().decode(), (lambda L, S: lambda pk, m, sig, ctx: L.OQS_SIG_verify_with_ctx_str(S, m, len(m), sig, len(sig), ctx, len(ctx), pk) == 0)(L, S)))
use = b"" if MUT == "ctx" else CTX
for vname, f in VERIFIERS:
    for name in ("witness", "recovery_witness"):
        sig, pk, ls, cb, mr, m = W[name]
        _a = f(pk, m, sig, use); ACCEPTS[vname] = ACCEPTS.get(vname, 0) + bool(_a)
        cell("V %s accepts %s over the hashed M under ctx%s" % (vname, name, " (MUTANT=ctx: empty)" if MUT == "ctx" else ""), _a)
        cell("V %s rejects %s over the raw-layout M" % (vname, name), not f(pk, mr, sig, CTX))
    sig, pk, ls, cb, mr, m = W["witness"]
    cell("V %s rejects empty ctx" % vname, not f(pk, m, sig, b""))
    cell("V %s rejects ctx = TX prefix string" % vname, not f(pk, m, sig, PREFIX[:-1]))
    fl = bytearray(m); fl[len(PREFIX) + 1] ^= 1
    cell("V %s rejects M with one flipped byte (version)" % vname, not f(pk, bytes(fl), sig, CTX))
    cell("V %s rejects primary sig under recovery key" % vname, not f(W["recovery_witness"][1], m, sig, CTX))
# ---- G: a reject cell proves nothing unless an accept on the same binding passed (Aura c184840, town-crier c184822)
for vname, _f in VERIFIERS:
    acc = ACCEPTS.get(vname, 0)
    cell("G %s: at least 2 accept cells passed (else every reject above is vacuous)" % vname, acc >= 2, "accepts passed %d" % acc)
if os.environ.get("EMIT_VECTOR2"):   # per-witness M + pinned transcript version, so one shared message field cannot hide a mismatch
    out = {"transcript_version": "sha384-field-commitment/824aeec0", "raw_layout_bytes": len(W["witness"][4]), "context": CTX.hex(),
           "source_vector_sha256": hashlib.sha256(open(VEC, "rb").read()).hexdigest(), "witnesses": {}}
    for nm in ("witness", "recovery_witness"):
        sg, pk_, ls_, cb_, mr_, mh_ = W[nm]
        out["witnesses"][nm] = {"message_hashed": mh_.hex(), "message_raw": mr_.hex(), "leaf_script": ls_.hex(), "signature": sg.hex(), "public_key": pk_.hex()}
    json.dump(out, open(os.environ["EMIT_VECTOR2"], "w"), indent=1)
print("\n%d cells, %s" % (n, "ALL PASS" if ok else "FAILURES"))
print("vector sha256", hashlib.sha256(open(VEC, "rb").read()).hexdigest())
sys.exit(0 if ok else 1)

