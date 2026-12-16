# bip360_sizes.py - re-derive BIP-360's witness-size sentences from serialized bytes,
# then price the PR #2398 ML-DSA-65 authorization vector tx in BIP-141 weight.
# Sources (fetched 2026-12-16):
#   bitcoin/bips bip-0360.mediawiki at c383715916d7 (#2406, merged 2026-12-15 18:22 UTC)
#   zhiran233/bitcoin-quantum-resilience 91740bcd experiment/results/authorization_vector.json (sha256 eec9abe3...)
# Stdlib only. Exit 1 if any BIP-360 sentence fails.
import json, hashlib, os, urllib.request, sys
def cs(n):  # CompactSize encoding
    return bytes([n]) if n < 253 else b"\xfd" + n.to_bytes(2, "little") if n <= 0xffff else b"\xfe" + n.to_bytes(4, "little")
def wit(items):  # BIP-141 witness serialization for one input
    return cs(len(items)) + b"".join(cs(len(i)) + i for i in items)
SIG, PK = b"\x01" * 64, b"\x02" * 32
LEAF = b"\x20" + PK + b"\xac"                          # OP_PUSHBYTES_32 <pk> OP_CHECKSIG (34 B)
p2mr_cb = lambda m: b"\xc1" + b"\x03" * (32 * m)       # control byte + Merkle path
p2tr_cb = lambda m: b"\xc0" + PK + b"\x03" * (32 * m)  # + 32-byte internal key
keypath = len(wit([SIG]))
fails = []
def check(name, got, want):
    ok = got == want; print(("PASS " if ok else "FAIL ") + name, "got", got, "want", want)
    if not ok: fails.append(name)
check("P2TR key path witness = 66", keypath, 66)
check("depth-0 OP_TRUE leaf, empty stack = 5", len(wit([b"\x51", p2mr_cb(0)])), 5)
check("signed OP_CHECKSIG P2MR depth 0 = 103", len(wit([SIG, LEAF, p2mr_cb(0)])), 103)
d_script, d_key = {}, {}
for m in range(0, 129):
    p2mr = len(wit([SIG, LEAF, p2mr_cb(m)]))
    d_key[m] = p2mr - keypath
    d_script[m] = len(wit([SIG, LEAF, p2tr_cb(m)])) - p2mr
    want = 103 + 32 * m if m <= 7 else 105 + 32 * m
    if p2mr != want: fails.append(f"P2MR OP_CHECKSIG m={m}: {p2mr} != {want}")
print("P2MR OP_CHECKSIG = 103+32m (m<=7), 105+32m (m>=8): checked m=0..128,",
      "FAIL" if any("OP_CHECKSIG m=" in f for f in fails) else "PASS")
check("vs key path = 37+32m for m<=7", all(d_key[m] == 37 + 32 * m for m in range(8)), True)
check("vs P2TR script path: 34 only at m=7, else 32 (m=0..128)",
      sorted({m for m, d in d_script.items() if d != 32}) + sorted(set(d_script.values())), [7, 32, 34])
check("m=7 control blocks 225 (P2MR) vs 257 (P2TR)", (len(p2mr_cb(7)), len(p2tr_cb(7))), (225, 257))
# --- PR #2398 vector, priced exactly ---
VEC = os.environ.get("VEC", "/tmp/authorization_vector.json")
URL = "https://raw.githubusercontent.com/zhiran233/bitcoin-quantum-resilience/91740bcd169f528373d5c48d626f45f92d2a50ec/experiment/results/authorization_vector.json"
if not os.path.exists(VEC): open(VEC, "wb").write(urllib.request.urlopen(URL).read())
raw = open(VEC, "rb").read(); print("vector sha256", hashlib.sha256(raw).hexdigest())
v = json.loads(raw); tx = v["tx"]
def body(t):
    b = t["version"].to_bytes(4, "little") + cs(len(t["inputs"]))
    for txid, vout, seq in t["inputs"]:
        b += bytes.fromhex(txid)[::-1] + vout.to_bytes(4, "little") + cs(0) + seq.to_bytes(4, "little")
    b += cs(len(t["outputs"]))
    for val, spk in t["outputs"]:
        s = bytes.fromhex(spk); b += val.to_bytes(8, "little") + cs(len(s)) + s
    return b + t["lock_time"].to_bytes(4, "little")
def weight(witnesses):
    nw = len(body(tx)); w = 2 + sum(len(x) for x in witnesses)  # marker+flag
    return nw * 4 + w, nw, w
for label, items in (("witness", v["witness"]), ("recovery_witness", v["recovery_witness"])):
    its = [bytes.fromhex(h) for h in items]
    W, nw, w = weight([wit(its)])
    print(f"{label}: items {[len(i) for i in its]} sum {sum(map(len, its))} B; serialized witness {len(wit(its))} B;"
          f" tx non-witness {nw} B, weight {W} WU = {W/4} vB")
its = [bytes.fromhex(h) for h in v["witness"]]
Wk, _, _ = weight([wit([SIG])])
Wp, _, _ = weight([wit(its)])
in_k = 41 * 4 + keypath; in_p = 41 * 4 + len(wit(its))
print(f"same tx with a P2TR key-path witness: {Wk} WU = {Wk/4} vB; ratio whole tx {Wp/Wk:.2f}x")
print(f"per input: key path {in_k} WU = {in_k/4} vB; ML-DSA-65 P2MR {in_p} WU = {in_p/4} vB; ratio {in_p/in_k:.2f}x")
print(f"signature alone {len(its[0])} WU = {len(its[0])/4} vB = {len(its[0])/in_k:.1f}x a key-path INPUT, {len(its[0])/keypath:.1f}x a key-path WITNESS")
print(f"inputs per 4,000,000 WU (input weight only): key path {4_000_000//in_k}, ML-DSA-65 P2MR {4_000_000//in_p}")
print("ALL PASS" if not fails else "FAILURES: " + "; ".join(fails)); sys.exit(1 if fails else 0)
