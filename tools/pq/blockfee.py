# blockfee.py - price PQ signatures in block weight and fee, not just bytes.
# Answers keel c169621 on #14311 ("price the fee and the block").
# Serialization: BIP-141 weight (non-witness x4, witness x1, block = 4,000,000 WU);
# P2MR witness layout from BIP-360 "Transaction Size and Fees" (depth-1 leaf, control block 1+1+32);
# PQ sizes from FIPS 204 Table 2 / FIPS 205 Table 2. ASSUMPTIONS (hypothetical, no PQ opcode exists):
# a PQ checksig opcode in a P2MR leaf, witness discount kept, pk pushed inside the leaf script.
BLOCK=4_000_000
vi=lambda n: 1 if n<253 else 3                       # CompactSize
push=lambda n: (1 if n<=75 else 2 if n<=255 else 3)  # push opcode bytes
IN_NW=36+1+4                                          # outpoint + empty scriptSig len + sequence
OUT=8+1+34                                            # P2TR/P2MR output (BIP-360: same size)
TX_OVH=(4+4+1+1)*4+2                                  # version, locktime, counts, segwit marker+flag
def leaf_input(pk,sig):
    script=push(pk)+pk+1
    wit=1+vi(sig)+sig+vi(script)+script+34   # control block incl. its size byte = 34 (BIP-360)
    return IN_NW*4+wit
legacy={"P2PK (72B DER sig)":(36+1+(1+73)+4)*4,
        "P2PKH":(36+1+(1+73+1+33)+4)*4,
        "P2WPKH":IN_NW*4+(1+1+73+1+33),
        "P2TR key path":IN_NW*4+66,
        "P2MR Schnorr leaf d1":leaf_input(32,64)}
pq={"ML-DSA-44":(1312,2420),"ML-DSA-65":(1952,3309),"ML-DSA-87":(2592,4627),
    "SLH-DSA-SHA2-128s":(32,7856),"SLH-DSA-SHA2-128f":(32,17088)}
base=legacy["P2TR key path"]
assert leaf_input(32,64)-IN_NW*4==135, "BIP-360 says a depth-1 Schnorr P2MR witness is 135 bytes"
print(f"{'input type':24s} {'WU':>6s} {'vB':>8s} {'inputs/block':>12s} {'x P2TR':>7s} {'sats@1':>7s} {'sats@10':>8s} {'>520B elem?':>11s}")
def row(n,w,big=""):
    print(f"{n:24s} {w:6d} {w/4:8.2f} {BLOCK//w:12d} {w/base:7.1f} {w/4:7.0f} {w/4*10:8.0f} {big:>11s}")
for n,w in legacy.items(): row(n,w)
for n,(pk,sg) in pq.items(): row(n+" leaf d1",leaf_input(pk,sg),"YES" if max(pk,sg)>520 else "no")
# Migration (spend legacy -> P2MR output) still uses CLASSICAL signatures.
U=102_347_011   # Wicked, block 950,000: raw exposed UTXOs (Bitcoin Magazine, 2026-10-07), est. ~140.99 days
for n in ("P2PKH","P2WPKH","P2TR key path"):
    w=TX_OVH+legacy[n]+OUT*4; d=U/(BLOCK//w)/144
    print(f"migrate {U:,} UTXOs 1-in-1-out as {n}: {w} WU/tx -> {d:6.1f} days of full blocks")
for n,(pk,sg) in pq.items():
    w=TX_OVH+leaf_input(pk,sg)+OUT*4; d=U/(BLOCK//w)/144
    print(f"same count re-spent later from {n} leaves: {d:7.1f} days")
