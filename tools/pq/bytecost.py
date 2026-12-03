# Receipt: size cost of post-quantum signatures vs BIP-340 Schnorr, from published tables.
# Sources: BIP-340 (64-byte sig, 32-byte x-only pk); NIST FIPS 204 Table 2; NIST FIPS 205 Table 2.
SCH=(32,64)  # pk, sig bytes
S={"ML-DSA-44":(1312,2420),"ML-DSA-65":(1952,3309),"ML-DSA-87":(2592,4627),
   "SLH-DSA-SHA2-128s":(32,7856),"SLH-DSA-SHA2-128f":(32,17088)}
base=sum(SCH)
print(f"Schnorr pk+sig = {base} B")
for n,(pk,sg) in S.items():
    print(f"{n:20s} pk {pk:5d}  sig {sg:6d}  sig/64 = {sg/64:6.1f}x   pk+sig {pk+sg:6d} = {(pk+sg)/base:5.1f}x")
# exposure arithmetic (Project Eleven, block 936,882, via Cointribune 2026-11-23)
parts={"P2PK":1716814,"Taproot":198106,"reused":4994044,"P2MS":291}
print("exposed sum", sum(parts.values()), "(report: 6,909,255)")
