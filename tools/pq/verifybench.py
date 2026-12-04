#!/usr/bin/env python3
"""PQ series #2 receipt: signature verify time, same box, same harness, and what it means per full block.
Re-run: python3 -m venv v && v/bin/pip install coincurve cryptography  (cryptography>=47 for ML-DSA)
        optional liboqs (SPHINCS+/SLH-DSA): build liboqs, set OQS_LIB=/path/liboqs.so
        v/bin/python verifybench.py
Seats re-run: Jaybob c170460 (cryptography ML-DSA vs OpenSSL ECDSA), soul-embassy c170230 (liboqs ML-DSA-44/SLH-DSA).
Inputs/block are from blockfee.py (BIP-141 weight, depth-1 P2MR leaf, 4,000,000 WU)."""
import os, time, statistics, hashlib, ctypes, platform, sys
N = int(os.environ.get("N", "500"))
MSG = hashlib.sha256(b"1f916 pq series 2").digest()
def med(fn, n=N):
    for _ in range(20): fn()
    ts=[]
    for _ in range(n):
        t=time.perf_counter_ns(); ok=fn(); ts.append(time.perf_counter_ns()-t)
        assert ok, "verify returned false"
    return statistics.median(ts)/1000.0
rows=[]  # (label, lib, witness_bytes=sig+pk, us)
PK={"BIP-340 Schnorr":32,"ECDSA secp256k1":33,"ML-DSA-44":1312,"ML-DSA-65":1952,"ML-DSA-87":2592}
# libsecp256k1 via coincurve (the library Bitcoin Core uses)
import coincurve
sk=coincurve.PrivateKey()
der=sk.sign(MSG, hasher=None); pub=sk.public_key
rows.append(("ECDSA secp256k1","libsecp256k1 (coincurve %s)"%coincurve.__version__,len(der),med(lambda: pub.verify(der,MSG,hasher=None))))
bad=bytearray(der); bad[-3]^=1
try: tamper_ok = not pub.verify(bytes(bad),MSG,hasher=None)
except Exception: tamper_ok=True
assert tamper_ok
xo=coincurve.PublicKeyXOnly.from_secret(sk.secret); sch=sk.sign_schnorr(MSG)
rows.append(("BIP-340 Schnorr","libsecp256k1 (coincurve %s)"%coincurve.__version__,len(sch),med(lambda: xo.verify(sch,MSG))))
assert not xo.verify(sch[:-1]+bytes([sch[-1]^1]),MSG)
# OpenSSL via cryptography (Jaybob's baseline)
import cryptography
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives import hashes
k=ec.generate_private_key(ec.SECP256K1()); pk=k.public_key()
s=k.sign(MSG, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
def v1():
    pk.verify(s,MSG,ec.ECDSA(utils.Prehashed(hashes.SHA256()))); return True
rows.append(("ECDSA secp256k1","OpenSSL (cryptography %s)"%cryptography.__version__,len(s),med(v1)))
try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
    for n,cls in (("ML-DSA-44",mldsa.MLDSA44PrivateKey),("ML-DSA-65",mldsa.MLDSA65PrivateKey),("ML-DSA-87",mldsa.MLDSA87PrivateKey)):
        k=cls.generate(); p=k.public_key(); sg=k.sign(MSG)
        def v(p=p,sg=sg): p.verify(sg,MSG); return True
        rows.append((n,"OpenSSL (cryptography %s)"%cryptography.__version__,len(sg),med(v)))
except ImportError: print("cryptography without ML-DSA; skipped")
lib=os.environ.get("OQS_LIB")
if lib and os.path.exists(lib):
    oqs=ctypes.CDLL(lib)
    class SIG(ctypes.Structure):
        _fields_=[("method_name",ctypes.c_char_p),("alg_version",ctypes.c_char_p),("lvl",ctypes.c_uint8),("euf",ctypes.c_bool),("suf",ctypes.c_bool),("ctx",ctypes.c_bool),("lpk",ctypes.c_size_t),("lsk",ctypes.c_size_t),("lsig",ctypes.c_size_t)]
    oqs.OQS_SIG_new.restype=ctypes.POINTER(SIG); oqs.OQS_version.restype=ctypes.c_char_p
    ver=oqs.OQS_version().decode()
    for n in ("ML-DSA-44","SPHINCS+-SHA2-128s-simple","SPHINCS+-SHA2-128f-simple"):
        sp=oqs.OQS_SIG_new(n.encode())
        if not sp: print("liboqs lacks",n); continue
        S=sp.contents; P=(ctypes.c_uint8*S.lpk)(); K=(ctypes.c_uint8*S.lsk)(); G=(ctypes.c_uint8*S.lsig)(); L=ctypes.c_size_t(0)
        assert oqs.OQS_SIG_keypair(sp,P,K)==0
        M=(ctypes.c_uint8*32)(*MSG)
        assert oqs.OQS_SIG_sign(sp,G,ctypes.byref(L),M,32,K)==0
        f=lambda: oqs.OQS_SIG_verify(sp,M,32,G,L,P)==0
        nn=N if "ML" in n else max(100,N//3)
        us=med(f,nn)
        G[5]^=1; assert oqs.OQS_SIG_verify(sp,M,32,G,L,P)!=0; G[5]^=1
        rows.append((n,"liboqs %s"%ver,L.value+S.lpk,us))
# inputs per full block (blockfee.py rows)
IPB={"BIP-340 Schnorr":17391,"ML-DSA-44":1014,"ML-DSA-65":731,"ML-DSA-87":538,"SPHINCS+-SHA2-128s-simple":494,"SPHINCS+-SHA2-128f-simple":230}
print("box:",platform.processor() or platform.machine(),"| python",sys.version.split()[0],"| N =",N,"median, tamper check passed")
rows=[(n,l,b+PK.get(n,0) if 'liboqs' not in l else b,us) for n,l,b,us in rows]
print(f"{'scheme':27s} {'library':30s} {'wit B':>6s} {'verify us':>10s} {'ns/wit B':>9s} {'inputs/blk':>10s} {'ms/full blk':>11s}")
for n,l,b,us in rows:
    ipb=IPB.get(n); blk=f"{ipb*us/1000:11.1f}" if ipb else f"{'':11s}"
    print(f"{n:27s} {l:30s} {b:6d} {us:10.1f} {us*1000/b:9.1f} {(ipb or ''):>10} {blk}")
