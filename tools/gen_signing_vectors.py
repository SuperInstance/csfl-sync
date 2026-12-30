#!/usr/bin/env python3
"""Independent reference for the csfl-sync SHA-512 / Ed25519 test vectors.

Everything here is computed from first principles with Python integers and
cross-checked against `hashlib`. Nothing is taken from memory or from the
Rust implementation. Run:  python3 gen_signing_vectors.py
"""
import hashlib

# ---------------------------------------------------------------- integers
def isqrt(n):
    x = 1 << ((n.bit_length() + 1) // 2)          # >= sqrt(n)
    while True:
        y = (x + n // x) // 2
        if y >= x:
            break
        x = y
    assert x * x <= n < (x + 1) ** 2
    return x


def icbrt(n):
    x = 1 << ((n.bit_length() + 2) // 3)          # >= cbrt(n)
    while True:
        y = (2 * x + n // (x * x)) // 3
        if y >= x:
            break
        x = y
    while x ** 3 > n:
        x -= 1
    while (x + 1) ** 3 <= n:
        x += 1
    assert x ** 3 <= n < (x + 1) ** 3
    return x


def primes(n):
    ps, c = [], 1
    while len(ps) < n:
        c += 1
        if all(c % q for q in ps if q * q <= c):
            ps.append(c)
    return ps


P = primes(80)
M64 = (1 << 64) - 1
# floor(sqrt(p) * 2^64) mod 2^64 == first 64 bits of frac(sqrt(p))
H0 = [isqrt(p << 128) & M64 for p in P[:8]]
# floor(cbrt(p) * 2^64) mod 2^64  == first 64 bits of frac(cbrt(p))
K = [icbrt(p << 192) & M64 for p in P]

# ---------------------------------------------------------------- SHA-512
def rotr(x, n):
    return ((x >> n) | (x << (64 - n))) & M64


def sha512_py(msg):
    h = H0[:]
    zeros = (-(len(msg) + 17)) % 128
    padded = msg + b"\x80" + b"\x00" * zeros + (len(msg) * 8).to_bytes(16, "big")
    for off in range(0, len(padded), 128):
        w = [int.from_bytes(padded[off + 8 * i: off + 8 * i + 8], "big") for i in range(16)]
        for i in range(16, 80):
            s0 = rotr(w[i - 15], 1) ^ rotr(w[i - 15], 8) ^ (w[i - 15] >> 7)
            s1 = rotr(w[i - 2], 19) ^ rotr(w[i - 2], 61) ^ (w[i - 2] >> 6)
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & M64)
        a, b, c, d, e, f, g, hh = h
        for i in range(80):
            S1 = rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41)
            ch = (e & f) ^ (~e & g)
            t1 = (hh + S1 + ch + K[i] + w[i]) & M64
            S0 = rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39)
            maj = (a & b) ^ (a & c) ^ (b & c)
            t2 = (S0 + maj) & M64
            hh, g, f, e, d, c, b, a = g, f, e, (d + t1) & M64, c, b, a, (t1 + t2) & M64
        h = [(x + y) & M64 for x, y in zip(h, [a, b, c, d, e, f, g, hh])]
    return b"".join(x.to_bytes(8, "big") for x in h)


# FIPS 180-2 example messages: 7 (resp. 14) overlapping 8-byte windows of the alphabet.
WIN = [bytes(range(ord("a") + i, ord("a") + i + 8)) for i in range(14)]
MSG56 = b"".join(WIN[:7])
MSG112 = b"".join(WIN)
assert len(MSG56) == 56 and MSG56.startswith(b"abcdefghbcdefghi") and MSG56.endswith(b"ghijklmn")
assert len(MSG112) == 112 and MSG112.endswith(b"nopqrstu")
SHA_MSGS = [
    (b"", "empty"),
    (b"abc", "abc"),
    (MSG56, "448-bit"),
    (MSG112, "896-bit"),
    (b"a" * 1_000_000, "1e6-a"),
]
print("== SHA-512 (pure python from computed constants vs hashlib)")
for msg, name in SHA_MSGS:
    mine, ref = sha512_py(msg), hashlib.sha512(msg).digest()
    assert mine == ref, name
    print(f"  {name:7s} len={len(msg):7d} {ref.hex()}")
for n in range(0, 130):                           # every padding boundary
    msg = bytes(i % 251 for i in range(n))
    assert sha512_py(msg) == hashlib.sha512(msg).digest()
print("  all lengths 0..129 match hashlib")
print("  length-series digests (msg[i] = i % 251):")
for n in [0, 1, 2, 111, 112, 113, 127, 128, 129, 143, 144, 145, 191, 192, 193, 255, 256, 1000]:
    print(f"    {n:4d} {hashlib.sha512(bytes(i % 251 for i in range(n))).hexdigest()}")

# ---------------------------------------------------------------- Ed25519 (RFC 8032)
p = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
d = (-121665 * pow(121666, p - 2, p)) % p
I = pow(2, (p - 1) // 4, p)


def xrecover(y, sign):
    xx = (y * y - 1) * pow(d * y * y + 1, p - 2, p)
    x = pow(xx, (p + 3) // 8, p)
    if (x * x - xx) % p != 0:
        x = x * I % p
    assert (x * x - xx) % p == 0
    if x == 0 and sign == 1:
        return None
    return p - x if x & 1 != sign else x


def add(P, Q):                                    # affine, with inversions
    x1, y1 = P
    x2, y2 = Q
    k = d * x1 * x2 * y1 * y2
    return ((x1 * y2 + x2 * y1) * pow(1 + k, p - 2, p) % p,
            (y1 * y2 + x1 * x2) * pow(1 - k, p - 2, p) % p)


def mul(P, e):
    Q = (0, 1)
    for bit in bin(e)[2:]:
        Q = add(Q, Q)
        if bit == "1":
            Q = add(Q, P)
    return Q


def enc(P):
    x, y = P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def decode(b):
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    assert y < p, "non-canonical"
    x = xrecover(y, b[31] >> 7)
    assert x is not None
    return (x, y)


def Hint(m):
    return int.from_bytes(hashlib.sha512(m).digest(), "little")


def expand(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]                           # secret scalar, nonce prefix


By = 4 * pow(5, p - 2, p) % p
B = (xrecover(By, 0), By)
assert enc(B) == bytes([0x58]) + b"\x66" * 31, "base point"


def publickey(seed):
    a, _ = expand(seed)
    return enc(mul(B, a))


def signature(seed, m, nonce_with_message=True):
    a, prefix = expand(seed)
    A = enc(mul(B, a))
    r = Hint(prefix + m if nonce_with_message else prefix)
    R = enc(mul(B, r))
    k = Hint(R + A + m) % L
    return R + ((r + k * a) % L).to_bytes(32, "little")


def verify(m, sig, A):
    if int.from_bytes(sig[32:], "little") >= L:
        return False
    R = decode(sig[:32])
    Ap = decode(A)
    k = Hint(sig[:32] + A + m) % L
    return add(mul(B, int.from_bytes(sig[32:], "little")), mul((-Ap[0] % p, Ap[1]), k)) == R


def xof(label, n):
    return b"".join(hashlib.sha256(label + i.to_bytes(4, "little")).digest()
                    for i in range((n + 31) // 32))[:n]


RFC = [  # RFC 8032 section 7.1, tests 1-3 (seeds and messages from the RFC)
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", ""),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "72"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7", "af82"),
]
# Typed from memory BEFORE running this script, then compared with the arithmetic.
MEMORY = {
    1: "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    2: "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    3: "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
}
MEMORY_PK = {
    1: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    2: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    3: "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
}

print("== constants")
print(f"d      = {d}")
print(f"2d     = {2 * d % p}")
print(f"sqrt-1 = {I}")
print(f"L      = {L:#x}")
print(f"C=L-2^252 = {L - 2**252:#x}")
print(f"B.x    = {B[0]}")
print(f"B.y    = {B[1]}")
print(f"p      = {p:#x}")


def limbs51(x):
    return [hex((x >> (51 * i)) & ((1 << 51) - 1)) for i in range(5)]


print("51-bit limbs (d, 2d, sqrt-1, Bx, By):")
for name, v in [("d", d), ("2d", 2 * d % p), ("I", I), ("Bx", B[0]), ("By", B[1])]:
    print(f"  {name:3s} {limbs51(v)}")

print("== RFC 8032 7.1 vectors (nonce = H(prefix || m))")
for i, (sk_hex, m_hex) in enumerate(RFC, 1):
    seed, m = bytes.fromhex(sk_hex), bytes.fromhex(m_hex)
    pk, sig = publickey(seed), signature(seed, m)
    alt = signature(seed, m, nonce_with_message=False)
    assert verify(m, sig, pk)
    print(f"  TEST {i}: sk {sk_hex}")
    print(f"          pk {pk.hex()}  memory-pk-match={pk.hex() == MEMORY_PK[i]}")
    print(f"          m  {m_hex}")
    print(f"          sg {sig.hex()}  memory-sig-match={sig.hex() == MEMORY[i]}  prefix-only-nonce-match={alt.hex() == MEMORY[i]}")

print("== csfl vectors (seed = xof(label), message = xof(label))")
for i, mlen in enumerate([1, 32, 121, 1023, 0, 517], 1):
    seed = xof(f"csfl-ed25519-seed-{i}".encode(), 32)
    m = xof(f"csfl-ed25519-msg-{i}".encode(), mlen)
    pk, sig = publickey(seed), signature(seed, m)
    assert verify(m, sig, pk)
    assert not verify(m + b"x", sig, pk)
    print(f"  V{i}: seed {seed.hex()}")
    print(f"       pk   {pk.hex()}")
    print(f"       len  {mlen}")
    print(f"       sig  {sig.hex()}")

print("== negative vectors built from V1")
seed = xof(b"csfl-ed25519-seed-1", 32)
m = xof(b"csfl-ed25519-msg-1", 1)
a, prefix = expand(seed)
pk = publickey(seed)
sig = signature(seed, m)
assert verify(m, sig, pk)
S = int.from_bytes(sig[32:], "little")
assert verify(m, sig[:32] + (S + L).to_bytes(32, "little"), pk) is False  # strict ref
# R = identity (y=1, x=0): a valid signature with r == 0 mod L
R = (1).to_bytes(32, "little")
S0 = Hint(R + pk + m) % L * a % L
assert verify(m, R + S0.to_bytes(32, "little"), pk)
R_nc = (1 + p).to_bytes(32, "little")            # same point, y >= p
assert int.from_bytes(R_nc, "little") % p == 1
print(f"  sig                 {sig.hex()}")
print(f"  R=identity,S        {R.hex()}{S0.to_bytes(32, 'little').hex()}")
print(f"  R=1+p (non-canon)   {R_nc.hex()}{S0.to_bytes(32, 'little').hex()}")
print(f"  R=p (non-canon)     {p.to_bytes(32, 'little').hex()}{(0).to_bytes(32, 'little').hex()}")
print(f"  R=identity|sign     {(1 | (1 << 255)).to_bytes(32, 'little').hex()}{(0).to_bytes(32, 'little').hex()}")
print(f"  A=p (non-canon key) {p.to_bytes(32, 'little').hex()}")
print(f"  A=1+p (non-canon)   {(1 + p).to_bytes(32, 'little').hex()}")
print(f"  S=L                 {sig[:32].hex()}{L.to_bytes(32, 'little').hex()}")
print(f"  S=2^256-1           {sig[:32].hex()}{'ff' * 32}")
print(f"  flipped R byte 0    {(int.from_bytes(sig[:32], 'little') ^ 1).to_bytes(32, 'little').hex()}{sig[32:].hex()}")
print(f"  flipped S bit 255   {sig[:32].hex()}{(int.from_bytes(sig[32:], 'little') ^ (1 << 255)).to_bytes(32, 'little').hex()}")
