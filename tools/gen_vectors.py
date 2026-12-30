#!/usr/bin/env python3
"""Independently compute the reference vectors hard-coded in the unit tests.

Every constant the Rust tests assert against comes from here (or from
Python's hashlib), never from memory. Run this after changing any primitive:

    python3 tools/gen_vectors.py
"""
import hashlib

M64 = (1 << 64) - 1


def splitmix64(seed, n):
    s, out = seed, []
    for _ in range(n):
        s = (s + 0x9E3779B97F4A7C15) & M64
        z = s
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & M64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & M64
        out.append(z ^ (z >> 31))
    return out


def rotl(x, k, w=32):
    return ((x << k) | (x >> (w - k))) & ((1 << w) - 1)


def xoshiro128pp(seed, n):
    a, b = splitmix64(seed, 2)
    s = [a & 0xFFFFFFFF, a >> 32, b & 0xFFFFFFFF, b >> 32]
    out = []
    for _ in range(n):
        out.append((rotl((s[0] + s[3]) & 0xFFFFFFFF, 7) + s[0]) & 0xFFFFFFFF)
        t = (s[1] << 9) & 0xFFFFFFFF
        s[2] ^= s[0]; s[3] ^= s[1]; s[1] ^= s[2]; s[0] ^= s[3]; s[2] ^= t
        s[3] = rotl(s[3], 11)
    return out


def crc16_ccitt_false(data):
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


print("SplitMix64(0)[0..5] =", [f"0x{v:016X}" for v in splitmix64(0, 5)])
print("SplitMix64(1)[0]    = 0x%016X" % splitmix64(1, 1)[0])
print("Xoshiro128++(42)    =", [f"0x{v:08X}" for v in xoshiro128pp(42, 4)])
print("Xoshiro128++(0xC0FFEE) =", [f"0x{v:08X}" for v in xoshiro128pp(0xC0FFEE, 2)])
for msg in [b"", b"abc", b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            bytes(range(0, 100))]:
    print(f"sha256({msg[:12]!r}...) = {hashlib.sha256(msg).hexdigest()}")
print("crc16/ccitt-false('123456789') = 0x%04X  (check value 0x29B1)" % crc16_ccitt_false(b"123456789"))
print("crc16('abc') = 0x%04X  crc16('') = 0x%04X" % (crc16_ccitt_false(b"abc"), crc16_ccitt_false(b"")))
