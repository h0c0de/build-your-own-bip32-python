"""RIPEMD-160 dari nol — komponen build 54 (BIP-32).

Dua jalur paralel 80 langkah dengan lima fungsi boolean
berbeda arah: jalur kanan memakai fungsi dan konstanta dalam
urutan terbalik. Negara awal dan bantalan sama keluarga MD4,
panjang pesan little-endian.

API: ripemd160(data) -> digest 20 byte.
"""

import struct

__all__ = ["ripemd160"]

_H0 = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476,
       0xC3D2E1F0)
_K_KIRI = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC,
           0xA953FD4E)
_K_KANAN = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9,
            0x00000000)
_R_KIRI = (
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13)
_R_KANAN = (
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11)
_S_KIRI = (
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6)
_S_KANAN = (
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11)
_M = 0xFFFFFFFF


def _f(ronda, x, y, z):
    if ronda == 0:
        return x ^ y ^ z
    if ronda == 1:
        return (x & y) | (~x & z)
    if ronda == 2:
        return (x | ~y) ^ z
    if ronda == 3:
        return (x & z) | (y & ~z)
    return x ^ (y | ~z)


def _rol(x, n):
    return ((x << n) | (x >> (32 - n))) & _M


def _proses(h, blok):
    x = struct.unpack("<16I", blok)
    a = list(h)
    b = list(h)
    for j in range(80):
        ronda = j // 16
        t = (_rol((a[0] + _f(ronda, a[1], a[2], a[3])
                   + x[_R_KIRI[j]] + _K_KIRI[ronda]) & _M,
                  _S_KIRI[j]) + a[4]) & _M
        a = [a[4], t, a[1], _rol(a[2], 10), a[3]]
        t = (_rol((b[0] + _f(4 - ronda, b[1], b[2], b[3])
                   + x[_R_KANAN[j]] + _K_KANAN[ronda]) & _M,
                  _S_KANAN[j]) + b[4]) & _M
        b = [b[4], t, b[1], _rol(b[2], 10), b[3]]
    return (
        (h[1] + a[2] + b[3]) & _M,
        (h[2] + a[3] + b[4]) & _M,
        (h[3] + a[4] + b[0]) & _M,
        (h[4] + a[0] + b[1]) & _M,
        (h[0] + a[1] + b[2]) & _M,
    )


def ripemd160(data=b""):
    """Digest RIPEMD-160 (20 byte) dari data."""
    panjang_bit = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    bantalan = b"\x80" + b"\x00" * ((-(len(data) + 9)) % 64)
    penuh = data + bantalan + struct.pack("<Q", panjang_bit)
    h = _H0
    for i in range(0, len(penuh), 64):
        h = _proses(h, penuh[i:i + 64])
    return struct.pack("<5I", *h)
