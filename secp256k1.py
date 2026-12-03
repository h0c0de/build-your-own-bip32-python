"""Titik kurva secp256k1 — komponen build 54 (BIP-32).

Kurva yang sama keluarganya dengan build 38 (ECDSA), beda
konstanta: y^2 = x^3 + 7 di F_p dengan p = 2^256 - 2^32 - 977.
Hanya yang dibutuhkan BIP-32: tambah, kali, serialisasi
terkompresi, dan pemeriksaan di-kurva.

API: tambah(p1, p2), kali(k, titik=G), kompres(titik),
     di_kurva(titik). Titik = (x, y) atau None (tak-hingga).
"""

__all__ = ["P", "N", "G", "tambah", "kali", "kompres", "di_kurva",
           "dari_kompres"]

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def di_kurva(titik):
    if titik is None:
        return True
    x, y = titik
    return (0 <= x < P and 0 <= y < P
            and (y * y - x * x * x - 7) % P == 0)


def tambah(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        m = (3 * x1 * x1) * pow(2 * y1, -1, P) % P
    else:
        m = (y2 - y1) * pow((x2 - x1) % P, -1, P) % P
    x3 = (m * m - x1 - x2) % P
    return x3, (m * (x1 - x3) - y1) % P


def kali(k, titik=G):
    k %= N
    hasil = None
    tambah_ = titik
    while k:
        if k & 1:
            hasil = tambah(hasil, tambah_)
        tambah_ = tambah(tambah_, tambah_)
        k >>= 1
    return hasil


def kompres(titik):
    x, y = titik
    return bytes([2 | (y & 1)]) + x.to_bytes(32, "big")


def dari_kompres(data):
    if len(data) != 33 or data[0] not in (2, 3):
        raise ValueError("bukan kunci publik terkompresi")
    x = int.from_bytes(data[1:], "big")
    if x >= P:
        raise ValueError("x di luar medan")
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if (y * y) % P != y2:
        raise ValueError("titik tidak di kurva")
    if (y & 1) != (data[0] & 1):
        y = P - y
    return x, y
