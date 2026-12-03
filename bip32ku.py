"""Dompet HD BIP-32 dari nol — build 54 seri build-your-own-x.

Satu seed menjadi pohon kunci: setiap anak diturunkan dengan
HMAC-SHA512 berkunci kode rantai induk. Anak "keras"
(hardened, indeks >= 2^31) hanya bisa diturunkan dari kunci
privat; anak normal bisa dari kunci publik saja — sifat yang
membuat xpub aman dibagikan ke server toko.

Komponen seri yang di-vendor: HMAC (build 40, kdfku.py) dan
SHA-256 (build 26, sha256ku.py). RIPEMD-160 dan titik
secp256k1 ditulis di build ini (ripemd160.py, secp256k1.py).
"""

import kdfku
import secp256k1
from ripemd160 import ripemd160
from sha256ku import sha256

__all__ = ["GalatBIP32", "Kunci", "dari_seed", "dari_string",
           "b58enkode", "b58dekode", "hash160", "sidik_jari",
           "HARDENED"]

HARDENED = 0x80000000
_VERSI_PRIVAT = 0x0488ADE4
_VERSI_PUBLIK = 0x0488B21E
_ALFABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


class GalatBIP32(ValueError):
    """Kunci/seed/serialisasi melanggar BIP-32."""


def hash160(data):
    return ripemd160(sha256(data).digest())


def b58enkode(data):
    n = int.from_bytes(data, "big")
    keluar = ""
    while n:
        n, sisa = divmod(n, 58)
        keluar = _ALFABET[sisa] + keluar
    nol = len(data) - len(data.lstrip(b"\x00"))
    return "1" * nol + keluar


def b58cek_enkode(muata):
    cek = sha256(sha256(muata).digest()).digest()[:4]
    return b58enkode(muata + cek)


def b58dekode(teks):
    n = 0
    for ch in teks:
        if ch not in _ALFABET:
            raise GalatBIP32(f"karakter Base58 tidak sah: {ch!r}")
        n = n * 58 + _ALFABET.index(ch)
    nol = len(teks) - len(teks.lstrip("1"))
    badan = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * nol + badan


def b58cek_dekode(teks):
    mentah = b58dekode(teks)
    if len(mentah) < 5:
        raise GalatBIP32("terlalu pendek untuk Base58Check")
    muata, cek = mentah[:-4], mentah[-4:]
    if sha256(sha256(muata).digest()).digest()[:4] != cek:
        raise GalatBIP32("checksum Base58Check salah")
    return muata


def sidik_jari(kunci):
    """4 byte pertama HASH160 kunci publik terkompresi."""
    return hash160(secp256k1.kompres(kunci.titik))[:4]


class Kunci:
    """Satu simpul pohon: kunci privat (atau None), titik
    publik, kode rantai, dan metadata serialisasi."""

    def __init__(self, privat, titik, rantai, kedalaman=0,
                 induk_fp=b"\x00" * 4, nomor=0):
        if privat is not None and not (1 <= privat < secp256k1.N):
            raise GalatBIP32("kunci privat di luar 1..n-1")
        self.privat = privat
        self.titik = titik if titik is not None else \
            secp256k1.kali(privat)
        self.rantai = rantai
        self.kedalaman = kedalaman
        self.induk_fp = induk_fp
        self.nomor = nomor

    # -- derivasi ---------------------------------------------------
    def _anak_dari_hmac(self, indeks, i):
        ki = int.from_bytes(i[:32], "big")
        rantai = i[32:]
        if ki >= secp256k1.N:
            raise GalatBIP32("IL >= n (harusnya coba indeks berikut)")
        if self.privat is not None:
            anak_privat = (ki + self.privat) % secp256k1.N
            if anak_privat == 0:
                raise GalatBIP32("kunci anak nol (coba indeks berikut)")
            return Kunci(anak_privat, None, rantai,
                         self.kedalaman + 1, sidik_jari(self), indeks)
        titik = secp256k1.tambah(secp256k1.kali(ki), self.titik)
        if titik is None:
            raise GalatBIP32("titik anak tak-hingga (coba berikut)")
        return Kunci(None, titik, rantai, self.kedalaman + 1,
                     sidik_jari(self), indeks)

    def turun(self, indeks):
        """CKD: satu langkah derivasi (keras bila >= 2^31)."""
        if not (0 <= indeks <= 0xFFFFFFFF):
            raise GalatBIP32("indeks di luar 32 bit")
        if indeks >= HARDENED:
            if self.privat is None:
                raise GalatBIP32(
                    "derivasi keras butuh kunci privat")
            data = (b"\x00" + self.privat.to_bytes(32, "big")
                    + indeks.to_bytes(4, "big"))
        else:
            data = (secp256k1.kompres(self.titik)
                    + indeks.to_bytes(4, "big"))
        i = kdfku.hmac_digest(self.rantai, data, "sha512")
        return self._anak_dari_hmac(indeks, i)

    def jalur(self, teks):
        """Turun mengikuti jalur 'm/0'/1/2'...' dari kunci ini."""
        bagian = teks.split("/")
        if bagian[0] not in ("m", "M"):
            raise GalatBIP32("jalur harus diawali m")
        kunci = self
        for langkah in bagian[1:]:
            keras = langkah.endswith("'")
            indeks = int(langkah.rstrip("'"))
            kunci = kunci.turun(indeks + (HARDENED if keras else 0))
        return kunci

    def publik(self):
        return Kunci(None, self.titik, self.rantai, self.kedalaman,
                     self.induk_fp, self.nomor)

    # -- serialisasi --------------------------------------------------
    def _muata(self, privat):
        if privat:
            versi = _VERSI_PRIVAT.to_bytes(4, "big")
            data_kunci = b"\x00" + self.privat.to_bytes(32, "big")
        else:
            versi = _VERSI_PUBLIK.to_bytes(4, "big")
            data_kunci = secp256k1.kompres(self.titik)
        return (versi + bytes([self.kedalaman]) + self.induk_fp
                + self.nomor.to_bytes(4, "big") + self.rantai
                + data_kunci)

    def __str__(self):
        return b58cek_enkode(self._muata(self.privat is not None))

    def ke_string(self, privat):
        if privat and self.privat is None:
            raise GalatBIP32("tidak ada kunci privat untuk xprv")
        return b58cek_enkode(self._muata(privat))


def dari_seed(seed):
    """Kunci master dari seed (16-64 byte) via HMAC 'Bitcoin seed'."""
    if not (16 <= len(seed) <= 64):
        raise GalatBIP32("seed harus 16..64 byte")
    i = kdfku.hmac_digest(b"Bitcoin seed", seed, "sha512")
    privat = int.from_bytes(i[:32], "big")
    if privat == 0 or privat >= secp256k1.N:
        raise GalatBIP32("seed menghasilkan kunci master tidak sah")
    return Kunci(privat, None, i[32:])


def dari_string(teks):
    """Baca xprv/xpub dengan semua pemeriksaan vektor 5 BIP-32."""
    muata = b58cek_dekode(teks)
    if len(muata) != 78:
        raise GalatBIP32("panjang kunci diperluas bukan 78 byte")
    versi = int.from_bytes(muata[:4], "big")
    kedalaman = muata[4]
    induk_fp = muata[5:9]
    nomor = int.from_bytes(muata[9:13], "big")
    rantai = muata[13:45]
    data = muata[45:]
    if kedalaman == 0 and (induk_fp != b"\x00" * 4 or nomor != 0):
        raise GalatBIP32("kedalaman 0: sidik induk dan nomor "
                         "harus nol")
    if versi == _VERSI_PRIVAT:
        if data[0] != 0:
            raise GalatBIP32("muatan xprv harus diawali 00")
        privat = int.from_bytes(data[1:], "big")
        return Kunci(privat, None, rantai, kedalaman, induk_fp,
                     nomor)
    if versi == _VERSI_PUBLIK:
        if data[0] not in (2, 3):
            raise GalatBIP32("awalan kunci publik harus 02/03")
        try:
            titik = secp256k1.dari_kompres(data)
        except ValueError as e:
            raise GalatBIP32(f"kunci publik tidak sah: {e}") from e
        return Kunci(None, titik, rantai, kedalaman, induk_fp,
                     nomor)
    raise GalatBIP32(f"versi tidak dikenal: {versi:08x}")
