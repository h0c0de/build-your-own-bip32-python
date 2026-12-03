"""Irisan 2: secp256k1, Base58Check, dan kunci master."""
import bip32ku
import secp256k1
from bip32ku import b58cek_dekode, b58cek_enkode, dari_seed
from uji_bersama import VEKTOR

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1
    print("  ok:", pesan)


# Jangkar kurva: G terkompresi adalah konstanta terkenal, dan
# kelipatan kecil G punya nilai terbit yang tetap.
cek(secp256k1.kompres(secp256k1.G).hex()
    == "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f281"
       "5b16f81798",
    "kompres(G) = 0279be66...")
cek(secp256k1.kompres(secp256k1.kali(2)).hex()
    == "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95"
       "c709ee5",
    "kompres(2G) cocok")
cek(secp256k1.kali(secp256k1.N) is None, "n*G = tak-hingga")
cek(secp256k1.kali(secp256k1.N - 1)
    == (secp256k1.G[0], secp256k1.P - secp256k1.G[1]),
    "(n-1)*G = -G")
cek(secp256k1.dari_kompres(secp256k1.kompres(secp256k1.kali(12345)))
    == secp256k1.kali(12345), "kompres <-> urai titik konsisten")

# Base58Check: vektor klasik alamat Bitcoin dari dokumentasi.
muata = bytes.fromhex("00751e76e8199196d454941c45d1b3a323f1433bd6")
alamat = b58cek_enkode(muata)
cek(alamat == "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
    "Base58Check = alamat 1BgGZ9... yang terdokumentasi")
cek(b58cek_dekode(alamat) == muata, "Base58Check terbaca balik")
try:
    b58cek_dekode(alamat[:-1] + "J")
    cek(False, "checksum rusak harus ditolak")
except bip32ku.GalatBIP32:
    cek(True, "checksum rusak ditolak")

# Kunci master vektor 1: serialisasi penuh sudah membuktikan
# kunci privat + kode rantai sekaligus.
seed1 = bytes.fromhex(VEKTOR[0][0])
master = dari_seed(seed1)
cek(master.ke_string(privat=True) == VEKTOR[0][1][0][2],
    "master xprv vektor 1 byte-exact")
cek(master.ke_string(privat=False) == VEKTOR[0][1][0][1],
    "master xpub vektor 1 byte-exact")
cek(master.kedalaman == 0 and master.nomor == 0,
    "master: kedalaman 0, nomor 0")

print(f"IRISAN 2 LULUS: {lulus} cek")
