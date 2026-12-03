"""Irisan 3: keempat vektor uji resmi BIP-32 utuh (semua
rantai, xprv + xpub), derivasi publik-saja, baca-balik
serialisasi, dan penolakan vektor 5."""
import bip32ku
from bip32ku import GalatBIP32, dari_seed, dari_string
from uji_bersama import TIDAK_SAH, VEKTOR

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1
    print("  ok:", pesan)


total_rantai = 0
for vi, (seed_hex, rantai) in enumerate(VEKTOR, 1):
    master = dari_seed(bytes.fromhex(seed_hex))
    for path, xpub, xprv in rantai:
        kunci = master.jalur(path) if path != "m" else master
        cek(kunci.ke_string(privat=True) == xprv,
            f"vektor {vi} {path}: xprv byte-exact")
        cek(kunci.ke_string(privat=False) == xpub,
            f"vektor {vi} {path}: xpub byte-exact")
        # Baca-balik: dari_string harus mereproduksi simpul yang
        # sama persis, termasuk sidik jari induk di anaknya.
        baca = dari_string(xprv)
        cek(baca.ke_string(privat=True) == xprv,
            f"vektor {vi} {path}: baca-balik xprv")
        baca_pub = dari_string(xpub)
        cek(baca_pub.ke_string(privat=False) == xpub,
            f"vektor {vi} {path}: baca-balik xpub")
        total_rantai += 1

# Derivasi publik-saja: dari xpub m/0' (vektor 1) turunkan anak
# normal 1 — hasilnya harus sama dengan xpub m/0'/1 resmi.
master1 = dari_seed(bytes.fromhex(VEKTOR[0][0]))
pub_keras = master1.jalur("m/0'").publik()
anak_pub = pub_keras.turun(1)
cek(anak_pub.ke_string(privat=False) == VEKTOR[0][1][2][1],
    "CKDpub dari xpub m/0' -> m/0'/1 cocok dengan vektor")
try:
    pub_keras.turun(bip32ku.HARDENED)
    cek(False, "derivasi keras dari xpub harus ditolak")
except GalatBIP32:
    cek(True, "derivasi keras dari xpub ditolak")

# Vektor 5: 16 kunci tidak sah, semua harus ditolak.
for teks in TIDAK_SAH:
    try:
        dari_string(teks)
        cek(False, f"kunci tidak sah diterima: {teks[:20]}...")
    except GalatBIP32:
        pass
cek(True, f"{len(TIDAK_SAH)} kunci vektor 5 semua ditolak")
cek(total_rantai == 17, f"total rantai teruji: {total_rantai}")

print(f"IRISAN 3 LULUS: {lulus} cek")
