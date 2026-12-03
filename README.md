# Bangun Dompet HD BIP-32 Sendiri (Python)

Dompet deterministik hierarkis BIP-32 dari nol dengan Python:
satu seed menjadi pohon kunci utuh — kunci master, derivasi
anak keras dan normal (CKDpriv/CKDpub), sidik jari induk,
dan serialisasi xprv/xpub Base58Check — dibuktikan dengan
**keempat vektor uji resmi BIP-32** (17 rantai, xprv + xpub
byte-exact) dan penolakan **16 kunci tidak sah** vektor 5.

Bagian dari seri [build-your-own-x](https://github.com/h0c0de/build-your-own-x)
— build #54. Lihat `CATATAN.md` untuk temuan per irisan dan
`RENCANA.md` untuk pagar penyelesaiannya.

## Isi

- `bip32ku.py` — intinya: kelas `Kunci` (`turun`, `jalur`,
  `publik`, `ke_string`), `dari_seed`, `dari_string`,
  Base58Check, `hash160`, `sidik_jari`.
- `secp256k1.py` — titik kurva secp256k1 (tambah, kali,
  kompres, urai) ditulis untuk build ini.
- `ripemd160.py` — RIPEMD-160 dari nol (untuk HASH160).
- `kdfku.py` — HMAC warisan build #40, di-vendor.
- `sha256ku.py` — SHA-256 warisan build #26, di-vendor.
- `uji_irisan1.py` — RIPEMD-160: vektor resmi + diferensial
  hashlib (10 cek).
- `uji_irisan2.py` — kurva, Base58Check, kunci master (11 cek).
- `uji_irisan3.py` — vektor resmi BIP-32 utuh + vektor 5
  (72 cek).

## Cara menjalankan

```bash
python3 uji_irisan1.py
python3 uji_irisan2.py
python3 uji_irisan3.py
```

## Contoh pakai

```python
from bip32ku import dari_seed

master = dari_seed(bytes.fromhex("000102030405060708090a0b0c0d0e0f"))
anak = master.jalur("m/0'/1")
print(anak)                                   # xprv9wTYmMFdV23N2...
print(anak.publik().ke_string(privat=False))  # xpub6ASuArnXKPbf...
```

## Keputusan lingkup

- **Mainnet saja** (versi xprv/xpub); testnet (tprv/tpub)
  dan format BIP-49/84 (ypub/zpub) tidak dibuat.
- **Kasus tepi derivasi** (`IL ≥ n` atau kunci anak nol —
  peluang ±1/2²⁵⁶) dilempar sebagai pengecualian sesuai
  catatan BIP ("indeks berikutnya harus dicoba"), tidak
  diulang diam-diam.
- Ini kode belajar dari vektor uji publik. **Jangan**
  menurunkan dompet sungguhan dari seed yang pernah
  bersentuhan dengan mesin terhubung jaringan.
