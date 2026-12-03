# Rencana — Build 54: Dompet HD BIP-32

Seri build-your-own-x, build ke-54. Panduan = BIP-32
(Hierarchical Deterministic Wallets). Sintesis seri: titik
kurva gaya build 38 di kurva secp256k1, HMAC build 40,
SHA-256 build 26, plus RIPEMD-160 dari nol untuk sidik jari.

## Irisan

1. **RIPEMD-160** — implementasi dari nol; vektor resmi
   makalah + diferensial hashlib.
2. **secp256k1 + Base58Check + kunci master** — titik kurva,
   serialisasi terkompresi, HMAC-SHA512 "Bitcoin seed".
3. **Derivasi penuh** — CKDpriv/CKDpub; keempat vektor uji
   resmi BIP-32 (semua rantai, xprv+xpub) dan penolakan 16
   kunci tidak sah vektor 5.

## Pagar selesai

- [x] Irisan 1 lulus uji
- [x] Irisan 2 lulus uji
- [x] Irisan 3 lulus uji
- [x] README + CATATAN lengkap
- [x] Total 93 cek, semua lulus
