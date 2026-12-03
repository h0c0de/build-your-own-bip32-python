# Catatan Build 54 — Dompet HD BIP-32

## Irisan 1 — RIPEMD-160

Konsep inti: RIPEMD-160 menjalankan dua jalur MD4-bergaya
secara paralel — jalur kanan memakai lima fungsi boolean
dalam urutan terbalik dan urutan pesan/rotasi yang berbeda —
lalu mencampur kedua negara di akhir. Satu tabel rotasi saja
yang tertukar membuat semua vektor gagal total, jadi vektor
resmi makalah (termasuk sejuta 'a') adalah penjaga yang
kejam tapi adil. Diferensial 50 kasus acak melawan hashlib
(termasuk panjang batas blok 55/56/64) menutup sisanya.

Mengapa ditulis sendiri padahal hashlib menyediakannya?
Karena di banyak pemasangan OpenSSL 3 modern RIPEMD-160
masuk *legacy provider* dan bisa absen — dompet yang
bergantung padanya rapuh. Di build ini hashlib hanya wasit.

## Irisan 2 — Kurva, Base58Check, master

- Build 38 memakai kurva P-256; BIP-32 memakai **secp256k1**
  (a=0, b=7, p = 2²⁵⁶ − 2³² − 977). Mesin titiknya sama
  keluarga, konstantanya beda — jadi modul kurva ditulis
  segar di sini, bukan di-vendor, dan dijangkar ke nilai
  terbit yang paling dikenal di ekosistemnya: kompres(G)
  dan kompres(2G).
- Jebakan vendor seri ini: `sha256()` build 26 mengembalikan
  *objek* hash ala hashlib, bukan byte — dua pemanggilan
  pertama meledak TypeError sampai `.digest()` ditambahkan.
  Pelajaran lama seri: baca API modul yang di-vendor, jangan
  hafalkan dari namanya.
- Kunci master = HMAC-SHA512 berkunci literal "Bitcoin seed";
  separuh kiri jadi kunci privat, separuh kanan kode rantai.

## Irisan 3 — Derivasi penuh

Temuan konseptual terpenting BIP-32 ada di pemisahan dua
jenis anak:

- **Anak keras** mencampur kunci *privat* induk ke HMAC —
  mustahil diturunkan dari xpub. Ini yang membuat kebocoran
  xpub + satu kunci anak normal tidak merambat ke saudara
  kerasnya.
- **Anak normal** mencampur kunci *publik* induk — xpub bisa
  dititipkan ke server untuk menerbitkan alamat penerima
  tanpa kemampuan membelanjakan.

Vektor 3 dan 4 resmi ada khusus untuk memburu bug *leading
zero*: seed dan kunci yang byte depannya nol harus tetap
terserialisasi 78 byte penuh. Bahwa keempat vektor lulus
utuh (17 rantai × xprv/xpub/baca-balik = 68 cek) berarti
padding di Base58, di muatan kunci privat (awalan 00), dan
di sidik jari semuanya benar.

Vektor 5 sama berharganya: 16 cara sebuah kunci bisa rusak
— versi tertukar privat/publik, awalan kunci publik 01/04,
kedalaman 0 berinduk nonzero, kunci privat 0 atau n,
checksum rusak, titik di luar kurva — dan parser wajib
menolak semuanya. `dari_string` memeriksanya satu per satu,
bukan sekadar gagal di tengah jalan.
