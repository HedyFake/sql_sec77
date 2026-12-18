<h1 align="center">Security77-Injection</h1>
<p align="center"><b>Fast + Thorough SQL Injection Scanner</b><br>
Cepat seperti <code>psqli-pro</code> · Lengkap seperti <code>sqlmap</code></p>

```
 ____                       _ _         _____ _____
/ ___|  ___  ___ _   _ _ __(_) |_ _   _|___  |___  |
\___ \ / _ \/ __| | | | '__| | __| | | |  / /   / /
 ___) |  __/ (__| |_| | |  | | |_| |_| | / /   / /
|____/ \___|\___|\__,_|_|  |_|\__|\__, |/_/   /_/   INJECTION
                                  |___/
```

> ⚠️ **LEGAL — WAJIB DIBACA.** Alat ini **hanya** untuk pengujian keamanan yang **SAH**:
> aset milik sendiri, atau target dengan **IZIN TERTULIS** (pentest, bug-bounty, lab, CTF).
> Mengakses/menguji sistem tanpa izin melanggar hukum. Segala risiko & tanggung jawab ada
> pada pengguna. Lihat [`AUTHORIZATION.md`](AUTHORIZATION.md).

---

## ✨ Kenapa tool ini?

Dibangun dengan **engine Python satu sesi HTTP keep-alive + threading** — jadi **lebih cepat**
dari tool bash yang men-spawn `curl` tiap request (hemat handshake TCP/TLS), **sekaligus** punya
mesin deteksi selengkap sqlmap (error/boolean/time/union + fingerprint + enumerasi).

Headline: **deteksi teliti** mulai dari *blank page*, warning PHP (`Warning: mysql_fetch_assoc() expects ...`),
sampai error verbose puluhan DBMS.

## 🔥 Fitur

**Deteksi (5 teknik, seperti sqlmap):**
- **Error-based** — cocokkan respons ke ratusan signature error dari **40+ DBMS** (`data/errors.json`)
- **Boolean-based blind** — bandingkan kemiripan halaman `AND 1=1` vs `AND 1=2` (pakai `difflib`)
- **Time-based blind** — konfirmasi **diferensial 2 delay** (anti false-positive endpoint lambat)
- **UNION query** — hitung kolom via `ORDER BY`, cari kolom yang tampil
- **Stacked queries** (deteksi)
- **Heuristik blank-page** — tangkap halaman yang kosong/berubah drastis saat disisipi kutip

**Fingerprint & enumerasi (bukti/asesmen):**
- Fingerprint DBMS (MySQL/MariaDB, PostgreSQL, MSSQL, Oracle, SQLite, dll)
- `--banner --current-user --current-db --hostname`
- `--dbs --tables --columns --dump` (`-D`, `-T`, `-C`)
- 3 metode baca otomatis: **UNION → error-based (paging) → blind (binary-search bit demi bit)**

**Kecepatan & evasion:**
- Multi-thread (`--threads`), keep-alive, retry, timeout, delay
- **Mode `--blitz`** — heuristik super cepat untuk daftar URL besar (gaya psqli-pro)
- **Blitz pure-curl** (tanpa Python) lewat `security77.sh blitz-bash`
- **WAF/IPS detection** (`data/waf.json`) + **18 tamper** bypass (`data/tamper.py`)
- Random User-Agent, proxy, cookie/header kustom, prefix/suffix kustom

**Titik injeksi:**
- Parameter GET & POST, Cookie, Header (mis. User-Agent)
- Path `.php/.html` berangka (gaya psqli-pro), dan **marker kustom `*`**
- Mode **crawl** 1 situs untuk menemukan parameter

> Catatan sadar-desain: tool ini **tidak** menyertakan auto-dorking/search-engine harvesting
> atau reverse-IP untuk "mencari korban" acak (itu mass-targeting). Target selalu Anda suplai
> sendiri (URL/list/crawl satu situs) sesuai cakupan izin Anda.

## 📦 Instalasi

```bash
# butuh: python3 + requests, dan curl (untuk blitz pure-bash)
pip install -r requirements.txt          # atau: pip install requests
chmod +x security77.sh security77.py
```

## 🚀 Pemakaian cepat

```bash
# menu interaktif (paling mudah)
./security77.sh

# --- atau langsung CLI ---
# scan 1 URL, auto semua teknik
python3 security77.py -u "http://site/produk.php?id=1" --level 2 --thorough -v

# ambil banner + database saat ini
python3 security77.py -u "http://site/produk.php?id=1" --banner --current-db --current-user

# daftar database → tabel → dump
python3 security77.py -u "http://site/produk.php?id=1" --dbs
python3 security77.py -u "http://site/produk.php?id=1" -D tokodb --tables
python3 security77.py -u "http://site/produk.php?id=1" -D tokodb -T users -C username,password --dump

# POST / cookie
python3 security77.py -u "http://site/login.php" --data "user=a&id=1" --banner
python3 security77.py -u "http://site/x.php?id=1" --cookie "PHPSESSID=abc; role=guest" --level 3

# mass scan cepat (blitz) dari daftar URL
python3 security77.py -m targets.txt --blitz --threads 20
./security77.sh blitz-bash targets.txt          # versi pure-curl, tanpa python

# bypass WAF
python3 security77.py -u "http://site/x.php?id=1" --tamper space2comment,versionedcomment,randomcase --random-agent

# titik injeksi kustom dengan '*'
python3 security77.py -u "http://site/x.php?id=1*&cat=2"

# crawl lalu scan
python3 security77.py -u "http://site/" --crawl
```

## ⚙️ Opsi penting

| Opsi | Arti |
|------|------|
| `--level 1..5` | makin tinggi makin banyak boundary diuji (lebih teliti, lebih lambat) |
| `--risk 1..3` | tingkat agresivitas payload |
| `--technique BEUTS` | pilih teknik: **B**oolean **E**rror **U**nion **T**ime **S**tacked |
| `--thorough` | uji semua teknik walau sudah ketemu satu |
| `--dbms NAMA` | paksa DBMS (mis. `--dbms "Microsoft SQL Server"`) |
| `--sleep N` | durasi delay time-based (detik) |
| `--threads N` | jumlah worker paralel |
| `--tamper a,b,c` | rantai tamper WAF-bypass (`--list-tamper` untuk daftar) |
| `--prefix/--suffix` | boundary injeksi manual |
| `-v` | verbose (tampilkan payload & progres blind) |
| `--output-dir DIR` | folder hasil (default `output/`) |

Hasil tersimpan di `output/vuln.txt` (daftar URL rentan) dan `output/report.jsonl` (laporan JSON).

## 🛠️ Kustomisasi (semua bisa diedit)

Semua "otak" tool ada di folder `data/` berupa file teks yang **bebas Anda edit**:

- **`data/errors.json`** — signature error per DBMS (tambah pola Anda sendiri)
- **`data/payloads.json`** — boundary + payload boolean/error/time/union + query enumerasi
- **`data/waf.json`** — fingerprint WAF & pola "blocked"
- **`data/tamper.py`** — fungsi bypass; tambahkan fungsi baru lalu daftarkan di `TAMPERS`

Token di payload: `[P]`=prefix `[S]`=suffix `[RND]`/`[RND2]`=angka acak `[Q]`=sub-query
`[SLEEP]`=detik `[COLS]`=`NULL,NULL,...`.

## 📁 Struktur

```
new-sql/
├── security77.py      # engine inti (Python)
├── security77.sh      # launcher bash: menu interaktif + blitz pure-curl
├── requirements.txt
├── data/
│   ├── errors.json    # signature error 40+ DBMS
│   ├── payloads.json  # boundary & payload tiap teknik + query enumerasi
│   ├── waf.json       # fingerprint WAF + tamper hints
│   └── tamper.py      # 18 transform WAF-bypass
└── output/            # hasil scan (otomatis dibuat)
```

## 🧪 Uji di lab sendiri

Gunakan target latihan legal seperti **DVWA**, **bWAPP**, **OWASP Juice Shop**, **sqli-labs**,
atau mesin lab milik Anda. Jangan pernah mengarahkan ke sistem yang bukan milik/izin Anda.

## 📜 Lisensi

Rilis untuk tujuan edukasi & pentest sah. Gunakan dengan bertanggung jawab.
