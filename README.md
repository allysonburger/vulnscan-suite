# VulnScan Suite v2.0

**VulnScan Suite** adalah aplikasi web lokal (berjalan di komputer sendiri) untuk mengecek celah keamanan pada **server, jaringan internal, dan website** secara otomatis melalui tampilan dashboard yang rapi.

Jika biasanya pengecekan keamanan harus dilakukan dengan mengetik banyak perintah rumit di terminal satu per satu, **VulnScan Suite** menggabungkan seluruh alat tersebut menjadi satu alur kerja otomatis—tinggal masukkan alamat target (IP/Domain/URL), klik tombol scan, tunggu selesai, lalu unduh laporannya dalam format **PDF (via HTML), CSV, atau JSON**.

---

## Daftar Isi

1. [Mengenal Alat yang Dipakai di Dalamnya](#1-mengenal-alat-yang-dipakai-di-dalamnya)
2. [Fitur Utama](#2-fitur-utama)
3. [Struktur Folder Proyek](#3-struktur-folder-proyek)
4. [Panduan Instalasi dari Nol (Khusus Pemula — Windows)](#4-panduan-instalasi-dari-nol-khusus-pemula--windows)
5. [Checklist Verifikasi Sebelum Menjalankan Aplikasi](#5-checklist-verifikasi-sebelum-menjalankan-aplikasi)
6. [Cara Menjalankan, Mematikan, & Membuka Ulang Aplikasi](#6-cara-menjalankan-mematikan--membuka-ulang-aplikasi)
7. [Tutorial Pemindaian Pertama (Uji Coba Aman)](#7-tutorial-pemindaian-pertama-uji-coba-aman)
8. [Memilih Mode Pemindaian yang Tepat](#8-memilih-mode-pemindaian-yang-tepat)
9. [Cara Membaca Laporan & Kamus Istilah Pemula](#9-cara-membaca-laporan--kamus-istilah-pemula)
10. [Ekspor Laporan & REST API](#10-ekspor-laporan--rest-api)
11. [Troubleshooting (Masalah Umum Pemula & Solusinya)](#11-troubleshooting-masalah-umum-pemula--solusinya)
12. [Aturan Legal & Etika Penggunaan (Wajib Dibaca)](#12-aturan-legal--etika-penggunaan-wajib-dibaca)

---

## 1. Mengenal Alat yang Dipakai di Dalamnya

Bagi pemula, bayangkan proses audit keamanan seperti memeriksa keamanan sebuah gedung. VulnScan Suite menjalankan beberapa "petugas" secara berurutan:

| Nama Modul / Alat | Analogi Sederhana | Tugas Teknisnya |
| :--- | :--- | :--- |
| **Subfinder** | Mencari semua gedung cabang yang dimiliki target | Menemukan daftar subdomain (misal `api.target.local`, `mail.target.local`) jika target berupa domain. |
| **Nmap** | Mengecek semua pintu & jendela yang terbuka | Memindai port TCP/UDP yang terbuka di server, mendeteksi layanan yang berjalan (SSH, database, web, dll.), serta mengecek konfigurasi protokol. |
| **Httpx** | Mengetuk setiap pintu web untuk melihat isinya | Mendeteksi port mana saja yang menjalankan halaman web atau REST API, beserta status HTTP dan teknologi yang dipakai. |
| **Universal Security Audit** | Inspektur kelengkapan standar keamanan | Modul bawaan Python yang mengecek apakah layanan sudah terenkripsi (TLS/HTTPS), apakah ada API terbuka tanpa login, kelengkapan *HTTP Security Headers*, serta file rahasia yang bocor (`.env`, `.git`, backup SQL, dll.). |
| **Nuclei v3** | Pengecek daftar ribuan celah keamanan terkenal | Menguji target menggunakan ribuan template resmi untuk mencari celah **CVE**, salah konfigurasi (*misconfiguration*), panel login terbuka, dan kelemahan SSL/TLS. |
| **Nikto *(Opsional)*** | Pemeriksa tambahan khusus web server | Melakukan audit ekstra pada web server (boleh tidak diaktifkan bagi pemula). |

---

## 2. Fitur Utama

* **Satu Dashboard untuk Semua:** Tidak perlu menghafal ratusan flag perintah terminal.
* **Pemindaian Port Penuh (TCP `1–65535` + UDP Top 50):** Mode *Full Audit* menyapu seluruh 65.535 port TCP dalam 4 blok agar tidak mudah *timeout*, ditambah 50 port UDP terpopuler.
* **Deteksi Otomatis Web/API di Port Non-Standar:** Semua port TCP terbuka (selain SSH port `22`) otomatis diuji oleh Httpx, sehingga layanan web/API yang berjalan di port khusus (misal `3000`, `5601`, `8080`, `9200`, `9600`) tetap ikut diaudit.
* **Filter Anti-False Positive:**
  * Otomatis menurunkan peringatan CVE jika informasi versi server terlalu umum (misalnya `"7.0 or later"`) agar tidak memunculkan daftar CVE palsu.
  * Menyaring peringatan cookie `XSRF-TOKEN` yang memang normal pada aplikasi web modern.
* **Riwayat Tersimpan Otomatis:** Semua hasil pemindaian disimpan di database lokal SQLite (`vulnscan.db`) sehingga bisa dibuka ulang kapan saja.
* **Laporan Siap Cetak (Waktu WIB / UTC+7):** Ekspor otomatis ke **HTML/PDF**, **CSV** (Excel), dan **JSON**.

---

## 3. Struktur Folder Proyek

Pastikan susunan folder proyek di komputer Anda terlihat seperti ini (contoh di `D:\vulnscan-suite`):

```text
D:\vulnscan-suite\
├── app\
│   ├── __init__.py
│   ├── main.py              # Server web FastAPI, REST API, & generator laporan
│   ├── scanner_engine.py    # Otak pemindaian (Nmap, Subfinder, Httpx, Audit, Nuclei, Nikto)
│   ├── database.py          # Pengelola database SQLite
│   └── static\
│       ├── index.html       # Tampilan halaman web dashboard
│       ├── style.css        # Desain & warna tampilan
│       └── app.js           # Interaksi tombol, progres scan, & jendela detail temuan
├── bin\                     # <-- TARUH FILE .exe DI SINI (jangan di dalam subfolder!)
│   ├── httpx.exe
│   ├── nuclei.exe
│   └── subfinder.exe
├── .venv\                   # Folder environment Python (terbentuk otomatis saat instalasi)
├── vulnscan.db              # Database riwayat scan (terbentuk otomatis saat pertama dijalankan)
└── README.md                # Panduan ini
```

---

## 4. Panduan Instalasi dari Nol (Khusus Pemula — Windows)

Ikuti langkah-langkah berikut secara berurutan dari atas ke bawah. Estimasi waktu instalasi pertama kali sekitar **10–15 menit**.

### Langkah 1: Siapkan Folder Proyek
Letakkan folder `vulnscan-suite` di lokasi yang pendek dan **tidak mengandung spasi** agar tidak menyulitkan terminal, misalnya di **`D:\vulnscan-suite`** (atau `C:\vulnscan-suite`).

* Jika mengunduh berupa file `.zip`, ekstrak hingga di dalam `D:\vulnscan-suite` langsung terlihat folder `app\`.
* Jika mengambil dari Git:
  ```powershell
  git clone <url-repositori-anda> D:\vulnscan-suite
  ```

### Langkah 2: Instal Python (Minimal Versi 3.10)
1. Buka PowerShell (tekan tombol `Win`, ketik **PowerShell**, lalu tekan `Enter`) dan cek apakah Python sudah terpasang:
   ```powershell
   python --version
   ```
2. Jika muncul `Python 3.10.x`, `3.11.x`, `3.12.x`, atau lebih baru, langsung lanjut ke **Langkah 3**.
3. Jika muncul error *"python is not recognized"* atau versi di bawah `3.10`:
   * Unduh installer resmi di [python.org/downloads](https://www.python.org/downloads/).
   * Jalankan file instalasinya.
   * **PENTING (Jangan Terlewat):** Pada layar pertama installer, **WAJIB centang kotak `Add python.exe to PATH`** di bagian bawah sebelum mengklik **Install Now**.
   * Setelah selesai, tutup PowerShell lama, buka PowerShell baru, lalu ketik lagi `python --version` untuk memastikan sudah terbaca.

### Langkah 3: Buat Virtual Environment & Instal Library Python
*Virtual environment* (`.venv`) berfungsi memisahkan library aplikasi ini agar tidak bercampur dengan proyek Python lain di komputer Anda.

Jalankan perintah berikut satu per satu di PowerShell:

```powershell
cd D:\vulnscan-suite
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

> **Jika muncul tulisan merah `running scripts is disabled on this system`:**
> Ini normal pada Windows baru. Jalankan perintah izin berikut **sekali saja**, ketik `Y` jika diminta konfirmasi, lalu ulangi perintah aktivasi:
> ```powershell
> Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
> .\.venv\Scripts\Activate.ps1
> ```

**Tanda berhasil:** Di paling kiri baris PowerShell akan muncul tulisan **`(.venv)`**, contoh: `(.venv) PS D:\vulnscan-suite>`.

Selanjutnya, instal library web backend yang dibutuhkan:

```powershell
python -m pip install --upgrade pip
pip install fastapi uvicorn pydantic
```

### Langkah 4: Instal Nmap dan Npcap
1. Unduh installer Windows dari situs resmi [nmap.org/download.html](https://nmap.org/download.html) (pilih *Latest stable release self-installer*, contoh `nmap-x.xx-setup.exe`).
2. Klik **Next** hingga selesai. Saat muncul jendela instalasi **Npcap** di tengah proses, **biarkan tercentang dan instal sampai tuntas** (Npcap wajib agar scan port UDP berjalan).
3. Tutup PowerShell lama, buka PowerShell baru, lalu cek dengan:
   ```powershell
   nmap --version
   ```
   **Tanda berhasil:** Muncul teks `Nmap version 7.xx`.

### Langkah 5: Pasang Binary Subfinder, Httpx, dan Nuclei v3
Buat folder `bin` di dalam folder proyek:

```powershell
mkdir D:\vulnscan-suite\bin -Force
```

Unduh ketiga file untuk Windows 64-bit (selalu pilih file yang berakhiran **`_windows_amd64.zip`**):

1. **Subfinder:** [github.com/projectdiscovery/subfinder/releases](https://github.com/projectdiscovery/subfinder/releases)
2. **Httpx:** [github.com/projectdiscovery/httpx/releases](https://github.com/projectdiscovery/httpx/releases)
3. **Nuclei v3:** [github.com/projectdiscovery/nuclei/releases](https://github.com/projectdiscovery/nuclei/releases)

Setelah diunduh, buka masing-masing file `.zip`, lalu salin **hanya file `.exe`-nya saja** (`subfinder.exe`, `httpx.exe`, dan `nuclei.exe`) langsung ke dalam **`D:\vulnscan-suite\bin\`**.

> **Kesalahan umum pemula:** Jangan sampai hasilnya berbentuk `D:\vulnscan-suite\bin\nuclei_3.x\nuclei.exe`. Pastikan file `.exe` langsung berada tepat di dalam folder `bin\`.

### Langkah 6: Unduh Template Nuclei (Database Kerentanan)
Nuclei membutuhkan kumpulan file template (`.yaml`) agar bisa mengenali ribuan celah keamanan. Unduh sekali saja melalui PowerShell:

```powershell
cd D:\vulnscan-suite
.\bin\nuclei.exe -ut
```
Tunggu hingga selesai (ukuran unduhan sekitar 100–200 MB, akan tersimpan otomatis di `C:\Users\<NamaUser>\nuclei-templates`).

> **Catatan Antivirus (Windows Defender / Kaspersky / dll.):**
> Karena `nuclei-templates` berisi ribuan contoh pola pengujian celah keamanan, antivirus di komputer Anda bisa memunculkan notifikasi ancaman (*false positive*) dan menghapus sebagian template. Jika itu terjadi, tambahkan folder `D:\vulnscan-suite` dan `C:\Users\<NamaUser>\nuclei-templates` ke menu **Exclusion / Pengecualian** di antivirus Anda.

*(Catatan: **Nikto** bersifat opsional. Pemula tidak perlu menginstal Nikto/Perl—cukup biarkan kotak Nikto tidak dicentang di dashboard.)*

---

## 5. Checklist Verifikasi Sebelum Menjalankan Aplikasi

Salin dan jalankan blok perintah berikut di PowerShell untuk memastikan seluruh komponen sudah siap:

```powershell
cd D:\vulnscan-suite
python --version
nmap --version
.\bin\subfinder.exe -version
.\bin\httpx.exe -version
.\bin\nuclei.exe -version
```

Semua siap jika **kelima perintah di atas mencetak nomor versi** tanpa pesan merah *"not recognized"* atau *"cannot find path"*.

---

## 6. Cara Menjalankan, Mematikan, & Membuka Ulang Aplikasi

### Menjalankan Aplikasi (Direkomendasikan: Mode Administrator)
Hak Administrator dibutuhkan agar pemindaian port **UDP (`-sU`)** pada mode *Full Audit* bisa berjalan.

1. Klik kanan tombol **Start** Windows → pilih **Terminal (Admin)** atau **Windows PowerShell (Admin)** → klik **Yes**.
2. Jalankan 3 perintah berikut:
   ```powershell
   cd D:\vulnscan-suite
   .\.venv\Scripts\Activate.ps1
   uvicorn app.main:app --host 127.0.0.1 --port 8090 --reload
   ```
3. Tunggu sampai muncul baris:
   ```text
   INFO:     Uvicorn running on [http://127.0.0.1:8090](http://127.0.0.1:8090) (Press CTRL+C to quit)
   INFO:     Application startup complete.
   ```
4. **Biarkan jendela PowerShell ini tetap terbuka** (boleh di-*minimize*).
5. Buka browser (Chrome / Edge / Firefox) dan kunjungi alamat:
   **`http://127.0.0.1:8090`**

*(Jika Anda menjalankan dari PowerShell biasa tanpa Admin, aplikasi tetap bisa digunakan penuh—hanya tahap pemindaian UDP yang dilewati otomatis.)*

### Cara Mematikan Aplikasi
Kembali ke jendela PowerShell tempat `uvicorn` berjalan, lalu tekan **`Ctrl + C`** di keyboard.

### Cara Menyalakan Kembali di Hari Berikutnya
Anda **tidak perlu mengulang instalasi**. Cukup buka PowerShell (Admin) dan jalankan kembali 3 perintah yang sama:
```powershell
cd D:\vulnscan-suite
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --host 127.0.0.1 --port 8090 --reload
```

---

## 7. Tutorial Pemindaian Pertama (Uji Coba Aman)

Jika baru pertama kali mencoba, lakukan uji coba pada **target latihan legal** atau **server lab milik sendiri** sebelum memindai server produksi:
* Website latihan legal: `http://testphp.vulnweb.com` *(situs resmi Acunetix yang memang sengaja dibuat rentan untuk latihan pemindaian)*
* Server latihan lokal / VM sendiri: misalnya `127.0.0.1` atau IP VM lab Anda (contoh `192.168.1.10`)

### Langkah di Dashboard (`http://127.0.0.1:8090`):
1. Pada kolom **Target**, ketik `http://testphp.vulnweb.com` (atau IP server lab Anda).
2. Pada kolom **Nama / Label Laporan**, isi misalnya `Latihan Scan Pertama`.
3. Pada bagian **Intensitas Pemindaian**, klik kartu **Standard** terlebih dahulu untuk uji coba cepat (~2–4 menit).
4. Pada bagian **Engine Scanner**, biarkan centang bawaan (**Nmap**, **Subfinder**, **Httpx**, **Nuclei v3**).
5. Klik tombol biru **Mulai Vulnerability Scan**.
6. Pantau kolom **Status & Progres** di tabel **Riwayat & Status Pemindaian** hingga berubah menjadi **`completed (100%)`**.
7. Klik tombol **Lihat Hasil** untuk meninjau daftar temuan, lalu klik salah satu baris temuan untuk membuka **Detail, Rekomendasi Perbaikan, dan Bukti Teknis (PoC)**.

---

## 8. Memilih Mode Pemindaian yang Tepat

| Kriteria | Full Audit *(Direkomendasikan untuk Server)* | Deep Scan | Standard *(Cocok untuk Uji Coba)* |
| :--- | :--- | :--- | :--- |
| **Port TCP yang Dipindai** | **Semua port `1–65535`** (anti-*timeout*) | Top 1000 + ~40 port server umum | Top 1000 + ~40 port server umum |
| **Port UDP** | **Ya** (Top 50 UDP, butuh Admin) | Tidak | Tidak |
| **Skrip Cek CVE Nmap (`vuln`)** | Aktif + deteksi versi mendalam | Aktif | Tidak (lebih cepat) |
| **Universal Security Audit** | Aktif penuh | Aktif penuh | Aktif penuh |
| **Pemindaian Nuclei v3** | Prioritas `Critical/High/Medium` → `Low` → `Exposure` + `Network/SSL/JS` + `DNS` | Sama dengan Full Audit | Otomatis berbasis teknologi (`-as`) + `Misconfig` + `Network/SSL/JS` |
| **Perkiraan Durasi** | 5–12 menit | 4–8 menit | 2–4 menit |
| **Kapan Dipakai?** | Saat audit menyeluruh server internal / lab / produksi | Saat butuh cek menyeluruh tanpa full 65k port | Saat pengecekan cepat atau pertama kali belajar |

---

## 9. Cara Membaca Laporan & Kamus Istilah Pemula

### A. Arti Tingkat Risiko (*Severity*)
Setiap temuan otomatis diurutkan dari yang paling berbahaya ke yang paling ringan:

* **Critical (Kritis — Merah):** Celah sangat berbahaya yang bisa langsung diambil alih penyerang (contoh: file `.env` berisi password bocor, Telnet/Redis/MongoDB/Docker API terbuka tanpa password). **Wajib diperbaiki segera.**
* **High (Tinggi — Oranye):** Risiko besar seperti layanan sensitif terbuka tanpa enkripsi, FTP anonim aktif, atau CVE berdampak tinggi. **Prioritaskan perbaikan secepatnya.**
* **Medium (Sedang — Kuning):** Kelemahan konfigurasi seperti SSH masih mengizinkan login password, protokol TLS lama (`TLSv1.0/1.1`), atau autentikasi HTTP tanpa HTTPS. **Jadwalkan perbaikan.**
* **Low (Rendah — Biru):** Peningkatan *hardening* keamanan seperti *HTTP Security Headers* belum lengkap, sertifikat *self-signed*, atau algoritma SSH lawas.
* **Info (Informasi — Abu-abu):** Catatan informasional untuk inventaris atau peringatan verifikasi manual (bukan celah langsung).

### B. Kamus Istilah Singkat

| Istilah | Penjelasan Sederhana |
| :--- | :--- |
| **Port TCP / UDP** | Nomor "pintu komunikasi" di server. Contoh umum: `22` (SSH), `80` (HTTP), `443` (HTTPS), `3306` (MySQL), `5432` (PostgreSQL). |
| **TLS / HTTPS vs Plaintext** | **TLS/HTTPS** berarti data yang lewat jaringan dienkripsi (aman dari penyadapan). **Plaintext** berarti data/password dikirim polos tanpa enkripsi. |
| **CVE** | *Common Vulnerabilities and Exposures* — kode unik internasional untuk celah keamanan pada perangkat lunak tertentu (contoh: `CVE-2024-6387`). |
| **CWE** | *Common Weakness Enumeration* — kode kategori jenis kelemahannya (contoh: `CWE-319` = pengiriman data sensitif tanpa enkripsi). |
| **CVSS** | Skor tingkat keparahan celah keamanan berskala **`0.0`** (paling ringan) hingga **`10.0`** (paling kritis). |
| **Evidence / PoC** | *Proof of Concept* — bukti teknis nyata yang dikumpulkan scanner untuk membuktikan temuan tersebut benar-benar terjadi. |
| **False Positive** | Laporan celah yang terdeteksi scanner, tetapi setelah dicek langsung di server ternyata sudah aman/sudah ditambal. **Selalu verifikasi temuan CVE sebelum melapor atau melakukan perubahan di server produksi.** |

---

## 10. Ekspor Laporan & REST API

### Menyimpan Laporan
Dari tombol di tabel riwayat atau di bagian atas halaman detail scan:
* **Laporan HTML / PDF:** Klik **HTML/PDF**, lalu klik tombol **Cetak / Simpan sebagai PDF** di pojok kanan atas halaman laporan → pilih *Destination: Save as PDF*.
* **CSV:** Untuk dibuka dan diolah di Microsoft Excel / Google Sheets.
* **JSON:** Untuk dokumentasi data mentah atau integrasi ke sistem lain.

### Dokumentasi API Otomatis
Jika Anda ingin memicu scan dari skrip lain, buka **`http://127.0.0.1:8090/docs`** saat aplikasi berjalan untuk melihat dan mencoba seluruh endpoint REST API secara interaktif:
* `POST /api/scans` — Membuat pemindaian baru
* `GET /api/scans` — Melihat daftar 50 pemindaian terakhir
* `GET /api/scans/{scan_id}` — Melihat detail hasil scan
* `DELETE /api/scans/{scan_id}` — Menghapus riwayat scan
* `GET /api/scans/{scan_id}/report/{html|csv|json}` — Mengunduh laporan
* `POST /api/system/update-templates` — Memperbarui template Nuclei

---

## 11. Troubleshooting (Masalah Umum Pemula & Solusinya)

| Masalah yang Muncul | Penyebab | Cara Mengatasi |
| :--- | :--- | :--- |
| **`python` / `uvicorn` is not recognized** | Python belum masuk PATH, atau `.venv` belum diaktifkan. | Pastikan sudah menjalankan `.\.venv\Scripts\Activate.ps1` sampai muncul `(.venv)` di terminal. Jika Python tetap tidak dikenal, instal ulang Python dan centang **Add python.exe to PATH**. |
| **Muncul teks merah `running scripts is disabled` saat aktivasi `.venv`** | Kebijakan keamanan default PowerShell Windows. | Jalankan sekali: `Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned`, pilih `Y`, lalu aktifkan `.venv` lagi. |
| **Muncul temuan `Info: UDP Port Scan Dilewati`** | PowerShell dibuka sebagai user biasa, bukan Administrator. | Tutup terminal (`Ctrl + C`), buka ulang **PowerShell sebagai Administrator**, aktifkan `.venv`, lalu jalankan ulang `uvicorn`. |
| **Nuclei menghasilkan 0 temuan atau muncul pesan dilewati** | File `nuclei.exe` tidak ada tepat di `bin\` atau template belum diunduh. | Pastikan lokasi file adalah `D:\vulnscan-suite\bin\nuclei.exe`, lalu jalankan `.\bin\nuclei.exe -ut` (atau klik tombol **Update Nuclei Templates** di dashboard). |
| **Hasil Nmap 0 port terbuka padahal server menyala** | Komputer belum terhubung ke jaringan/VPN target, atau firewall memblokir semua koneksi. | Uji koneksi dulu di PowerShell dengan `Test-NetConnection <IP_TARGET> -Port <PORT>`, dan periksa pesan error di tab **Raw Output Tools → NMAP**. |
| **Tampilan web tidak berubah setelah edit HTML/CSS** | Browser masih memuat tampilan lama dari cache. | Tekan **`Ctrl + Shift + R`** di browser untuk memuat ulang paksa. |
| **Error `Address already in use` saat menjalankan `uvicorn`** | Port `8090` masih dipakai oleh jendela PowerShell lama. | Tutup PowerShell lama, atau jalankan di port lain: `--port 8091`, lalu buka `http://127.0.0.1:8091`. |
| **Banyak CVE muncul pada OpenSSH di server Ubuntu/Debian** | Distro Linux melakukan *backport security patch* tanpa mengubah nomor versi banner SSH. | Cek versi paket asli di server (`dpkg -l \| grep openssh-server`) untuk memastikan apakah CVE tersebut sudah ditambal. |

---

## 12. Aturan Legal & Etika Penggunaan (Wajib Dibaca)

**VulnScan Suite hanya boleh digunakan pada sistem milik Anda sendiri, lingkungan lab pribadi, situs latihan legal, atau server perusahaan/klien yang sudah memberikan izin tertulis.**

Melakukan pemindaian keamanan terhadap website, IP publik, atau server milik orang lain/instansi tanpa izin resmi dapat terdeteksi sebagai serangan oleh sistem keamanan (WAF/IDS), berisiko mengganggu layanan target, dan dapat melanggar hukum (termasuk UU ITE di Indonesia). Gunakan alat ini secara bertanggung jawab.