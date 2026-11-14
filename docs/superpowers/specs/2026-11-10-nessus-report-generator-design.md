# Nessus Report Generator — Design

Tanggal: 2026-11-10
Pemilik: PT. PGAS Telekomunikasi Nusantara (tim pentest/VA)
Status: draft, menunggu persetujuan

## 1. Intent

Tim VA menjalankan assessment Nessus berskala besar (contoh: reference scan, 177 host). Hasil yang diserahkan ke klien adalah **satu laporan PDF per IP**. Ekspor bawaan Nessus tidak memadai:

- Ekspor PDF Nessus Professional 10.12.6 via API **gagal** (`status: error`) untuk scan besar.
- Ekspor HTML berhasil tapi 77 MB, tampilannya generik, dan tidak menampilkan data threat intel (VPR, EPSS, CISA KEV, Metasploit) yang sebenarnya ada di data.

Tool ini mengubah file `.nessus` (XML) menjadi PDF per IP yang bermerek (logo PGASCOM + logo klien), punya ringkasan grafik yang informatif, dan daftar temuan yang dikelompokkan per tindakan perbaikan. Tool berjalan di Mini PC (Docker), diakses remote, dan dipakai berulang untuk banyak request: assessment baru maupun **retest**. Arsip ke SharePoint dilakukan **manual** oleh pengguna; tool menyediakan unduhan ZIP dan penghapusan file lokal yang mudah agar storage Mini PC tetap ringan.

## 2. Goals, non-goals, anti-goals

**Goals**
- Dari satu `.nessus` (upload atau tarik via Nessus API) → satu PDF per host yang dipilih, diproses paralel, dikemas dalam ZIP.
- Reusable: master data klien, Host Inventory (IP → nama server) per klien, riwayat request.
- Retest: laporan "(Retest)" dengan halaman perbandingan dan status per temuan awal (§6a).
- Tiga template cover (A, B, C) berlatar terang; logo konsultan & klien bisa di-upload; nama perusahaan terisi otomatis.
- Halaman ringkasan dengan grafik (lihat §6), daftar temuan per paket, detail + remediasi.
- Akurasi: setiap temuan di `.nessus` muncul tepat sekali di laporan; angka diverifikasi otomatis.
- CRUD untuk klien, request, host, laporan; manajemen storage (hapus file lokal setelah dipindah manual).
- Deploy satu perintah: `docker compose up -d`.

**Non-goals**
- Mengedit isi temuan/narasi per temuan secara manual.
- Integrasi Tenable.sc / Tenable.io (hanya Nessus Pro API + upload file).
- Membuat/menjalankan scan dari aplikasi (lisensi Nessus Pro: `scan_api: false`; hanya ekspor hasil).
- Integrasi SharePoint / cloud storage apa pun.
- Output DOCX/XLSX.
- Multi-tenant / akses publik internet.

**Anti-goals** (gagal walaupun "jalan")
- Ada temuan yang hilang, terduplikasi, atau salah severity dibanding `.nessus`.
- PDF dikirim padahal validasi angka gagal.
- Kredensial (Nessus API key) tersimpan di repo atau image.
- Data temuan yang dibutuhkan retest ikut terhapus saat pengguna hanya bermaksud menghapus file.
- Mini PC kehabisan disk karena sisa file.
- Retest menyalahkan klien atas advisory yang terbit setelah scan awal.

## 3. Constraints

- Host: Mini PC AMD (x86_64), RAM 32 GB, Docker, akses remote via Tailscale (tidak diekspos ke internet publik). Default 4 worker render (±0,5–1 GB per Chromium), bisa diubah lewat env; image untuk linux/amd64.
- Sumber data: Nessus Professional 10.12.6 (API ekspor `format: nessus` terverifikasi bekerja; file reference scan = 165 MB, siap dalam ±20 detik).
- `.nessus` bisa sangat besar (165 MB+) → parsing streaming, tidak dimuat utuh ke memori.
- Bahasa isi laporan: **Inggris**, nada formal dan faktual. UI aplikasi: Indonesia atau Inggris (keputusan builder; default Inggris sederhana).
- Tanpa koneksi SharePoint/Graph; pemindahan arsip manual.
- Laporan berisi data kerentanan klien → aplikasi wajib login.

## 4. Approaches (dipertimbangkan)

| | A. Monolit + worker internal (**dipilih**) | B. Terdistribusi |
|---|---|---|
| Bentuk | 1 container: FastAPI + antrean di SQLite + N proses Chromium (default 4) | FastAPI + Redis/RabbitMQ + worker container ×N + PostgreSQL + MinIO |
| Kelebihan | Ringan untuk Mini PC, 1 perintah deploy, sedikit bagian bergerak | Skala horizontal, toleran worker mati |
| Kekurangan | Terbatas satu mesin; job besar bergantian | 4–5 layanan untuk dirawat; boros RAM Mini PC |

Dipilih **A**, karena volumenya cocok untuk satu tim dan Mini PC. Mesin laporan (parse → olah → render) dibuat sebagai paket Python terpisah dari web layer dan juga bisa dipanggil lewat CLI. Kalau nanti perlu pindah ke B, cukup mengganti antrean dan memindah worker tanpa menulis ulang logika.

Opsi lain yang gugur: ekspor PDF bawaan Nessus (gagal di scan besar); konversi HTML Nessus → PDF (77 MB, rapuh, data terbatas); hanya CLI (tidak memenuhi kebutuhan form/upload).

## 5. Arsitektur

```
Browser (via Tailscale)
   │  login
   ▼
FastAPI + Jinja2 (UI server-rendered)
   ├─ Clients / Host Inventory / Requests / Hosts / Reports (CRUD)
   ├─ Ingest ── upload .nessus  ─┐
   │         └─ Nessus API pull ─┴─► parser (streaming, defusedxml) ─► SQLite
   │                                    └─ reconciliation per host
   ├─ Job queue (tabel SQLite) ─► worker pool (N, default 4)
   │      per host: load data ─► analytics (+ retest diff) ─► Jinja2 HTML ─► Playwright Chromium page.pdf()
   │                ─► simpan PDF ─► ZIP per request
   ├─ Nessus watcher: polling scan yang ditautkan ke request, auto-import saat selesai
   └─ Storage dashboard + hapus file + janitor opsional
Volume /data: app.db, uploads/, output/, assets/ (logo), tmp/
```

Komponen (batas modul):
- `engine/parser` — `.nessus` → objek host & temuan. Tidak tahu soal web.
- `engine/analytics` — statistik, pengelompokan paket, narasi bertemplat.
- `engine/retest` — pencocokan temuan awal vs retest dan klasifikasi status (§6a).
- `engine/render` — HTML template (cover A/B/C, ringkasan, daftar, detail, lampiran) → PDF.
- `engine/validate` — rekonsiliasi & laporan validasi.
- `integrations/nessus` — daftar scan, ekspor `.nessus`, polling status, unduh.
- `web` — FastAPI routes, auth, UI.
- `worker` — mengambil job dari antrean, menjalankan engine, update status.
- `cli` — `nessus-report generate file.nessus --client X --cover A --out dir/` (memakai engine yang sama).

Stack: Python 3.12, FastAPI, Jinja2, SQLAlchemy + SQLite (WAL), Playwright (Chromium), defusedxml, httpx. Font (Archivo, IBM Plex Mono — lisensi OFL) dibundel di image; tidak ada akses jaringan saat render.

## 6. Isi laporan PDF (per IP)

Semua teks dalam bahasa Inggris. Urutan:

1. **Cover**, salah satu dari:
   - A: IP sebagai judul besar + strip severity.
   - B: band warna brand klien (versi terang: tint, bukan blok gelap) + logo.
   - C: gambar header per klien (opsional; tanpa gambar → pola/tint terang).
   Field: logo klien, logo PGASCOM, nama klien, nama server (manual), IP, FQDN, tanggal, no. dokumen, klasifikasi.
2. **Summary**: kartu host (IP, nama server, FQDN, OS, waktu scan, credentialed), total per severity + CVE unik, lalu bagian berikut:
   - Exploitability Indicators (total → exploit publik → EPSS > 10% → CISA KEV → malware → Metasploit; tiap indikator dihitung terpisah).
   - Vulnerability Age (bucket `age_of_vuln`) + median usia patch.
   - CVSS v3 Score Distribution.
   - Top Remediation Priorities (6 temuan VPR tertinggi + EPSS + KEV).
   - Remediation by Package (10 paket teratas).
   - Detected Services (port dari temuan severity 0).
   - Exploit Code Maturity.
3. **Findings Overview**: satu baris per paket/temuan, diurutkan dari VPR tertinggi, lalu severity, lalu jumlah temuan.
4. **Finding Details**: Critical & High. Satu blok per paket (atau per plugin untuk temuan non-paket): metrik, versi terpasang vs versi yang dibutuhkan, paparan (sejak kapan patch tersedia), langkah remediasi + perintah, referensi, daftar advisory (maks. 5 ditampilkan, sisanya di lampiran).
5. **Appendix A**: Medium & Low, dalam tabel ringkas.
6. **Appendix B**: daftar lengkap advisory/plugin per paket.

## 6a. Laporan Retest

- Request bertipe **Retest** ditautkan ke request asal (klien sama). Judul cover/header: "Vulnerability Assessment Report (Retest)"; file `{IP}_{ServerName}_Retest.pdf`.
- **Pencocokan** per host (IP): unit = grup paket (§7) untuk temuan paket, `pluginID + port + protocol` untuk temuan non-paket.
- **Status per grup temuan awal**:
  - *Fixed*: tidak ada lagi item dari grup itu yang termasuk temuan awal.
  - *Partially Fixed (x/y)*: sebagian advisory awal tertutup, sebagian masih ada.
  - *Still Open*: semua advisory awal masih ada.
- **Temuan New** (ada di retest, tidak ada di awal), dibagi berdasarkan `vuln_publication_date`/`plugin_publication_date` dibanding tanggal scan awal:
  - *New – published after initial scan*.
  - *New – not previously detected*.
- **Isi PDF retest**: cover (Retest); Comparison page (metrik awal vs retest per severity + KEV, % remediated, grafik Fixed / Partially Fixed / Still Open / New per severity); tabel status semua temuan awal (urutan sama dengan laporan awal); detail lengkap hanya untuk Still Open / Partially Fixed / New (Critical & High), Fixed cukup satu baris; lampiran seperti laporan biasa.
- Host yang ada di scan awal tapi tidak ada di retest → "Not scanned in retest" (bukan Fixed). Host baru di retest → laporan biasa dengan catatan "not in initial scope".

Narasi berupa template dengan cabang kondisi (mis. tanpa KEV → "No findings on this host are listed in CISA KEV."). Header dan judul ringkas dan profesional. Desain visual mengikuti mockup yang disetujui (`.superpowers/brainstorm/.../charts-v4.html`, `workflow-detail.html`): latar putih, palet severity crit `#C0262D` / high `#EA6A1F` / med `#F2B705` / low `#4A86D9` / info `#A3ADB5`, aksen `#0B6E79`.

## 7. Aturan parsing & akurasi (kritis)

- Parse streaming dengan `defusedxml` (aman dari XXE/entity expansion), satu kali per file; hasil disimpan di SQLite.
- Satu "finding" = satu `ReportItem` dengan severity ≥ 1. Severity 0 hanya dipakai untuk Detected Services/info host.
- CVE unik dihitung sebagai himpunan, bukan dijumlah (koreksi: kernel di reference scan dihitung ulang sebagai himpunan CVE unik, bukan jumlah per advisory).
- **Pengelompokan paket**: regex nama plugin untuk advisory distro (ELSA, RHSA, CESA, ALSA, RLSA, USN, DSA, DLA, SUSE, ALAS, dst.) → nama paket. Tidak cocok → grup sendiri berdasarkan nama plugin. Invarian: setiap finding masuk tepat satu grup.
- **Versi yang dibutuhkan**: dari baris `Should be :` pada `plugin_output` advisory dengan `patch_publication_date` terbaru di grup itu. Bila tidak ada → tampilkan solusi teks Nessus.
- **Perintah remediasi** dari keluarga OS: Oracle/RHEL/CentOS/Rocky/Alma → `dnf`/`yum`; Ubuntu/Debian → `apt`; Windows → rujukan KB; lainnya → solusi teks saja. Paket kernel → tambahkan reboot.
- **Rekonsiliasi per host** (wajib lulus sebelum render): jumlah ReportItem per severity di XML = di DB = di laporan; jumlah anggota semua grup = total finding. Gagal → host ditandai merah, PDF tidak dibuat, detail muncul di laporan validasi.
- Field opsional yang kosong (VPR, EPSS, CVSS) tidak boleh menjadi 0 diam-diam; tampil "—" dan dikecualikan dari statistik.
- **Golden tests**: angka-angka satu host dari reference scan (jumlah finding per severity, grup paket, KEV, exploit, CVE unik, narasi). Fixture asli dan nilai ekspektasinya (`*.expected.json`) berisi data klien, jadi disimpan di luar repo (path lewat env `NESSUS_GOLDEN_FIXTURE` / `NESSUS_GOLDEN_EXPECTED`) dan tidak di-commit. Repo hanya berisi fixture sintetis kecil.

## 8. Alur aplikasi & CRUD

**Sekali (master data)**
1. **Settings** (admin): profil konsultan (nama PT. PGAS Telekomunikasi Nusantara, logo), koneksi Nessus (URL, API key), jumlah worker, retensi opsional, user.
2. **Clients**: create/update/delete (nama, logo, warna brand, cover default A/B/C, gambar cover C opsional).
3. **Host Inventory** per klien: IP → nama server. Terisi dan diperbarui dari setiap request; bisa diedit dan di-import/export CSV.

**Setiap request**
1. **Buat Request**: tipe New Assessment / Retest (pilih request asal); klien (cover & logo otomatis, bisa di-override); no. tiket/dokumen, peminta, tanggal, assessor, klasifikasi; sumber = upload `.nessus` atau tautkan scan Nessus.
2. **Import**: upload langsung, atau watcher memantau scan tertaut dan menarik `.nessus` saat status scan `completed`.
3. **Host review**: IP / FQDN / OS otomatis; nama server dari Inventory → FQDN → kosong. Host tanpa nama disorot; paste massal dari Excel (kolom IP, nama). Centang host. Status validasi per host.
4. **Generate**: job per host, progres live, retry per host.
5. **Output**: unduh per PDF atau ZIP per request.
6. **Archive**: setelah file dipindah manual, tombol "Delete local files" → status Archived.

**Update**: edit klien/request/nama server → generate ulang host terpilih (file lama ditimpa; tanpa import ulang karena data parse ada di DB).

**Delete** dua tingkat:
- *Delete files*: PDF, ZIP, `.nessus` request itu. Data temuan di DB tetap ada (kecil; dibutuhkan untuk retest dan generate ulang).
- *Delete request/klien*: menghapus data + file, dengan konfirmasi yang menyebutkan bahwa retest terhadap request ini tidak akan bisa lagi.

## 9. Storage

- File per request: `.nessus` (bisa ratusan MB), PDF per host, ZIP.
- `.nessus` dihapus otomatis setelah import & validasi lulus (opsi, default aktif), karena data sudah ada di DB.
- Dashboard: pemakaian disk `/data`, daftar request yang masih punya file lokal beserta ukurannya, tombol hapus massal.
- Retensi opsional: hapus file request yang sudah diunduh dan berumur > N hari (default mati).
- Janitor: hapus `tmp/` > 7 hari.

## 10. Keamanan

- Login wajib (akun lokal; password di-hash dengan argon2/bcrypt; admin membuat user). Sesi via cookie aman.
- Akses hanya lewat Tailscale/LAN; container bind ke interface yang ditentukan.
- Kredensial Nessus di `.env` (di-gitignore); contoh di `.env.example`.
- Upload: batas ukuran file (default 2 GB), hanya `.nessus`/XML; logo hanya PNG/JPG/SVG (SVG disanitasi atau dirender sebagai gambar).
- Catatan operasional: API key Nessus yang sempat tertulis di sesi brainstorming sebaiknya dibuat ulang.

## 11. Deploy

- `Dockerfile` berbasis image Playwright Python (Chromium + dependensi sudah ada), font dibundel.
- `docker-compose.yml`: satu service, volume `./data:/data`, `env_file: .env`, healthcheck, `restart: unless-stopped`, limit memori.
- Langkah: `cp .env.example .env` → isi → `docker compose up -d` → buka `http://<mini-pc>:8080` → buat admin pertama.
- Update aplikasi: `git pull && docker compose up -d --build`; migrasi DB otomatis saat start.

## 12. Diserahkan ke builder

- Gaya UI aplikasi (form/tabel), selama sederhana dan jelas.
- Versi library, struktur folder internal, framework test (pytest).
- Implementasi antrean (tabel SQLite + polling, atau setara) selama job bertahan saat restart.
- Daftar regex distro advisory lengkap, selama invarian §7 terjaga.
- Header/footer PDF (nomor halaman, klasifikasi) lewat template Playwright atau CSS.

## 13. Keputusan yang diambil asisten (mohon dicek)

- Detail lengkap hanya untuk Critical & High; Medium & Low di Appendix A.
- Default 4 worker render untuk Mini PC AMD 32 GB; container dibatasi memori (mis. 12 GB) agar layanan lain di Mini PC aman.
- UI aplikasi berbahasa Inggris sederhana.
- `.nessus` dihapus otomatis setelah import & validasi lulus.
- Nama file PDF: `{IP}_{ServerName}.pdf` dan `{IP}_{ServerName}_Retest.pdf`.
- Retest: status Partially Fixed untuk grup paket, pemisahan New berdasarkan tanggal publikasi, host tidak ter-scan ≠ Fixed.
- Nama server dari Inventory diprioritaskan di atas FQDN.
