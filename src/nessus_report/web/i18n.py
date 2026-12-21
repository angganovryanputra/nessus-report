"""Web UI translation (English source text, Indonesian catalog).

Templates call ``_("English text", **values)``; Python code keeps writing English messages
(flash, form errors) and ``translate_message`` turns them into the reader's language when
the page is rendered, including messages with values in them ("Client Acme saved.").

The language comes from the ``ui_lang`` cookie that the header switch sets. It only
changes the web UI; the report language is still chosen on the client and the request.
"""
from __future__ import annotations

import re
from functools import lru_cache

from markupsafe import Markup, escape

UI_LANGS = ("en", "id")
DEFAULT_UI_LANG = "en"
COOKIE = "ui_lang"

# Keys are the exact English text in the templates and in Python messages (HTML entities
# included, whitespace collapsed). A missing key falls back to English.
ID: dict[str, str] = {
    # ---- navigation, header, shared -------------------------------------------------
    "Main navigation": "Navigasi utama",
    "Dashboard": "Dasbor",
    "Clients": "Klien",
    "Storage": "Penyimpanan",
    "Settings": "Pengaturan",
    "Help": "Bantuan",
    "Log out": "Keluar",
    "Change password": "Ganti password",
    "Admin": "Admin",
    "Operator": "Operator",
    "Viewer": "Viewer",
    "Nessus Report": "Nessus Report",
    "— Nessus Report": "— Nessus Report",
    "Cancel": "Batal",
    "Delete": "Hapus",
    "Edit": "Ubah",
    "Details": "Detail",
    "More": "Lainnya",
    "Filter": "Filter",
    "Reset": "Reset",
    "Next": "Berikutnya",
    "Previous": "Sebelumnya",
    "Page": "Halaman",
    "Showing": "Menampilkan",
    "Status": "Status",
    "Status:": "Status:",
    "Action": "Aksi",
    "Actions": "Aksi",
    "Created": "Dibuat",
    "Language": "Bahasa",
    "Client": "Klien",
    "Client:": "Klien:",
    "Kind": "Jenis",
    "Request": "Request",
    "Report": "Laporan",
    "Hosts": "Host",
    "Target": "Target",
    "You": "Anda",
    "Role": "Peran",
    "Username": "Username",
    "Password": "Password",
    "Back to Dashboard": "Kembali ke Dasbor",
    "Back to Settings": "Kembali ke Pengaturan",
    "This cannot be undone.": "Tindakan ini tidak bisa dibatalkan.",
    "Saved in database": "Tersimpan di database",
    "Switch language": "Ganti bahasa",
    # ---- sign-in and setup ----------------------------------------------------------
    "Log in — Nessus Report": "Masuk — Nessus Report",
    "Nessus Report Portal": "Portal Nessus Report",
    "Internal Security Assessment": "Asesmen Keamanan Internal",
    "Internal Security Assessment &amp; Reporting": "Asesmen &amp; Pelaporan Keamanan Internal",
    "Sign in": "Masuk",
    "Log in": "Masuk",
    "Signing in...": "Sedang masuk...",
    "Initial Setup — Nessus Report": "Penyiapan Awal — Nessus Report",
    "First-Time Setup": "Penyiapan Awal",
    "Create the initial administrator account": "Buat akun administrator pertama",
    "No users exist yet. Create the first administrator account (minimum 10 characters password).":
        "Belum ada pengguna. Buat akun administrator pertama (password minimal 10 karakter).",
    "Administrator Account": "Akun Administrator",
    "Create admin account": "Buat akun admin",
    "Creating account...": "Membuat akun...",
    "Confirm password": "Konfirmasi password",
    # ---- account --------------------------------------------------------------------
    "Change Password — Nessus Report": "Ganti Password — Nessus Report",
    "Change Password": "Ganti Password",
    "Account:": "Akun:",
    ". Changing your password signs out all other sessions.":
        ". Setelah password diganti, semua sesi lain akan keluar otomatis.",
    "Current password": "Password saat ini",
    "New password (min 10 characters)": "Password baru (minimal 10 karakter)",
    "New password (min 10)": "Password baru (min. 10)",
    "Confirm new password": "Konfirmasi password baru",
    "Update password": "Simpan password",
    # ---- dashboard ------------------------------------------------------------------
    "Assessment Requests": "Request Asesmen",
    "Track Vulnerability Assessment &amp; Penetration Testing report generation.":
        "Pantau pembuatan laporan Vulnerability Assessment &amp; Penetration Testing.",
    "New request": "Request baru",
    "Total Requests": "Total Request",
    "All assessment runs": "Semua asesmen",
    "Active Queue": "Antrean Aktif",
    "Waiting, importing, or rendering": "Menunggu, mengimpor, atau merender",
    "Completed": "Selesai",
    "Generated &amp; archived PDFs": "PDF yang sudah dibuat &amp; diarsipkan",
    "Data Volume": "Volume Data",
    "free": "kosong",
    "free of": "kosong dari",
    "{pct}% of {total} used": "{pct}% dari {total} terpakai",
    "Volume Used": "Volume Terpakai",
    "No requests yet": "Belum ada request",
    "Create a new assessment request by uploading a": "Buat request asesmen baru dengan mengunggah file",
    "export or linking a Nessus scan.": "hasil ekspor, atau hubungkan ke scan Nessus.",
    "Filter by status": "Filter menurut status",
    "All (": "Semua (",
    "Ready": "Siap",
    "Generated": "Selesai dibuat",
    "Archived": "Diarsipkan",
    "Failed": "Gagal",
    "Failed (": "Gagal (",
    "Search ticket, client, requester...": "Cari tiket, klien, pemohon...",
    "Ticket / Doc No": "Tiket / No. Dok",
    "Requester": "Pemohon",
    # ---- clients ----------------------------------------------------------------------
    "Manage client branding, report language, cover style, and host inventory.":
        "Atur branding klien, bahasa laporan, gaya cover, dan inventaris host.",
    "Add client": "Tambah klien",
    "+ Add client": "+ Tambah klien",
    "No clients configured": "Belum ada klien",
    "Add your first client to configure report covers, branding color, and host names.":
        "Tambahkan klien pertama untuk mengatur cover laporan, warna brand, dan nama host.",
    "Search clients...": "Cari klien...",
    "Brand colour": "Warna brand",
    "Colour picker": "Pemilih warna",
    "Default cover": "Cover default",
    "Cover": "Cover",
    "Host inventory": "Inventaris host",
    "New client": "Klien baru",
    "Edit client": "Ubah klien",
    "Edit {name}": "Ubah {name}",
    "Configure default PDF cover layout, report language, branding, and naming rules.":
        "Atur tata letak cover PDF, bahasa laporan, branding, dan aturan penamaan.",
    "Client name": "Nama klien",
    "Default report language": "Bahasa laporan default",
    "English (EN)": "English (EN)",
    "Bahasa Indonesia (ID)": "Bahasa Indonesia (ID)",
    "Client company logo (PNG, JPG, WebP, GIF, BMP or TIFF; max 5 MB; transparent PNG recommended)":
        "Logo perusahaan klien (PNG, JPG, WebP, GIF, BMP atau TIFF; maks. 5 MB; sebaiknya PNG transparan)",
    "Drop the client's logo or browse. Empty margins are trimmed automatically.":
        "Tarik logo klien ke sini atau pilih file. Margin kosong dipotong otomatis.",
    "Remove current logo": "Hapus logo saat ini",
    "Cover image (optional, used by covers {codes}; PNG, JPG, WebP, GIF, BMP or TIFF)":
        "Gambar cover (opsional, dipakai cover {codes}; PNG, JPG, WebP, GIF, BMP atau TIFF)",
    "Drop a cover background image or browse.": "Tarik gambar latar cover ke sini atau pilih file.",
    "Remove cover image": "Hapus gambar cover",
    "Cover image": "Gambar cover",
    "Report text": "Teks laporan",
    "Report title": "Judul laporan",
    "Vulnerability Assessment Report": "Laporan Vulnerability Assessment",
    "Default classification": "Klasifikasi default",
    "Confidential": "Confidential",
    "Document number pattern": "Pola nomor dokumen",
    "Footer line": "Teks footer",
    "Placeholders:": "Placeholder:",
    "Save changes": "Simpan perubahan",
    "Create client": "Buat klien",
    "Cover Preview": "Pratinjau Cover",
    "Cover preview": "Pratinjau cover",
    "Preview updates when you switch Cover A/B/C/D or Language. Save changes to apply brand colour, logo, and title text.":
        "Pratinjau berubah saat Anda mengganti cover atau bahasa. Simpan perubahan agar warna brand, logo, dan judul ikut diterapkan.",
    "Preview updates when you switch the cover or language. Save changes to apply brand colour, logo, and title text.":
        "Pratinjau berubah saat Anda mengganti cover atau bahasa. Simpan perubahan agar warna brand, logo, dan judul ikut diterapkan.",
    "Delete {name}?": "Hapus {name}?",
    "This client has {n} request(s), including {r} retest(s). Deleting the client also deletes all of them, with their findings, PDFs and ZIP files. You will not be able to run a retest against these requests again.":
        "Klien ini memiliki {n} request, termasuk {r} retest. Jika klien dihapus, semuanya ikut terhapus bersama temuan, PDF, dan file ZIP-nya. Retest terhadap request tersebut tidak bisa dijalankan lagi.",
    "This client has no requests. Its logo, cover image and host inventory will be deleted.":
        "Klien ini belum punya request. Logo, gambar cover, dan inventaris host-nya akan dihapus.",
    "Also delete the {n} request(s)": "Hapus juga {n} request tersebut",
    "Delete client": "Hapus klien",
    # ---- host inventory ---------------------------------------------------------------
    "Host Inventory &mdash;": "Inventaris Host &mdash;",
    "Map IP addresses to persistent server names across all assessments for this client.":
        "Petakan alamat IP ke nama server tetap untuk semua asesmen klien ini.",
    "Changes apply to future imports and can be re-applied from request pages.":
        "Perubahan berlaku untuk impor berikutnya dan bisa diterapkan ulang dari halaman request.",
    "Entries (": "Entri (",
    "IP Address": "Alamat IP",
    "Server Name": "Nama Server",
    "Server Name (leave blank to remove)": "Nama Server (kosongkan untuk menghapus)",
    "Add new IP...": "Tambah IP baru...",
    "Server name...": "Nama server...",
    "Save inventory": "Simpan inventaris",
    "Import from CSV": "Impor dari CSV",
    "Import CSV": "Impor CSV",
    "UTF-8 CSV with": "CSV UTF-8 dengan kolom",
    "columns (max 5 MB).": "(maks. 5 MB).",
    "Drop a .csv file here, or click to browse.": "Tarik file .csv ke sini, atau klik untuk memilih.",
    "Bulk paste (IP + Server name)": "Tempel massal (IP + nama server)",
    "Tab, comma, or whitespace separated, one host per line.":
        "Pisahkan dengan tab, koma, atau spasi; satu host di setiap baris.",
    "Apply names": "Terapkan nama",
    # ---- request form -----------------------------------------------------------------
    "New Assessment Request": "Request Asesmen Baru",
    "Edit request {ticket}": "Ubah request {ticket}",
    "Cover colour": "Warna cover",
    "Use client default": "Pakai bawaan klien",
    "Cover colour must be a hex colour such as #0B6E79.":
        "Warna cover harus berupa kode hex seperti #0B6E79.",
    "Set up assessment metadata and link a Nessus scan or upload a .nessus export.":
        "Isi data asesmen, lalu hubungkan scan Nessus atau unggah file .nessus.",
    "Assessment Metadata": "Data Asesmen",
    "Assessment kind": "Jenis asesmen",
    "New assessment": "Asesmen baru",
    "Retest": "Retest",
    "Retests": "Retest",
    "Choose a client...": "Pilih klien...",
    "Parent request (for retest comparison)": "Request awal (pembanding retest)",
    "Choose original assessment...": "Pilih asesmen awal...",
    "Ticket / Document No": "Tiket / No. Dokumen",
    "Report date": "Tanggal laporan",
    "Assessor": "Asesor",
    "Classification": "Klasifikasi",
    "Client default": "Default klien",
    "Cover style": "Gaya cover",
    "Report language": "Bahasa laporan",
    "Scan Source": "Sumber Scan",
    "Upload {ext} file (max {mb} MB)": "Unggah file {ext} (maks. {mb} MB)",
    "Pull from Nessus": "Ambil dari Nessus",
    "(not connected)": "(belum terhubung)",
    "Not connected": "Belum terhubung",
    "Drop a .nessus or .xml file here, or click to browse.":
        "Tarik file .nessus atau .xml ke sini, atau klik untuk memilih.",
    "Search Nessus scan name...": "Cari nama scan Nessus...",
    "Scan Name": "Nama Scan",
    "No Nessus scans found.": "Tidak ada scan Nessus.",
    "Scan run": "Run scan",
    "Latest completed run": "Run terakhir yang selesai",
    "Save details": "Simpan detail",
    "Create request": "Buat request",
    # ---- request detail -----------------------------------------------------------------
    "&middot; Requester:": "&middot; Pemohon:",
    "&middot; Assessor:": "&middot; Asesor:",
    "&middot; Date:": "&middot; Tanggal:",
    "&middot; Classification:": "&middot; Klasifikasi:",
    "&middot; Parent:": "&middot; Request awal:",
    "Edit details": "Ubah detail",
    "Executive Summary PDF": "PDF Executive Summary",
    "Download all PDFs (ZIP)": "Unduh semua PDF (ZIP)",
    "New retest": "Retest baru",
    "Export Excel (.xlsx)": "Ekspor Excel (.xlsx)",
    "Export CSV": "Ekspor CSV",
    "Delete local files": "Hapus file lokal",
    "Delete request": "Hapus request",
    "Request details were updated after the current PDFs were generated. Regenerate reports to update the PDF covers and metadata.":
        "Detail request diubah setelah PDF dibuat. Buat ulang laporan agar cover dan metadata PDF ikut diperbarui.",
    "reports done": "laporan selesai",
    "running)": "berjalan)",
    "pending)": "menunggu)",
    "failed)": "gagal)",
    "Retry {n} failed": "Ulangi {n} yang gagal",
    "Cancel pending (": "Batalkan antrean (",
    "Cancel pending reports in queue?": "Batalkan laporan yang masih antre?",
    "Not scanned in retest (": "Tidak dipindai saat retest (",
    "These hosts were present in the parent assessment but did not appear in this retest scan:":
        "Host berikut ada di asesmen awal tetapi tidak muncul di scan retest ini:",
    "Upload Nessus Scan": "Unggah Scan Nessus",
    "Upload &amp; import": "Unggah &amp; impor",
    "Uploading...": "Mengunggah...",
    "{n} of {total} hosts selected": "{n} dari {total} host dipilih",
    "{n} unnamed": "{n} tanpa nama",
    "Bulk Tools &#9662;": "Alat Massal &#9662;",
    "Select all visible hosts": "Pilih semua host yang tampil",
    "Select valid only": "Pilih yang valid saja",
    "Select Crit / High": "Pilih Critical / High",
    "Select unnamed": "Pilih yang tanpa nama",
    "Clear selection": "Hapus pilihan",
    "Filter IP or server name...": "Filter IP atau nama server...",
    "Filter IP or server name": "Filter IP atau nama server",
    "Minimum severity": "Severity minimum",
    "All severities": "Semua severity",
    "Critical only": "Critical saja",
    "Critical &amp; High": "Critical &amp; High",
    "Validation state": "Status validasi",
    "All validation states": "Semua status validasi",
    "Valid only": "Valid saja",
    "Validation failed": "Validasi gagal",
    "Paste server names": "Tempel nama server",
    "Server names, one IP and name per line": "Nama server, satu IP dan nama di setiap baris",
    "Apply pasted names": "Terapkan nama yang ditempel",
    "Select by IP / CIDR": "Pilih berdasarkan IP / CIDR",
    "IP addresses, CIDR blocks or ranges": "Alamat IP, blok CIDR, atau rentang",
    "Select matching hosts": "Pilih host yang cocok",
    "Cred": "Cred",
    "Uncred": "Uncred",
    "Crit": "Crit",
    "High": "High",
    "Med": "Med",
    "Low": "Low",
    "Validation": "Validasi",
    "No hosts match these filters.": "Tidak ada host yang cocok dengan filter ini.",
    "No hosts have been imported for this request yet.": "Belum ada host yang diimpor untuk request ini.",
    "Checked hosts pass into PDF report generation.": "Host yang dicentang akan dibuatkan laporan PDF.",
    "Unsaved edits": "Ada perubahan belum disimpan",
    "Save server names": "Simpan nama server",
    "Generate selected (": "Buat laporan terpilih (",
    "Generate": "Buat",
    "Regenerate": "Buat ulang",
    "Running": "Berjalan",
    # ---- delete pages -------------------------------------------------------------------
    "Delete request {ticket}?": "Hapus request {ticket}?",
    "This deletes the request for {client} with its hosts, findings, PDFs, ZIP and uploaded scan. You will not be able to run a retest against this request afterwards.":
        "Request untuk {client} akan dihapus bersama host, temuan, PDF, ZIP, dan file scan yang diunggah. Setelah itu, retest terhadap request ini tidak bisa dijalankan.",
    "This request has {n} retest(s). They will be deleted too:":
        "Request ini memiliki {n} retest. Semuanya ikut terhapus:",
    "If you only want to free disk space, use": "Jika hanya ingin mengosongkan disk, gunakan",
    "instead. It keeps the findings so retests still work.":
        "saja. Temuan tetap disimpan sehingga retest masih bisa dijalankan.",
    "Also delete the {n} retest(s)": "Hapus juga {n} retest tersebut",
    "Delete local files for": "Hapus file lokal untuk",
    "This deletes the PDFs, the ZIP and the uploaded .nessus file of this request from this server. Archive them to SharePoint first.":
        "PDF, ZIP, dan file .nessus milik request ini akan dihapus dari server. Arsipkan dulu ke SharePoint.",
    "The hosts, findings and server names stay, so you can still generate the reports again and run retests against this request. The request is marked as archived.":
        "Host, temuan, dan nama server tetap tersimpan, jadi laporan masih bisa dibuat ulang dan retest masih bisa dijalankan. Request ini akan ditandai sebagai diarsipkan.",
    # ---- storage ----------------------------------------------------------------------
    "Local Storage": "Penyimpanan Lokal",
    "Inspect disk usage and archive old request artifacts while preserving scan snapshots in SQLite.":
        "Periksa pemakaian disk dan arsipkan file request lama. Data scan tetap tersimpan di SQLite.",
    "App Data Directory": "Folder Data Aplikasi",
    "SQLite DB, uploads, PDFs &amp; assets": "DB SQLite, unggahan, PDF &amp; aset",
    "Request Local Files (": "File Lokal Request (",
    "Size on disk": "Ukuran di disk",
    "Last Modified": "Terakhir diubah",
    "All folders": "Semua folder",
    "Delete local files for selected requests? They will be archived (DB data kept).":
        "Hapus file lokal request yang dipilih? Request akan diarsipkan (data di DB tetap ada).",
    "No local upload or generated PDF files are currently stored on disk.":
        "Saat ini tidak ada file unggahan atau PDF yang tersimpan di disk.",
    "All statuses": "Semua status",
    # ---- settings ---------------------------------------------------------------------
    "System Settings": "Pengaturan Sistem",
    "Configure consultant branding, Nessus API connection, and portal users.":
        "Atur branding konsultan, koneksi API Nessus, dan pengguna portal.",
    "Audit Log": "Log Audit",
    "Nessus Connection": "Koneksi Nessus",
    "Your Company Branding (Consultant)": "Branding Perusahaan Anda (Konsultan)",
    "Your company name and logo appear on every report: on the cover, in the document sign-off and in the header of every page.":
        "Nama dan logo perusahaan Anda tampil di setiap laporan: di cover, di lembar pengesahan, dan di header setiap halaman.",
    "Your company / consultant organisation": "Nama perusahaan / organisasi konsultan",
    "Your company logo (PNG, JPG, WebP, GIF, BMP or TIFF; max 5 MB; transparent PNG recommended)":
        "Logo perusahaan Anda (PNG, JPG, WebP, GIF, BMP atau TIFF; maks. 5 MB; sebaiknya PNG transparan)",
    "Consultant logo": "Logo konsultan",
    "Built-in default logo": "Logo bawaan",
    "Built-in default logo, used until you upload your own.":
        "Logo bawaan, dipakai sampai Anda mengunggah logo sendiri.",
    "No logo yet: reports show the company name only.":
        "Belum ada logo: laporan hanya menampilkan nama perusahaan.",
    "Drop your company logo or browse. Empty margins are trimmed automatically.":
        "Tarik logo perusahaan Anda ke sini atau pilih file. Margin kosong dipotong otomatis.",
    "Save branding": "Simpan branding",
    "Users (": "Pengguna (",
    "Current account": "Akun saat ini",
    "Reset password": "Reset password",
    "Set role": "Ubah peran",
    "Add User": "Tambah Pengguna",
    "Add user": "Tambah pengguna",
    "Password (min 10 characters)": "Password (minimal 10 karakter)",
    "Admin (full system control)": "Admin (akses penuh ke sistem)",
    "Operator (create, edit, generate)": "Operator (membuat, mengubah, membuat laporan)",
    "Viewer (read &amp; download only)": "Viewer (hanya melihat &amp; mengunduh)",
    "Database &amp; Assets Backup": "Backup Database &amp; Aset",
    "Download a consistent online SQLite snapshot (": "Unduh snapshot SQLite yang konsisten (",
    ") and branding assets (": ") dan aset branding (",
    "). Raw scan uploads, temporary PDFs, and": "). File scan mentah, PDF sementara, dan",
    "secrets are excluded.": "rahasia tidak ikut disertakan.",
    "Download backup (ZIP)": "Unduh backup (ZIP)",
    # ---- Settings > Updates ---------------------------------------------------------
    "Updates": "Pembaruan",
    "The backup was kept:": "Backup tetap disimpan:",
    "Reports are still being generated. Updating now restarts the app and requeues them.":
        "Laporan masih dibuat. Memperbarui sekarang akan memulai ulang aplikasi dan mengantrekan ulang laporan itu.",
    "Updating…": "Memperbarui…",
    "The app is restarting with the new version. This page reloads when it is back.":
        "Aplikasi dimulai ulang dengan versi baru. Halaman ini dimuat ulang saat aplikasi sudah kembali.",
    "A backup was saved:": "Backup disimpan:",
    "The new version did not come back in 3 minutes; this page keeps checking. To roll back, set":
        "Versi baru belum kembali dalam 3 menit; halaman ini terus mengecek. Untuk rollback, set",
    "in .env and run": "di .env lalu jalankan",
    "Current version": "Versi saat ini",
    "Version": "Versi",
    "Commit": "Commit",
    "Channel (IMAGE_TAG)": "Kanal (IMAGE_TAG)",
    "Latest version": "Versi terbaru",
    "Update checks are turned off": "Pengecekan pembaruan dimatikan",
    "Pinned": "Dikunci",
    "Development build": "Build pengembangan",
    "Cannot check right now": "Tidak bisa mengecek sekarang",
    "Update available": "Pembaruan tersedia",
    "Up to date": "Sudah terbaru",
    "Not checked": "Belum dicek",
    "Release": "Rilis",
    "Date": "Tanggal",
    "Apply update": "Terapkan pembaruan",
    "A backup ZIP is saved to data/backups/ first. The app restarts for a short while.":
        "Backup ZIP disimpan ke data/backups/ lebih dulu. Aplikasi akan restart sebentar.",
    "Update anyway, even if reports are being generated":
        "Tetap perbarui, walau laporan sedang dibuat",
    "Update now": "Perbarui sekarang",
    "Check again": "Cek lagi",
    "Cannot check for updates right now.": "Tidak bisa mengecek pembaruan sekarang.",
    "Update checks are turned off (UPDATE_CHECK=false).":
        "Pengecekan pembaruan dimatikan (UPDATE_CHECK=false).",
    "Development build.": "Build pengembangan.",
    "Pinned to IMAGE_TAG={tag}; change .env to update.":
        "Dikunci ke IMAGE_TAG={tag}; ubah .env untuk memperbarui.",
    "UPDATER_TOKEN is not set in .env, so the updater cannot be asked to update.":
        "UPDATER_TOKEN belum diisi di .env, jadi updater tidak bisa diminta memperbarui.",
    "This is a development build; there is nothing to update.":
        "Ini build pengembangan; tidak ada yang perlu diperbarui.",
    "The updater is unreachable.": "Updater tidak bisa dihubungi.",
    "The updater rejected the token.": "Updater menolak token.",
    "The updater request failed.": "Permintaan ke updater gagal.",
    "The updater answered with HTTP {code}.": "Updater menjawab dengan HTTP {code}.",
    "No newer image was available. If a build was just pushed, it may still be publishing — try again in a few minutes.":
        "Tidak ada image yang lebih baru. Jika build baru saja di-push, mungkin masih dipublikasikan — coba lagi beberapa menit lagi.",
    "GHCR refused access to the image. If it is private, set GITHUB_TOKEN to a token with read:packages.":
        "GHCR menolak akses ke image. Jika image-nya privat, isi GITHUB_TOKEN dengan token yang punya read:packages.",
    "GHCR rejected GITHUB_TOKEN. It needs the read:packages scope.":
        "GHCR menolak GITHUB_TOKEN. Token perlu scope read:packages.",
    "The image tag was not found on GHCR.": "Tag image tidak ditemukan di GHCR.",
    "The image has no linux/amd64 build.": "Image tidak punya build linux/amd64.",
    "The image on GHCR has no revision label.": "Image di GHCR tidak punya label revision.",
    "Security Audit Log": "Log Audit Keamanan",
    "Authentication, role changes, configuration updates, backups, and destructive actions.":
        "Login, perubahan peran, perubahan konfigurasi, backup, dan tindakan yang menghapus data.",
    "Filter actor username...": "Filter username pelaku...",
    "Filter action (e.g. auth.login)...": "Filter aksi (misalnya auth.login)...",
    "Timestamp": "Waktu",
    "Actor": "Pelaku",
    "No audit events match this filter.": "Tidak ada catatan audit yang cocok dengan filter ini.",
    "Nessus API Connection": "Koneksi API Nessus",
    "Nessus URL": "URL Nessus",
    "Access Key": "Access Key",
    "Secret Key": "Secret Key",
    "(leave both blank to keep existing)": "(kosongkan keduanya untuk memakai kunci yang ada)",
    "Verify TLS certificate": "Verifikasi sertifikat TLS",
    "Save keys": "Simpan kunci",
    "Test connection": "Uji koneksi",
    "Remove keys": "Hapus kunci",
    "Remove stored Nessus API keys?": "Hapus API key Nessus yang tersimpan?",
    "API Keys Connection": "Koneksi API Key",
    "Set in .env.": "Diatur di .env.",
    "Unreadable keys": "Kunci tidak terbaca",
    "The saved keys can't be read because SECRET_KEY changed. Enter the keys again.":
        "Kunci yang tersimpan tidak bisa dibaca karena SECRET_KEY berubah. Masukkan kuncinya lagi.",
    "Generate API Keys from Nessus Credentials": "Buat API Key dari Akun Nessus",
    "Generating replaces this Nessus user's current API keys. Your Nessus password is never stored.":
        "Membuat kunci baru akan mengganti API key pengguna Nessus ini. Password Nessus Anda tidak pernah disimpan.",
    "Nessus username": "Username Nessus",
    "Nessus password": "Password Nessus",
    "Generate &amp; save keys": "Buat &amp; simpan kunci",
    # ---- error page -------------------------------------------------------------------
    "Error": "Error",
    "Bad Request": "Permintaan Tidak Valid",
    "Forbidden": "Akses Ditolak",
    "Not Found": "Tidak Ditemukan",
    "Conflict": "Konflik",
    "Payload Too Large": "File Terlalu Besar",
    "Too Many Requests": "Terlalu Banyak Permintaan",
    "Internal Server Error": "Kesalahan Server",
    # ---- request status and kind labels ---------------------------------------------------
    "Draft": "Draf",
    "Waiting for scan": "Menunggu scan",
    "Importing": "Mengimpor",
    "Ready to generate": "Siap dibuat",
    "Generating": "Sedang dibuat",
    # ---- flash messages and form errors (Python) -----------------------------------------
    "A request for this client is still being processed. Try again when it finishes.":
        "Masih ada request klien ini yang sedang diproses. Coba lagi setelah selesai.",
    "A scan can only be uploaded while the request has no imported scan.":
        "Scan hanya bisa diunggah selama request belum punya scan yang diimpor.",
    "API keys generated and saved.": "API key berhasil dibuat dan disimpan.",
    "At least one administrator account must remain.": "Harus ada minimal satu akun administrator.",
    "Brand colour must be a hex colour such as #0B6E79.": "Warna brand harus berupa kode hex, misalnya #0B6E79.",
    "Choose English (en), Bahasa Indonesia (id), or the client default.":
        "Pilih English (en), Bahasa Indonesia (id), atau default klien.",
    "Choose a Nessus export (.nessus or .xml file).": "Pilih file ekspor Nessus (.nessus atau .xml).",
    "Choose a Nessus scan.": "Pilih scan Nessus.",
    "Choose a client.": "Pilih klien.",
    "Choose a finished run of this scan, or Latest.": "Pilih run scan yang sudah selesai, atau yang terbaru.",
    "Choose a cover from the list, or the client default.": "Pilih cover dari daftar, atau default klien.",
    "Choose new assessment or retest.": "Pilih asesmen baru atau retest.",
    "Choose the .nessus file to upload.": "Pilih file .nessus yang akan diunggah.",
    "Choose the original request this retest follows.": "Pilih request awal yang menjadi dasar retest ini.",
    "Choose where the scan comes from.": "Pilih sumber scan.",
    "Client name must be 200 characters or fewer.": "Nama klien maksimal 200 karakter.",
    "Could not import inventory due to a concurrent edit.":
        "Inventaris gagal diimpor karena sedang diubah di tempat lain.",
    "Could not update inventory due to a concurrent edit.":
        "Inventaris gagal diperbarui karena sedang diubah di tempat lain.",
    "Current password is incorrect.": "Password saat ini salah.",
    "Database file not found.": "File database tidak ditemukan.",
    "Database snapshot failed integrity check.": "Snapshot database gagal dicek integritasnya.",
    "Default cover must be one of the listed covers.": "Cover default harus salah satu cover yang tersedia.",
    "Enter a client name.": "Isi nama klien.",
    "Enter a ticket or document number.": "Isi nomor tiket atau dokumen.",
    "Enter a username of up to 100 characters.": "Isi username, maksimal 100 karakter.",
    "Enter at least one IP, range or CIDR.": "Isi minimal satu IP, rentang, atau CIDR.",
    "Enter both the access key and the secret key.": "Isi access key dan secret key.",
    "Enter the Nessus username and password.": "Isi username dan password Nessus.",
    "Enter the assessor's name.": "Isi nama asesor.",
    "Enter the report date as YYYY-MM-DD.": "Isi tanggal laporan dengan format YYYY-MM-DD.",
    "Enter who requested the assessment.": "Isi nama pemohon asesmen.",
    "Image resolution is too large.": "Resolusi gambar terlalu besar.",
    "Images must be 5 MB or smaller.": "Ukuran gambar maksimal 5 MB.",
    "Import the scan before generating reports.": "Impor scan dulu sebelum membuat laporan.",
    "Inventory saved.": "Inventaris disimpan.",
    "Nessus connection saved.": "Koneksi Nessus disimpan.",
    "Nessus is not connected. Upload the .nessus file instead.":
        "Nessus belum terhubung. Unggah file .nessus saja.",
    "Nessus keys removed.": "API key Nessus dihapus.",
    "No failed reports to retry.": "Tidak ada laporan gagal yang perlu diulang.",
    "No failed reports passed validation.": "Tidak ada laporan gagal yang lolos validasi.",
    "No pending reports in queue.": "Tidak ada laporan yang sedang antre.",
    "No hosts to generate. Select at least one host that passed validation.":
        "Tidak ada host untuk dibuatkan laporan. Pilih minimal satu host yang lolos validasi.",
    "Only admins can do this.": "Hanya admin yang bisa melakukan ini.",
    "Password updated.": "Password diperbarui.",
    "Your account still uses the default password. Anyone who knows it can sign in.":
        "Akun Anda masih memakai password default. Siapa pun yang mengetahuinya bisa masuk.",
    "Change it now": "Ganti sekarang",
    "Reports are already being generated. Wait until they finish, or regenerate single hosts.":
        "Laporan sedang dibuat. Tunggu sampai selesai, atau buat ulang laporan host secara terpisah.",
    "Request created. A finished scan is imported now; a running scan is imported when Nessus marks it completed.":
        "Request dibuat. Scan yang sudah selesai langsung diimpor; scan yang masih berjalan diimpor setelah Nessus menandainya selesai.",
    "Request created. The scan is being imported.": "Request dibuat. Scan sedang diimpor.",
    "Request details saved. Generate the reports again to apply them to the PDFs.":
        "Detail request disimpan. Buat ulang laporan agar perubahan masuk ke PDF.",
    "SVG logos are not supported; export the logo as PNG (transparent background recommended) and upload that.":
        "Logo SVG tidak didukung. Ekspor logo sebagai PNG (sebaiknya latar transparan), lalu unggah.",
    "Save the connection first.": "Simpan koneksinya dulu.",
    "Select at least one request.": "Pilih minimal satu request.",
    "Server names saved.": "Nama server disimpan.",
    "Settings saved.": "Pengaturan disimpan.",
    "That username is already taken.": "Username itu sudah dipakai.",
    "The CSV file must contain 'ip' and 'server_name' header columns.":
        "File CSV harus punya kolom header 'ip' dan 'server_name'.",
    "The connection is set in .env.": "Koneksi diatur di .env.",
    "The file is larger than the upload limit.": "File melebihi batas unggah.",
    "The host table could not be read. Reload the page and try again.":
        "Tabel host tidak terbaca. Muat ulang halaman, lalu coba lagi.",
    "The new passwords do not match.": "Password baru tidak sama.",
    "The original request has no imported scan yet.": "Request awal belum punya scan yang diimpor.",
    "The original request must belong to the same client.": "Request awal harus milik klien yang sama.",
    "The passwords do not match.": "Password tidak sama.",
    "The report for this host is being generated again.": "Laporan host ini sedang dibuat ulang.",
    "This host was not regenerated. Select it and make sure it passed validation.":
        "Laporan host ini tidak dibuat ulang. Pilih host-nya dan pastikan lolos validasi.",
    "The scan is being imported.": "Scan sedang diimpor.",
    "This file is not a Nessus export. Export the scan as .nessus and try again.":
        "File ini bukan hasil ekspor Nessus. Ekspor scan sebagai .nessus, lalu coba lagi.",
    "Tick the box to confirm that the requests will be deleted too.":
        "Centang kotaknya untuk mengonfirmasi bahwa request ikut dihapus.",
    "Too many failed sign-in attempts. Wait a few minutes and try again.":
        "Terlalu banyak percobaan masuk yang gagal. Tunggu beberapa menit, lalu coba lagi.",
    "Viewers have read-only access.": "Viewer hanya punya akses baca.",
    "Your session expired. Reload the page and try again.": "Sesi Anda habis. Muat ulang halaman, lalu coba lagi.",
    "Invalid username or password.": "Username atau password salah.",
    # Messages with values: "{name}" placeholders match any text.
    "Client {name} saved.": "Klien {name} disimpan.",
    "Client {name} deleted.": "Klien {name} dihapus.",
    "Connected. {n} scans visible.": "Terhubung. {n} scan terlihat.",
    "Cancelled {n} queued report.": "{n} laporan dalam antrean dibatalkan.",
    "Cancelled {n} queued reports.": "{n} laporan dalam antrean dibatalkan.",
    "Generating {n} report.": "Membuat {n} laporan.",
    "Generating {n} reports.": "Membuat {n} laporan.",
    "Retrying {n} failed report.": "Mengulang {n} laporan yang gagal.",
    "Retrying {n} failed reports.": "Mengulang {n} laporan yang gagal.",
    "Selected {n} hosts.": "{n} host dipilih.",
    "Import failed: {e}": "Impor gagal: {e}",
    "Nessus could not be reached: {e}": "Nessus tidak bisa dihubungi: {e}",
    "Nessus scans could not be listed: {e}": "Daftar scan Nessus tidak bisa diambil: {e}",
    "Password reset for {name}.": "Password {name} direset.",
    "Request {ticket} deleted.": "Request {ticket} dihapus.",
    "Role updated for {name} ({role}).": "Peran {name} diubah menjadi {role}.",
    "User {name} deleted.": "Pengguna {name} dihapus.",
    "User {name} ({role}) added.": "Pengguna {name} ({role}) ditambahkan.",
    "Passwords must be at least {n} characters.": "Password minimal {n} karakter.",
    "Passwords must be at most {n} characters.": "Password maksimal {n} karakter.",
    "{label} must be {n} characters or fewer.": "{label} maksimal {n} karakter.",
    "{n} server names saved.": "{n} nama server disimpan.",
    "{n} rows imported.": "{n} baris diimpor.",
    "Images must be {formats} files.": "Gambar harus berformat {formats}.",
    "Images must be valid {formats} files.": "Gambar harus file {formats} yang valid.",
    "Local files deleted ({mb} MB freed). The request is archived.":
        "File lokal dihapus ({mb} MB dikosongkan). Request diarsipkan.",
    "Local files deleted for {n} request ({mb} MB freed).": "File lokal {n} request dihapus ({mb} MB dikosongkan).",
    "Local files deleted for {n} requests ({mb} MB freed).": "File lokal {n} request dihapus ({mb} MB dikosongkan).",
    "{n} server name saved ({m} in this request). Other IP addresses were added to the host inventory.":
        "{n} nama server disimpan ({m} di request ini). IP lainnya ditambahkan ke inventaris host.",
    "{n} server names saved ({m} in this request). Other IP addresses were added to the host inventory.":
        "{n} nama server disimpan ({m} di request ini). IP lainnya ditambahkan ke inventaris host.",
    "Invalid role {role}; choose admin, operator, or viewer.":
        "Peran {role} tidak valid; pilih admin, operator, atau viewer.",
}

# Text sent to the browser scripts (static/*.js read it from the page).
JS_KEYS = (
    "No file chosen.", "files selected", "Latest completed run", "Generate selected ({n})",
    "{label}: {done} / {total} completed ({pct}%)", "{n} failed",
    "Pause motion", "Resume motion", "Reset view", "Risk Index", "Total Hosts", "Critical",
    "High", "Medium", "Low", "Clean", "Host", "IP", "FQDN", "OS", "Client", "Ticket",
    "Open request", "All clients", "All statuses", "Close", "No hosts to visualize yet",
    "WebGL unavailable — showing table view", "Open 3D Command Center", "3D Overview",
    "Critical hosts", "Hosts with findings", "Loading telemetry...", "Could not load telemetry.",
    "Hosts", "Requests", "Clients", "Status", "Findings",
    "Copied", "Copy failed",
)
ID.update({
    "Highest-risk hosts": "Host berisiko tertinggi",
    "Drag to orbit, scroll to zoom, click a host to inspect.":
        "Seret untuk memutar, gulir untuk zoom, klik host untuk melihat detail.",
    "Overview filters": "Filter ikhtisar",
    "Interactive 3D risk map": "Peta risiko 3D interaktif",
    "No file chosen.": "Belum ada file dipilih.",
    "files selected": "file dipilih",
    "Generate selected ({n})": "Buat laporan terpilih ({n})",
    "{label}: {done} / {total} completed ({pct}%)": "{label}: {done} / {total} selesai ({pct}%)",
    "{n} failed": "{n} gagal",
})

ID.update({
    "Select {name}": "Pilih {name}",
    "Server name for {ip}": "Nama server untuk {ip}",
    "Role for {name}": "Peran {name}",
    "Delete user {name}?": "Hapus pengguna {name}?",
    "Search IP or server name...": "Cari IP atau nama server...",
    "Update cover metadata, report language, or classification.":
        "Ubah data cover, bahasa laporan, atau klasifikasi.",
    "Set up assessment metadata and link a Nessus scan or upload a .nessus export.":
        "Isi data asesmen, lalu hubungkan scan Nessus atau unggah file .nessus.",
})

ID.update({
    "3D Overview": "Ikhtisar 3D",
    "Toggle dark mode": "Aktifkan mode gelap",
    "Light mode": "Mode terang",
    "Dark mode": "Mode gelap",
    "Pause motion": "Jeda gerakan",
    "Resume motion": "Lanjutkan gerakan",
    "Reset view": "Atur ulang tampilan",
    "Risk Index": "Indeks Risiko",
    "Total Hosts": "Total Host",
    "Critical": "Critical",
    "Medium": "Medium",
    "Clean": "Bersih",
    "Host": "Host",
    "IP": "IP",
    "FQDN": "FQDN",
    "OS": "OS",
    "Ticket": "Tiket",
    "Open request": "Buka request",
    "All clients": "Semua klien",
    "All statuses": "Semua status",
    "Close": "Tutup",
    "No hosts to visualize yet": "Belum ada host untuk divisualisasikan",
    "WebGL unavailable — showing table view": "WebGL tidak tersedia — menampilkan tampilan tabel",
    "Open 3D Command Center": "Buka Pusat Komando 3D",
    "3D Security Command Center": "Pusat Komando Keamanan 3D",
    "Live 3D risk map of every client and host.": "Peta risiko 3D langsung untuk setiap klien dan host.",
    "Critical hosts": "Host critical",
    "Hosts with findings": "Host dengan temuan",
    "Loading telemetry...": "Memuat telemetri...",
    "Could not load telemetry.": "Telemetri tidak dapat dimuat.",
    "Requests": "Request",
    "Status": "Status",
    "Findings": "Temuan",
    "Legend": "Legenda",
    "Host details": "Detail host",
    "Cover colour override": "Warna cover khusus",
    "Leave blank to use the client brand colour.": "Kosongkan untuk memakai warna merek klien.",
})

# UI revamp 2026-12: sidebar shell, sign-in page, workflow lane and request rail.
ID.update({
    "Work": "Pekerjaan",
    "System": "Sistem",
    "Open menu": "Buka menu",
    "Close menu": "Tutup menu",
    "Report workflow": "Alur laporan",
    "Settings sections": "Bagian pengaturan",
    "General": "Umum",
    "Dismiss": "Tutup",
    "Choose a file": "Pilih file",
    "or drag it here": "atau seret ke sini",
    "Error {code}": "Galat {code}",
    "Import scan": "Impor scan",
    "Generate reports": "Buat laporan",
    "Delivered": "Terkirim",
    "Scan imported": "Scan diimpor",
    "Hosts reviewed": "Host ditinjau",
    "Reports generated": "Laporan dibuat",
    "Nothing waiting for a scan.": "Tidak ada yang menunggu scan.",
    "No imported scans to review.": "Tidak ada scan yang perlu diperiksa.",
    "No reports rendering right now.": "Tidak ada laporan yang sedang dibuat.",
    "{n} request(s)": "{n} request",
    "{n} host(s)": "{n} host",
    "Total requests": "Total request",
    "In queue": "Dalam antrean",
    "Retest of": "Retest dari",
    "Download the ZIP for the client": "Unduh ZIP untuk klien",
    "From Nessus scan to client-ready report.": "Dari scan Nessus ke laporan siap kirim.",
    "Import a scan, review every host, then generate branded PDF reports and the executive summary for each client.":
        "Impor scan, periksa setiap host, lalu buat laporan PDF bermerek dan ringkasan eksekutif untuk setiap klien.",
    "Use your Nessus Report account.": "Gunakan akun Nessus Report Anda.",
    "Forgot your password? Ask an administrator to reset it in Settings.":
        "Lupa password? Minta administrator mengaturnya ulang di Pengaturan.",
})

_CATALOGS = {"id": ID}
_PLACEHOLDER = re.compile(r"\{(\w+)\}")


def ui_lang(request) -> str:
    lang = request.cookies.get(COOKIE, "") if request is not None else ""
    return lang if lang in UI_LANGS else DEFAULT_UI_LANG


def gettext(text: str, lang: str) -> str:
    """Catalog lookup only (no formatting); English and unknown text come back unchanged."""
    cat = _CATALOGS.get(lang)
    if not cat:
        return text
    return cat.get(" ".join(str(text).split()), text)


_PLURAL = re.compile(r"\{(\w+)\} (\w+)\(s\)")


def _english_plural(text: str, values: dict) -> str:
    """'{n} request(s)' becomes '1 request' or '3 requests' (Indonesian has no plural)."""
    def one(m: re.Match[str]) -> str:
        n = values.get(m.group(1))
        word = m.group(2) if str(n) == "1" else m.group(2) + "s"
        return "{" + m.group(1) + "} " + word
    return _PLURAL.sub(one, text)


def ui_text(text: str, lang: str, **values) -> Markup:
    """Template text: the catalog string is trusted markup, the values are escaped."""
    s = gettext(text, lang)
    if values and "(s)" in s:
        s = _english_plural(s, values)
    out = Markup(s)
    return out.format(**values) if values else out


@lru_cache(maxsize=4)
def _patterns(lang: str) -> list[tuple[re.Pattern[str], str]]:
    """Regexes for catalog keys with {placeholders}, longest literal text first."""
    out = []
    for key, value in _CATALOGS.get(lang, {}).items():
        if "{" not in key:
            continue
        parts = _PLACEHOLDER.split(key)
        rx = "".join(re.escape(p) if i % 2 == 0 else f"(?P<{p}>.+?)" for i, p in enumerate(parts))
        out.append((re.compile(f"^{rx}$", re.S), value))
    out.sort(key=lambda kv: -len(_PLACEHOLDER.sub("", kv[0].pattern)))
    return out


def translate_message(text, lang: str) -> str:
    """Translate an English message built in Python, values included. Plain text out."""
    if text is None:
        return ""
    s = str(text)
    if lang == DEFAULT_UI_LANG or not s:
        return s
    hit = gettext(s, lang)
    if hit != s:
        return hit
    for rx, value in _patterns(lang):
        m = rx.match(s)
        if m:
            return value.format(**m.groupdict())
    return s


def js_strings(lang: str) -> dict[str, str]:
    return {k: gettext(k, lang) for k in JS_KEYS}


def safe_next(path: str | None) -> str:
    """A same-site path to return to after switching language (no open redirect)."""
    p = (path or "/").strip()
    if not p.startswith("/") or p.startswith("//") or "\\" in p or "\n" in p or "\r" in p:
        return "/"
    return p


ID.update({
    "Copy {label}": "Salin {label}",
    "Copied": "Disalin",
    "Copy failed": "Gagal menyalin",
    "ticket number": "nomor ticket",
    "IP address": "alamat IP",
    "Keyboard shortcuts": "Pintasan keyboard",
    "Search this page": "Cari di halaman ini",
    "Go to dashboard": "Buka dasbor",
    "Go to clients": "Buka klien",
    "Show keyboard shortcuts": "Tampilkan pintasan keyboard",
    "then": "lalu",
})
ID.update({
    "Next: attach the scan": "Berikutnya: lampirkan scan",
    "Upload the .nessus export or wait for the linked Nessus scan to finish. The page updates by itself.": "Unggah ekspor .nessus atau tunggu scan Nessus yang ditautkan selesai. Halaman diperbarui otomatis.",
    "Importing the scan": "Mengimpor scan",
    "Hosts appear here when the import finishes. The page updates by itself.": "Host muncul di sini setelah impor selesai. Halaman diperbarui otomatis.",
    "Next: name the hosts": "Berikutnya: beri nama host",
    "Review hosts": "Tinjau host",
    "Next: generate the reports": "Berikutnya: buat laporan",
    "Check the hosts you want, then press Generate selected.": "Centang host yang diinginkan, lalu tekan Buat laporan terpilih.",
    "Go to hosts": "Ke daftar host",
    "Generating reports": "Membuat laporan",
    "You can leave this page; generation continues in the background.": "Anda boleh meninggalkan halaman ini; proses berjalan di latar belakang.",
    "Next: deliver the reports": "Berikutnya: serahkan laporan",
    "Download the ZIP for the client. Edit details and regenerate if anything changes.": "Unduh ZIP untuk klien. Ubah detail dan buat ulang jika ada perubahan.",
    "Set up in three steps": "Siapkan dalam tiga langkah",
    "No requests yet. Work through these once and the first report is ready.": "Belum ada request. Selesaikan langkah ini sekali dan laporan pertama siap.",
    "Add a client": "Tambah klien",
    "Reports are grouped by client, so create the client first.": "Laporan dikelompokkan menurut klien, jadi buat klien dulu.",
    "Connect Nessus or prepare a .nessus export": "Hubungkan Nessus atau siapkan ekspor .nessus",
    "Link Nessus to pick scans directly, or export a .nessus file to upload.": "Hubungkan Nessus untuk memilih scan langsung, atau ekspor file .nessus untuk diunggah.",
    "Connect Nessus": "Hubungkan Nessus",
    "Create your first request": "Buat request pertama Anda",
    "Upload the .nessus export or link a Nessus scan.": "Unggah ekspor .nessus atau tautkan scan Nessus.",
    "Done": "Selesai",
})

# Final fix wave: workflow states, viewer variants, rail state text.
ID.update({
    "Import failed": "Impor gagal",
    "The scan could not be imported. Upload the .nessus export again below.":
        "Scan tidak dapat diimpor. Unggah ulang ekspor .nessus di bawah.",
    "Some reports failed": "Sebagian laporan gagal",
    "Check the failed hosts in the table below, then press {button}.":
        "Periksa host yang gagal di tabel di bawah, lalu tekan {button}.",
    "Hosts without a server name: {n}. Fill them in below, then generate the reports.":
        "Host tanpa nama server: {n}. Isi di bawah, lalu buat laporan.",
    "Upload the .nessus export below.": "Unggah ekspor .nessus di bawah.",
    "Waiting for an editor to attach the scan.": "Menunggu editor melampirkan scan.",
    "Waiting for the linked Nessus scan to finish. The page updates by itself.":
        "Menunggu scan Nessus yang ditautkan selesai. Halaman diperbarui otomatis.",
    "Waiting for an editor to upload the scan again.": "Menunggu editor mengunggah ulang scan.",
    "Waiting for an editor to name the hosts.": "Menunggu editor memberi nama host.",
    "Waiting for an editor to generate the reports.": "Menunggu editor membuat laporan.",
    "Waiting for an editor to retry the failed reports.": "Menunggu editor mengulang laporan yang gagal.",
    "Ask an editor or administrator to complete these steps.":
        "Minta editor atau administrator menyelesaikan langkah ini.",
    "Import failed: {n}. Open the request to upload the scan again.":
        "Impor gagal: {n}. Buka request untuk mengunggah ulang scan.",
    "Ready to deliver": "Siap dikirim",
    "No reports waiting to be delivered.": "Tidak ada laporan yang menunggu dikirim.",
    "Current step": "Langkah saat ini",
})

__all__ = ["COOKIE", "UI_LANGS", "escape", "gettext", "js_strings", "safe_next",
           "translate_message", "ui_lang", "ui_text"]
