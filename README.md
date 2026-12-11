# SIMAKAD & E-Learning Polindra v3 (Kelompok 6)

## Menjalankan
```
pip install flask
MODE=vuln python app.py       # SEBELUM perbaikan  -> http://127.0.0.1:5000
MODE=secure python app.py     # SESUDAH perbaikan
python lab.py                 # Lab Keamanan (dashboard penilaian) -> http://127.0.0.1:5001
python lab.py --report        # tabel + laporan_pengujian.html (CSS dari static/lab.css)
```
Windows CMD: `set MODE=secure` lalu `python app.py`. Mode secure: kode OTP email disimulasikan (tampil di halaman OTP + konsol).
Opsional: `IDLE=20` (timeout detik), `COOKIE_SECURE=1` (jika HTTPS).

## Struktur tampilan
- `templates/`: template halaman aplikasi dan dashboard lab (`lab.html`).
- `static/`: stylesheet aplikasi (`style.css`) dan lab (`lab.css`).
- `app.py`: route aplikasi, autentikasi, dan akses database.
- `lab.py`: rangkaian uji keamanan dan laporan.

## Keberhasilan dinilai dari mana
Lab Keamanan menjalankan 35 pengujian otomatis (28 serangan + 7 uji fungsi) yang SAMA ke versi vuln dan secure.
1. **Retest / closure rate:** setiap serangan yang berhasil sebelum perbaikan harus gagal sesudahnya (target 100%).
2. **Tanpa regresi fungsional:** login+OTP, lihat nilai, input nilai, materi, admin tetap berjalan (target 0 gagal).
3. **Skor keamanan >= 90.** Skor = 100 x (1 - bobot temuan terbuka / total bobot); Critical 4, High 3, Medium 2, Low 1.
Hasil dipetakan ke OWASP Top 10 (2021) dan CIA. Hasil terakhir: skor 0 (KRITIS) -> 100, closure 28/28, regresi 0.

## Unsur keamanan yang disimulasikan
| Area | Serangan (vuln) | Pertahanan (secure) |
|---|---|---|
| Autentikasi | Login tanpa OTP, brute force, SQL injection `admin' --`, user enumeration, password plaintext, password awal standar | OTP, lockout 5x, query berparameter, pesan generik, hashing, paksa ganti password + kebijakan |
| Session Management | Cookie `uid` dipalsukan, tanpa flag, tanpa timeout, login ganda, replay setelah logout | Sesi bertanda tangan, HttpOnly/SameSite/Secure, idle timeout, single session, invalidasi server-side |
| Hak akses | IDOR nilai, nilai belum terbit, mahasiswa ubah nilai / unggah materi / buka panel admin | RBAC, cek kepemilikan, status terbit, materi per matkul |
| Integritas nilai | Input di luar jadwal, nilai matkul lain, CSRF | Jadwal dari admin, cek matkul pengampu, token CSRF |
| Aplikasi | Stored XSS, tanpa security header, halaman ter-cache | Auto-escape, CSP/XFO/nosniff/Referrer-Policy, Cache-Control no-store |
| Database & monitoring | API terbuka, tanpa audit log, log bisa dimanipulasi, backup tanpa checksum | API key, audit log berantai hash (tamper-evident), Pusat Keamanan, backup + SHA-256 |

## Matriks hak akses (secure)
| Fitur | Super Admin | Admin | Dosen | Mahasiswa |
|---|---|---|---|---|
| Pengguna, backup, Pusat Keamanan, Audit Log | ✔ | ✘ | ✘ | ✘ |
| Reset password | ✔ | ✔ | ✘ | ✘ |
| Atur jadwal input nilai, sanksi nilai kelas | ✘ | ✔ | ✘ | ✘ |
| Input/ubah nilai | ✘ | ✘ | ✔ matkul sendiri, saat jadwal buka | ✘ |
| Lihat nilai | semua | semua | matkul sendiri | milik sendiri, sudah terbit |
| Materi | ✘ | ✘ | kelola matkul sendiri | lihat matkul yang diikuti |

## Akun uji
superadmin/Super#123, admin/Admin#123; dosen1, dosen2, mhs1, mhs2 password awal `Polindra123` (mhs3 = alumni, ditolak).

## Skenario demo (5 menit)
1. Buka `python lab.py`: tunjukkan skor sebelum vs sesudah, closure rate, tabel per kategori.
2. vuln: login `admin' --` dengan password apa saja -> masuk. secure: ditolak.
3. vuln: buat cookie `uid=1` di DevTools -> jadi superadmin. secure: tidak berlaku.
4. vuln: mhs1 buka `/grades/2`. secure: 403. Lalu superadmin buka Pusat Keamanan dan Audit Log, tunjukkan peringatan dan status integritas VALID.
5. secure: ubah satu baris tabel audit di SQLite -> Audit Log menampilkan RUSAK.

## Keterbatasan (tulis jujur di laporan)
OTP, email, cloud backup disimulasikan. Belum ada enkripsi backup/uji restore, WAF/rate limit jaringan, atau persetujuan ganda untuk perubahan nilai massal. Produksi wajib HTTPS dan penyimpanan sesi terpusat.
