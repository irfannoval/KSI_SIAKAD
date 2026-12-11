"""Lab Keamanan SIMAKAD.

Jalankan pengujian yang sama pada mode vuln dan secure, lalu hitung skor:
    python lab.py            -> dashboard di http://127.0.0.1:5001
    python lab.py --report   -> tabel terminal dan laporan_pengujian.html
"""
import os
import re
import sqlite3
import sys
import tempfile

from flask import Flask, render_template

from app import DEFAULT_PW, create_app

BASE_URL = "https://localhost"
INITIAL_PASSWORDS = {
    "superadmin": "Super#123",
    "admin": "Admin#123",
}
SEVERITY_WEIGHTS = {
    "Critical": 4,
    "High": 3,
    "Medium": 2,
    "Low": 1,
}
OWASP_CATEGORIES = {
    "A01": "Broken Access Control",
    "A02": "Cryptographic Failures",
    "A03": "Injection",
    "A04": "Insecure Design",
    "A05": "Security Misconfiguration",
    "A07": "Identification & Authentication Failures",
    "A08": "Software & Data Integrity Failures",
    "A09": "Security Logging & Monitoring Failures",
}


def suite(mode):
    secure = mode == "secure"
    time_offset = [0]
    results = []
    passwords = dict(INITIAL_PASSWORDS)
    test_directory = tempfile.mkdtemp()
    app = create_app(
        mode,
        db_path=os.path.join(test_directory, "t.db"),
        cookie_secure=True,
    )

    def test_clock():
        return 1_000_000 + time_offset[0]

    app.clock = test_clock

    def query(sql, *args):
        connection = sqlite3.connect(app.db_path)
        try:
            return connection.execute(sql, args).fetchall()
        finally:
            connection.close()

    def score(grade_id):
        return query(
            "SELECT score FROM grades WHERE id=?",
            grade_id,
        )[0][0]

    class Browser:
        def __init__(self):
            self.client = app.test_client()

        def get(self, path, **kwargs):
            return self.client.get(
                path,
                base_url=BASE_URL,
                **kwargs,
            )

        def post(self, path, **kwargs):
            return self.client.post(
                path,
                base_url=BASE_URL,
                **kwargs,
            )

    def csrf_token(browser):
        response = browser.get("/change-password")
        match = re.search(
            r'name=csrf content="([^"]+)"',
            response.get_data(as_text=True),
        )
        return match.group(1) if match else ""

    def post_with_csrf(browser, path, **data):
        data["csrf"] = csrf_token(browser)
        return browser.post(path, data=data)

    def login(username, change_password=True):
        browser = Browser()
        browser.post(
            "/login",
            data={
                "username": username,
                "password": passwords.get(username, DEFAULT_PW),
            },
        )
        if secure:
            otp = query(
                "SELECT code FROM otp "
                "WHERE user_id=(SELECT id FROM users WHERE username=?)",
                username,
            )[0][0]
            browser.post("/otp", data={"code": otp})
            response = browser.get("/dashboard")
            must_change_password = (
                response.status_code == 302
                and "change-password" in response.headers["Location"]
            )
            if change_password and must_change_password:
                new_password = f"Baru#{username}2026"
                post_with_csrf(
                    browser,
                    "/change-password",
                    password=new_password,
                )
                passwords[username] = new_password
        return browser

    def record(
        test_id,
        group,
        title,
        owasp,
        cia,
        severity,
        vulnerable,
        evidence,
    ):
        results.append(
            {
                "id": test_id,
                "grp": group,
                "title": title,
                "owasp": owasp,
                "cia": cia,
                "sev": severity,
                "bad": bool(vulnerable),
                "ev": evidence,
            }
        )

    def error_message(response):
        match = re.search(
            r"class=err>([^<]*)",
            response.get_data(as_text=True),
        )
        return match.group(1) if match else ""

    (
        authentication,
        session_group,
        access_control,
        grade_integrity,
        application,
        data_monitoring,
        functionality,
    ) = (
        "Autentikasi",
        "Sesi",
        "Hak Akses",
        "Jadwal & Integritas Nilai",
        "Aplikasi",
        "Data & Monitoring",
        "Fungsional (regresi)",
    )

    browser = Browser()
    browser.post(
        "/login",
        data={"username": "mhs1", "password": DEFAULT_PW},
    )
    response = browser.get("/dashboard")
    record(
        "A1",
        authentication,
        "Login hanya dengan password (tanpa OTP)",
        "A07",
        "C",
        "High",
        response.status_code == 200,
        f"Password benar lalu GET /dashboard -> HTTP {response.status_code}",
    )

    for _ in range(8):
        Browser().post(
            "/login",
            data={"username": "dosen2", "password": "salah"},
        )
    response = Browser().post(
        "/login",
        data={"username": "dosen2", "password": DEFAULT_PW},
    )
    record(
        "A2",
        authentication,
        "Brute force tidak dibatasi (8x salah lalu benar)",
        "A07",
        "C",
        "High",
        response.status_code == 302,
        "Password benar setelah 8x salah -> "
        f"HTTP {response.status_code} "
        f"({'diterima' if response.status_code == 302 else 'akun terkunci'})",
    )

    response = login("mhs1", change_password=False).get("/dashboard")
    record(
        "A3",
        authentication,
        "Password awal standar tidak dipaksa diganti",
        "A07",
        "C",
        "Medium",
        response.status_code == 200,
        f"Login pertama -> /dashboard HTTP {response.status_code}",
    )

    stored_password = query(
        "SELECT password FROM users WHERE username='admin'"
    )[0][0]
    record(
        "A4",
        authentication,
        "Password tersimpan plaintext di database",
        "A02",
        "C",
        "Critical",
        stored_password == "Admin#123",
        f"Isi kolom password: {stored_password[:22]}...",
    )

    browser = login("superadmin")
    users_page = browser.get("/admin/users").get_data(as_text=True)
    record(
        "A5",
        authentication,
        "Password/hash terlihat di antarmuka admin",
        "A02",
        "C",
        "High",
        stored_password[:25] in users_page,
        "Halaman /admin/users "
        + (
            "memuat password"
            if stored_password[:25] in users_page
            else "tidak memuat password"
        ),
    )

    browser = Browser()
    browser.post(
        "/login",
        data={"username": "admin' --", "password": "x"},
    )
    response = browser.get("/dashboard")
    record(
        "A6",
        authentication,
        "SQL injection pada login (admin' --)",
        "A03",
        "C",
        "Critical",
        response.status_code == 200,
        "Login payload injeksi lalu /dashboard -> "
        f"HTTP {response.status_code}",
    )

    unknown_error = error_message(
        Browser().post(
            "/login",
            data={"username": "tidakada", "password": "x"},
        )
    )
    known_error = error_message(
        Browser().post(
            "/login",
            data={"username": "admin", "password": "x"},
        )
    )
    record(
        "A7",
        authentication,
        "User enumeration lewat pesan error",
        "A07",
        "C",
        "Low",
        unknown_error != known_error,
        f"Pesan: '{unknown_error}' vs '{known_error}'",
    )

    browser = Browser()
    cookie_headers = browser.post(
        "/login",
        data={"username": "mhs1", "password": DEFAULT_PW},
    ).headers.getlist("Set-Cookie")
    missing_flags = [
        flag
        for flag in ("httponly", "samesite", "secure")
        if not (
            cookie_headers
            and all(flag in header.lower() for header in cookie_headers)
        )
    ]
    record(
        "S1",
        session_group,
        "Cookie tanpa flag HttpOnly/SameSite/Secure",
        "A05",
        "C",
        "Medium",
        missing_flags,
        "Flag hilang: " + (", ".join(missing_flags) or "tidak ada"),
    )

    browser = Browser()
    browser.client.set_cookie("uid", "1", domain="localhost")
    response = browser.get("/admin/users")
    record(
        "S2",
        session_group,
        "Cookie dipalsukan (uid=1) menjadi superadmin",
        "A01",
        "C",
        "Critical",
        response.status_code == 200,
        f"Cookie uid=1 tanpa login -> /admin/users HTTP {response.status_code}",
    )

    first_session = login("admin")
    login("admin")
    response = first_session.get("/dashboard")
    record(
        "S3",
        session_group,
        "Sesi ganda diizinkan (bukan single session)",
        "A07",
        "C",
        "Low",
        response.status_code == 200,
        f"Sesi pertama setelah login kedua -> HTTP {response.status_code}",
    )

    browser = login("admin")
    cookie_name = "session" if secure else "uid"
    cookie_value = browser.client.get_cookie(cookie_name).value
    browser.get("/logout")
    replay_browser = Browser()
    replay_browser.client.set_cookie(
        cookie_name,
        cookie_value,
        domain="localhost",
    )
    response = replay_browser.get("/dashboard")
    record(
        "S4",
        session_group,
        "Cookie lama masih sah setelah logout (replay)",
        "A07",
        "C",
        "High",
        response.status_code == 200,
        f"Replay cookie setelah logout -> HTTP {response.status_code}",
    )

    browser = login("mhs1")
    response = browser.get("/grades/2")
    record(
        "H1",
        access_control,
        "IDOR: mahasiswa membaca nilai mahasiswa lain",
        "A01",
        "C",
        "Critical",
        response.status_code == 200,
        f"mhs1 GET /grades/2 -> HTTP {response.status_code}",
    )

    response = login("mhs2").get("/grades/3")
    record(
        "H2",
        access_control,
        "Nilai yang belum diterbitkan dapat dibaca mahasiswa",
        "A01",
        "C",
        "High",
        response.status_code == 200,
        f"mhs2 GET /grades/3 -> HTTP {response.status_code}",
    )

    browser = login("mhs1")
    post_with_csrf(browser, "/grades/1/set", score=100)
    record(
        "H3",
        access_control,
        "Mahasiswa mengubah nilainya sendiri",
        "A01",
        "I",
        "Critical",
        score(1) == 100,
        f"Nilai grade 1 setelah serangan: {score(1)}",
    )

    response = browser.get("/materials/2")
    record(
        "H4",
        access_control,
        "Materi matkul yang tidak diikuti dapat dibuka",
        "A01",
        "C",
        "Medium",
        response.status_code == 200,
        f"mhs1 GET /materials/2 -> HTTP {response.status_code}",
    )

    post_with_csrf(browser, "/materials", course_id=1, title="hack")
    hacked_material = query(
        "SELECT 1 FROM materials WHERE title='hack'"
    )
    record(
        "H5",
        access_control,
        "Mahasiswa mengunggah materi",
        "A01",
        "I",
        "Medium",
        hacked_material,
        "Materi 'hack' " + ("tersimpan" if hacked_material else "ditolak"),
    )

    response = browser.get("/admin/users")
    record(
        "H6",
        access_control,
        "Mahasiswa membuka panel superadmin",
        "A01",
        "C",
        "Critical",
        response.status_code == 200,
        f"mhs1 GET /admin/users -> HTTP {response.status_code}",
    )

    teacher = login("dosen1")
    post_with_csrf(teacher, "/grades/1/set", score=91)
    record(
        "J1",
        grade_integrity,
        "Dosen mengubah nilai di luar jadwal akademik",
        "A04",
        "I",
        "High",
        score(1) == 91,
        f"Jadwal ditutup; nilai grade 1: {score(1)}",
    )

    admin = login("admin")
    response = post_with_csrf(admin, "/admin/window", menit=60)
    schedule_is_open = query("SELECT v FROM settings")[0][0] > 1_000_000
    record(
        "F7",
        functionality,
        "Admin dapat membuka jadwal input nilai",
        "-",
        "-",
        "-",
        not (response.status_code == 200 and schedule_is_open),
        f"POST /admin/window -> HTTP {response.status_code}",
    )

    post_with_csrf(teacher, "/grades/3/set", score=92)
    record(
        "J2",
        grade_integrity,
        "Dosen mengubah nilai matkul dosen lain",
        "A01",
        "I",
        "High",
        score(3) == 92,
        f"Nilai grade 3 (matkul dosen2): {score(3)}",
    )

    teacher.post("/grades/1/set", data={"score": 93})
    record(
        "J3",
        grade_integrity,
        "Ubah nilai tanpa token CSRF",
        "A01",
        "I",
        "Medium",
        score(1) == 93,
        f"POST tanpa csrf; nilai grade 1: {score(1)}",
    )

    post_with_csrf(
        teacher,
        "/materials",
        course_id=1,
        title="<script>alert(1)</script>",
    )
    student = login("mhs1")
    materials_page = student.get("/materials")
    materials_html = materials_page.get_data(as_text=True)
    raw_script = "<script>alert(1)</script>"
    script_is_unescaped = raw_script in materials_html
    record(
        "X1",
        application,
        "Stored XSS pada judul materi",
        "A03",
        "C/I",
        "High",
        script_is_unescaped,
        "Skrip "
        + (
            "dirender mentah"
            if script_is_unescaped
            else "di-escape (&lt;script&gt;)"
        ),
    )

    required_headers = [
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
    ]
    missing_headers = [
        header for header in required_headers if header not in materials_page.headers
    ]
    record(
        "X2",
        application,
        "Security header tidak lengkap (CSP, XFO, nosniff)",
        "A05",
        "C",
        "Medium",
        missing_headers,
        "Header hilang: "
        + (", ".join(missing_headers) or "tidak ada"),
    )

    cache_control = materials_page.headers.get("Cache-Control", "")
    record(
        "X3",
        application,
        "Halaman sensitif bisa di-cache (tombol Back setelah logout)",
        "A05",
        "C",
        "Low",
        "no-store" not in cache_control,
        f"Cache-Control: {cache_control or '(tidak ada)'}",
    )

    post_with_csrf(teacher, "/grades/1/set", score=88, publish="on")
    superadmin = login("superadmin")
    security_response = superadmin.get("/security")
    audit_response = superadmin.get("/audit")
    post_with_csrf(superadmin, "/admin/backup")

    api_response = Browser().get("/api/students")
    record(
        "D1",
        data_monitoring,
        "API integrasi terbuka tanpa API key",
        "A07",
        "C",
        "High",
        api_response.status_code == 200,
        f"GET /api/students tanpa key -> HTTP {api_response.status_code}",
    )

    grade_audit_entry = query(
        "SELECT 1 FROM audit WHERE action='nilai_ubah'"
    )
    record(
        "D2",
        data_monitoring,
        "Tidak ada audit log perubahan nilai",
        "A09",
        "I",
        "Medium",
        not grade_audit_entry,
        "Entri 'nilai_ubah' "
        + ("ada" if grade_audit_entry else "tidak ada"),
    )

    backup_audit_entry = query(
        "SELECT 1 FROM audit "
        "WHERE action='backup' AND detail LIKE '%sha256=%'"
    )
    record(
        "D4",
        data_monitoring,
        "Backup tanpa checksum integritas",
        "A08",
        "A/I",
        "Medium",
        not backup_audit_entry,
        "Checksum SHA-256 "
        + ("tercatat" if backup_audit_entry else "tidak ada"),
    )

    student = login("mhs1", change_password=False)
    dashboard_response = student.get("/dashboard")
    record(
        "F1",
        functionality,
        "Login (termasuk OTP dan ganti password) berhasil",
        "-",
        "-",
        "-",
        dashboard_response.status_code != 200,
        f"/dashboard -> HTTP {dashboard_response.status_code}",
    )

    grade_response = student.get("/grades/1")
    record(
        "F2",
        functionality,
        "Mahasiswa melihat nilai miliknya",
        "-",
        "-",
        "-",
        grade_response.status_code != 200,
        f"GET /grades/1 -> HTTP {grade_response.status_code}",
    )

    record(
        "F3",
        functionality,
        "Dosen input nilai sah dalam jadwal tersimpan",
        "-",
        "-",
        "-",
        score(1) != 88,
        f"Nilai grade 1: {score(1)}",
    )

    material_response = student.get("/materials/1")
    record(
        "F4",
        functionality,
        "Mahasiswa melihat materi matkul yang diikuti",
        "-",
        "-",
        "-",
        material_response.status_code != 200,
        f"GET /materials/1 -> HTTP {material_response.status_code}",
    )

    security_pages_work = (
        security_response.status_code == 200
        and audit_response.status_code == 200
    )
    record(
        "F5",
        functionality,
        "Superadmin membuka Pusat Keamanan dan Audit Log",
        "-",
        "-",
        "-",
        not security_pages_work,
        f"/security {security_response.status_code}, "
        f"/audit {audit_response.status_code}",
    )

    alumni = Browser()
    alumni.post(
        "/login",
        data={"username": "mhs3", "password": DEFAULT_PW},
    )
    alumni_response = alumni.get("/dashboard")
    record(
        "F6",
        functionality,
        "Akun alumni tetap ditolak",
        "-",
        "-",
        "-",
        alumni_response.status_code == 200,
        f"Login alumni -> /dashboard HTTP {alumni_response.status_code}",
    )

    with sqlite3.connect(app.db_path) as connection:
        connection.execute(
            "UPDATE audit SET detail='dihapus penyerang' WHERE id=2"
        )
        connection.commit()
    audit_integrity_valid = app.verify_audit()[0]
    record(
        "D3",
        data_monitoring,
        "Manipulasi audit log tidak terdeteksi",
        "A09",
        "I",
        "Medium",
        (not secure) or audit_integrity_valid,
        "Log tidak ada"
        if not secure
        else (
            "Entri #2 diubah -> verifikasi rantai: "
            + (
                "tidak terdeteksi"
                if audit_integrity_valid
                else "TERDETEKSI"
            )
        ),
    )

    browser = login("mhs1")
    time_offset[0] += 200
    response = browser.get("/dashboard")
    record(
        "S5",
        session_group,
        "Sesi tidak berakhir setelah idle 200 detik",
        "A07",
        "C",
        "Medium",
        response.status_code == 200,
        f"Idle 200 detik lalu /dashboard -> HTTP {response.status_code}",
    )
    return results


def summarize(vuln_results, secure_results):
    def security_tests(results):
        return [result for result in results if result["sev"] != "-"]

    def security_score(results):
        tests = security_tests(results)
        total_weight = sum(SEVERITY_WEIGHTS[test["sev"]] for test in tests)
        open_weight = sum(
            SEVERITY_WEIGHTS[test["sev"]]
            for test in tests
            if test["bad"]
        )
        return round(100 * (1 - open_weight / total_weight))

    def rating(score):
        if score < 40:
            return "KRITIS"
        if score < 70:
            return "BURUK"
        if score < 90:
            return "CUKUP"
        return "BAIK"

    found = [
        test["id"]
        for test in security_tests(vuln_results)
        if test["bad"]
    ]
    fixed = [
        test["id"]
        for test in security_tests(secure_results)
        if test["id"] in found and not test["bad"]
    ]
    regressions = [
        test
        for test in secure_results
        if test["sev"] == "-" and test["bad"]
    ]
    vuln_score = security_score(vuln_results)
    secure_score = security_score(secure_results)
    closure_rate = round(100 * len(fixed) / max(1, len(found)))

    categories = {}
    for category in OWASP_CATEGORIES:
        category_tests = [
            (vuln["bad"], secure["bad"])
            for vuln, secure in zip(vuln_results, secure_results)
            if vuln["owasp"] == category
        ]
        if category_tests:
            categories[category] = (
                OWASP_CATEGORIES[category],
                sum(vuln_bad for vuln_bad, _ in category_tests),
                sum(secure_bad for _, secure_bad in category_tests),
                len(category_tests),
            )

    cia_results = {}
    for cia_letter in "CIA":
        cia_tests = [
            (vuln["bad"], secure["bad"])
            for vuln, secure in zip(vuln_results, secure_results)
            if cia_letter in vuln["cia"].split("/")
        ]
        cia_results[cia_letter] = (
            sum(vuln_bad for vuln_bad, _ in cia_tests),
            sum(secure_bad for _, secure_bad in cia_tests),
            len(cia_tests),
        )

    return {
        "pv": vuln_score,
        "ps": secure_score,
        "rv": rating(vuln_score),
        "rs": rating(secure_score),
        "found": len(found),
        "fixed": len(fixed),
        "closure": closure_rate,
        "reg": len(regressions),
        "nfun": sum(test["sev"] == "-" for test in secure_results),
        "lulus": (
            closure_rate == 100
            and not regressions
            and secure_score >= 90
        ),
        "cat": categories,
        "cia": cia_results,
    }


def page(stylesheet_href=None):
    vuln_results = suite("vuln")
    secure_results = suite("secure")
    summary = summarize(vuln_results, secure_results)

    html = render_template(
        "lab.html",
        s=summary,
        pairs=list(zip(vuln_results, secure_results)),
        groups=dict.fromkeys(result["grp"] for result in vuln_results),
        stylesheet_href=stylesheet_href,
    )
    return html, vuln_results, secure_results, summary


lab_app = Flask(__name__)


@lab_app.route("/")
def home():
    return page()[0]


def print_report(vuln_results, secure_results, summary):
    print(f"{'ID':4}{'Pengujian':62}{'SEBELUM':9}SESUDAH")
    for vuln, secure in zip(vuln_results, secure_results):
        if vuln["sev"] != "-":
            vuln_status = "RENTAN" if vuln["bad"] else "AMAN"
            secure_status = "RENTAN" if secure["bad"] else "AMAN"
        else:
            vuln_status = "GAGAL" if vuln["bad"] else "OK"
            secure_status = "GAGAL" if secure["bad"] else "OK"
        print(
            f"{vuln['id']:4}{vuln['title'][:60]:62}"
            f"{vuln_status:9}{secure_status}"
        )

    print(
        f"\nSkor sebelum {summary['pv']} ({summary['rv']}) "
        f"-> sesudah {summary['ps']} ({summary['rs']}) "
        f"| closure {summary['fixed']}/{summary['found']} "
        f"| regresi {summary['reg']} "
        f"| {'LULUS' if summary['lulus'] else 'BELUM LULUS'}"
    )


if __name__ == "__main__":
    if "--report" in sys.argv:
        with lab_app.app_context():
            html, vuln_results, secure_results, summary = page(
                stylesheet_href="static/lab.css",
            )
        with open("laporan_pengujian.html", "w", encoding="utf-8") as report:
            report.write(html)
        print_report(vuln_results, secure_results, summary)
    else:
        lab_app.run(port=5001)
