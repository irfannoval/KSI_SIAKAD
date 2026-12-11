"""SIMAKAD & E-Learning Polindra v3 - simulasi UAS Keamanan Siber (Kelompok 6).
MODE=vuln   : kondisi SEBELUM perbaikan (sengaja rentan, sesuai temuan wawancara)
MODE=secure : kondisi SESUDAH perbaikan
Jalankan: MODE=secure python app.py   |   penilaian: python lab.py
"""
import hashlib
import os
import re
import secrets
import sqlite3
import time
from functools import wraps

from flask import (
    Flask,
    abort,
    g,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    session,
)
from werkzeug.security import generate_password_hash, check_password_hash

DEFAULT_PW = "Polindra123"
API_KEY = "kunci-api-siakad-demo"

USERS = [
    ("superadmin", "Super#123", "superadmin", "Tim TI", 0, "aktif"),
    ("admin", "Admin#123", "admin", "Bu Mayang", 0, "aktif"),
    ("dosen1", DEFAULT_PW, "dosen", "Pak Budi", 1, "aktif"),
    ("dosen2", DEFAULT_PW, "dosen", "Bu Rina", 1, "aktif"),
    ("mhs1", DEFAULT_PW, "mahasiswa", "Andi Pratama", 1, "aktif"),
    ("mhs2", DEFAULT_PW, "mahasiswa", "Siti Aisyah", 1, "aktif"),
    ("mhs3", DEFAULT_PW, "mahasiswa", "Dewi (Alumni)", 1, "lulus"),
]
NAV = {
    "mahasiswa": [
        ("/dashboard", "Dashboard"),
        ("/grades", "Nilai"),
        ("/materials", "Materi"),
    ],
    "dosen": [
        ("/dashboard", "Dashboard"),
        ("/grades", "Input Nilai"),
        ("/materials", "Materi"),
    ],
    "admin": [
        ("/dashboard", "Dashboard"),
        ("/grades", "Nilai"),
        ("/admin/akademik", "Jadwal & Sanksi"),
    ],
    "superadmin": [
        ("/dashboard", "Dashboard"),
        ("/security", "Pusat Keamanan"),
        ("/audit", "Audit Log"),
        ("/admin/users", "Pengguna"),
        ("/grades", "Nilai"),
    ],
}

def sha(*parts):
    value = "|".join(map(str, parts)).encode()
    return hashlib.sha256(value).hexdigest()


def create_app(mode="secure", db_path=None, idle=120, cookie_secure=False):
    S = mode == "secure"
    app = Flask(__name__)
    app.secret_key = os.urandom(24)
    app.clock = time.time
    db_path = db_path or f"academic_{mode}.db"
    app.db_path = db_path
    if S:
        app.config.update(
            SESSION_COOKIE_HTTPONLY=True,
            SESSION_COOKIE_SAMESITE="Lax",
            SESSION_COOKIE_SECURE=cookie_secure,
        )
    if os.path.exists(db_path):
        os.remove(db_path)
    c = sqlite3.connect(db_path)
    c.executescript(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE,
            password TEXT,
            role TEXT,
            nama TEXT,
            email TEXT,
            status TEXT,
            must_change INT,
            failed INT DEFAULT 0,
            locked_until REAL DEFAULT 0,
            sid TEXT
        );
        CREATE TABLE courses (
            id INTEGER PRIMARY KEY,
            name TEXT,
            dosen_id INT
        );
        CREATE TABLE enroll (
            student_id INT,
            course_id INT
        );
        CREATE TABLE grades (
            id INTEGER PRIMARY KEY,
            student_id INT,
            course_id INT,
            score INT,
            published INT
        );
        CREATE TABLE materials (
            id INTEGER PRIMARY KEY,
            course_id INT,
            title TEXT,
            author TEXT
        );
        CREATE TABLE settings (
            k TEXT PRIMARY KEY,
            v REAL
        );
        CREATE TABLE otp (
            user_id INT,
            code TEXT,
            exp REAL,
            tries INT DEFAULT 0
        );
        CREATE TABLE audit (
            id INTEGER PRIMARY KEY,
            ts REAL,
            actor TEXT,
            action TEXT,
            detail TEXT,
            h TEXT
        );

        INSERT INTO settings VALUES ('nilai_open_until', 0);
        INSERT INTO courses VALUES
            (1, 'Keamanan Siber', 3),
            (2, 'Basis Data', 4);
        INSERT INTO enroll VALUES
            (5, 1),
            (6, 1),
            (6, 2);
        INSERT INTO grades VALUES
            (1, 5, 1, 85, 1),
            (2, 6, 1, 92, 1),
            (3, 6, 2, 78, 0);
        INSERT INTO materials VALUES
            (1, 1, 'Modul 1: Session Management', 'dosen1'),
            (2, 2, 'Modul 1: Normalisasi', 'dosen2');
        """
    )
    for username, password, role, name, must_change, status in USERS:
        stored_password = generate_password_hash(password) if S else password
        c.execute(
            "INSERT INTO users(username,password,role,nama,email,status,must_change) "
            "VALUES(?,?,?,?,?,?,?)",
            (
                username,
                stored_password,
                role,
                name,
                f"{username}@polindra.ac.id",
                status,
                must_change if S else 0,
            ),
        )
    c.commit()
    c.close()

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(db_path)
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def close_db(_):
        d = g.pop("db", None)
        if d:
            d.close()

    def one(sql, *args):
        return db().execute(sql, args).fetchone()

    def many(sql, *args):
        return db().execute(sql, args).fetchall()

    def run(sql, *args):
        db().execute(sql, args)
        db().commit()

    def log(action, detail="", actor=None):
        # Audit log berantai hash (tamper-evident), hanya di mode secure.
        if S:
            last = one("SELECT h FROM audit ORDER BY id DESC LIMIT 1")
            previous_hash = last["h"] if last else "0"
            actor = actor or (g.user["username"] if "user" in g else "-")
            timestamp = app.clock()
            digest = sha(previous_hash, timestamp, actor, action, detail)
            run(
                "INSERT INTO audit(ts,actor,action,detail,h) VALUES(?,?,?,?,?)",
                timestamp,
                actor,
                action,
                detail,
                digest,
            )

    def verify_audit():
        previous_hash = "0"
        query = "SELECT id,ts,actor,action,detail,h FROM audit ORDER BY id"
        for entry_id, timestamp, actor, action, detail, digest in (
            sqlite3.connect(db_path).execute(query)
        ):
            if digest != sha(previous_hash, timestamp, actor, action, detail):
                return False, entry_id
            previous_hash = digest
        return True, None

    app.verify_audit = verify_audit

    def win_left():
        opened_until = one(
            "SELECT v FROM settings WHERE k='nilai_open_until'"
        )["v"]
        return max(0, (opened_until - app.clock()) / 60)

    @app.after_request
    def add_security_headers(response):
        if S:
            response.headers.update(
                {
                    "Content-Security-Policy": (
                        "default-src 'none'; style-src 'self' 'unsafe-inline'; "
                        "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
                    ),
                    "X-Frame-Options": "DENY",
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "no-referrer",
                    "Cache-Control": "no-store",
                }
            )
        return response

    def current_user():
        if not S:  # Cookie polos: bisa dipalsukan, tanpa timeout, logout tidak membatalkan.
            uid = request.cookies.get("uid")
            return one("SELECT * FROM users WHERE id=?", uid) if uid else None

        uid = session.get("uid")
        if not uid:
            return None

        user = one("SELECT * FROM users WHERE id=?", uid)
        if not user:
            session.clear()
            return None

        session_id_changed = user["sid"] != session.get("sid")
        session_expired = app.clock() - session.get("last", 0) > idle
        if session_id_changed or session_expired:
            session.clear()
            return None

        session["last"] = app.clock()
        return user

    def render(template_name, title, **context):
        csrf_token = session.get("csrf", "") if S else ""
        user = current_user()
        return render_template(
            template_name,
            mode=mode,
            S=S,
            user=user,
            csrf=csrf_token,
            title=title,
            nav=NAV.get(user["role"], []) if user else [],
            **context,
        )

    def login_required(roles=None):
        def decorator(view):
            @wraps(view)
            def wrapped(*args, **kwargs):
                user = current_user()
                if not user:
                    return redirect("/login")
                g.user = user
                if S:
                    if request.method == "POST" and not secrets.compare_digest(
                        request.form.get("csrf", ""), session.get("csrf", "")
                    ):
                        abort(400)
                    if (
                        user["must_change"]
                        and request.endpoint not in ("change_password", "logout")
                    ):
                        return redirect("/change-password")
                    if roles and user["role"] not in roles:
                        log("akses_ditolak", request.path)
                        abort(403)
                return view(*args, **kwargs)

            return wrapped

        return decorator

    @app.route("/")
    def index():
        return redirect("/dashboard")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        msg = ""
        if request.method == "POST":
            name = request.form["username"]
            password = request.form["password"]
            now = app.clock()
            if S:
                user = one("SELECT * FROM users WHERE username=?", name)
            else:
                try:
                    user = db().execute(
                        f"SELECT * FROM users WHERE username='{name}' "
                        f"AND password='{password}'"
                    ).fetchone()
                except sqlite3.Error:
                    user = None
            if S and user and user["locked_until"] > now:
                log("login_ditolak_terkunci", actor=name)
                msg = (
                    "Akun terkunci sementara. Coba lagi nanti atau hubungi "
                    "admin akademik."
                )
            else:
                valid_login = (
                    user
                    and user["status"] == "aktif"
                    and (
                        check_password_hash(user["password"], password)
                        if S
                        else True
                    )
                )
                if not valid_login:
                    if S and user:
                        failed_attempts = user["failed"] + 1
                        locked_until = now + 300 if failed_attempts >= 5 else 0
                        run(
                            "UPDATE users SET failed=?,locked_until=? WHERE id=?",
                            failed_attempts,
                            locked_until,
                            user["id"],
                        )
                        log(
                            "akun_terkunci" if locked_until else "login_gagal",
                            actor=name,
                        )
                    elif S:
                        log("login_gagal", "user tidak dikenal", actor=name)
                    if S:
                        msg = "Username atau password salah."
                    elif one("SELECT 1 FROM users WHERE username=?", name):
                        msg = "Password salah."
                    else:
                        msg = "Username tidak terdaftar."
                elif not S:
                    response = make_response(redirect("/dashboard"))
                    response.set_cookie("uid", str(user["id"]))
                    return response
                else:
                    code = f"{secrets.randbelow(10**6):06d}"
                    run(
                        "UPDATE users SET failed=0,locked_until=0 WHERE id=?",
                        user["id"],
                    )
                    run("DELETE FROM otp WHERE user_id=?", user["id"])
                    run(
                        "INSERT INTO otp(user_id,code,exp) VALUES(?,?,?)",
                        user["id"],
                        code,
                        now + 300,
                    )
                    print(
                        f"[EMAIL SIMULASI] ke {user['email']}: kode OTP {code}"
                    )
                    session.clear()
                    session["pre"] = user["id"]
                    log("password_ok", actor=name)
                    return redirect("/otp")
        return render("login.html", "Masuk", msg=msg)

    @app.route("/otp", methods=["GET", "POST"])
    def otp():
        if not S or "pre" not in session:
            return redirect("/login")
        uid = session["pre"]
        msg = ""
        now = app.clock()
        user = one("SELECT * FROM users WHERE id=?", uid)
        otp_record = one("SELECT * FROM otp WHERE user_id=?", uid)
        if request.method == "POST":
            if (
                not otp_record
                or otp_record["exp"] < now
                or otp_record["tries"] >= 3
            ):
                session.clear()
                log("otp_kedaluwarsa", actor=user["username"])
                return redirect("/login")
            if not secrets.compare_digest(
                otp_record["code"], request.form.get("code", "")
            ):
                run("UPDATE otp SET tries=tries+1 WHERE user_id=?", uid)
                log("otp_salah", actor=user["username"])
                msg = "Kode OTP salah."
            else:
                session_id = secrets.token_hex(16)
                run("UPDATE users SET sid=? WHERE id=?", session_id, uid)
                run("DELETE FROM otp WHERE user_id=?", uid)
                session.clear()
                session.update(
                    uid=uid,
                    sid=session_id,
                    last=now,
                    csrf=secrets.token_hex(16),
                )
                log("login_sukses", actor=user["username"])
                return redirect("/dashboard")
        return render(
            "otp.html",
            "Verifikasi OTP",
            email=user["email"],
            code=otp_record["code"] if otp_record else "-",
            msg=msg,
        )

    @app.route("/logout")
    def logout():
        user = current_user()
        if S and user:
            run("UPDATE users SET sid=NULL WHERE id=?", user["id"])
            log("logout", actor=user["username"])
        session.clear()
        response = make_response(redirect("/login"))
        response.delete_cookie("uid")
        return response

    @app.route("/change-password", methods=["GET", "POST"])
    @login_required()
    def change_password():
        msg = ""
        if request.method == "POST":
            password = request.form["password"]
            user = g.user
            invalid_password = (
                len(password) < 8
                or not re.search("[A-Za-z]", password)
                or not re.search(r"\d", password)
                or password == DEFAULT_PW
                or password.lower() == user["username"]
            )
            if S and invalid_password:
                msg = "Minimal 8 karakter, ada huruf dan angka, bukan password awal."
            else:
                stored_password = (
                    generate_password_hash(password) if S else password
                )
                run(
                    "UPDATE users SET password=?,must_change=0 WHERE id=?",
                    stored_password,
                    user["id"],
                )
                log("ganti_password")
                return redirect("/dashboard")
        return render(
            "change_password.html",
            "Ganti Password",
            msg=msg,
            u=g.user,
        )

    @app.route("/dashboard")
    @login_required()
    def dashboard():
        user = g.user
        stats = []
        if user["role"] == "mahasiswa":
            grades = one(
                "SELECT COUNT(*) n,AVG(score) a FROM grades "
                "WHERE student_id=? AND published=1",
                user["id"],
            )
            course_count = one(
                "SELECT COUNT(*) n FROM enroll WHERE student_id=?",
                user["id"],
            )["n"]
            stats = [
                ("Mata kuliah", course_count),
                ("Nilai terbit", grades["n"]),
                ("Rata-rata", round(grades["a"] or 0, 1)),
            ]
        elif user["role"] == "dosen":
            course_count = one(
                "SELECT COUNT(*) n FROM courses WHERE dosen_id=?",
                user["id"],
            )["n"]
            minutes_left = win_left()
            stats = [
                ("Matkul diampu", course_count),
                (
                    "Jadwal input nilai",
                    f"{minutes_left:.0f} mnt" if minutes_left else "Tutup",
                ),
            ]
        elif user["role"] == "admin":
            minutes_left = win_left()
            active_users = one(
                "SELECT COUNT(*) n FROM users WHERE status='aktif'"
            )["n"]
            stats = [
                (
                    "Jadwal input nilai",
                    f"{minutes_left:.0f} mnt" if minutes_left else "Tutup",
                ),
                ("User aktif", active_users),
            ]
        else:
            audit_count = one("SELECT COUNT(*) n FROM audit")["n"]
            locked_users = one(
                "SELECT COUNT(*) n FROM users WHERE locked_until>?",
                app.clock(),
            )["n"]
            if verify_audit()[0] and S:
                audit_status = "VALID"
            elif not S:
                audit_status = "TIDAK ADA"
            else:
                audit_status = "RUSAK"
            stats = [
                ("Event audit", audit_count),
                ("Akun terkunci", locked_users),
                ("Integritas log", audit_status),
            ]
        return render(
            "dashboard.html",
            "Dashboard",
            u=user,
            st=stats,
        )

    GJ = (
        "SELECT g.*,u.nama,c.name cname,c.dosen_id FROM grades g "
        "JOIN users u ON u.id=g.student_id "
        "JOIN courses c ON c.id=g.course_id"
    )
    @app.route("/grades")
    @login_required()
    def grades():
        user = g.user
        if user["role"] == "mahasiswa":
            query = GJ + " WHERE g.student_id=?"
            if S:
                query += " AND g.published=1"
            rows = many(query, user["id"])
        elif user["role"] == "dosen" and S:
            rows = many(GJ + " WHERE c.dosen_id=?", user["id"])
        else:
            rows = many(GJ)
        return render(
            "grades.html",
            "Nilai",
            rows=rows,
            u=user,
            wl=win_left(),
        )

    @app.route("/grades/<int:gid>")
    @login_required()
    def grade_detail(gid):
        grade = one(GJ + " WHERE g.id=?", gid) or abort(404)
        user = g.user
        is_other_student_grade = (
            user["role"] == "mahasiswa"
            and (
                grade["student_id"] != user["id"]
                or not grade["published"]
            )
        )
        is_other_teacher_grade = (
            user["role"] == "dosen"
            and grade["dosen_id"] != user["id"]
        )
        if S and (is_other_student_grade or is_other_teacher_grade):
            log("akses_ditolak", request.path)
            abort(403)
        return render(
            "grade_detail.html",
            "Detail Nilai",
            r=grade,
        )

    @app.route("/grades/<int:gid>/set", methods=["POST"])
    @login_required(["dosen"])
    def grade_set(gid):
        grade = one(GJ + " WHERE g.id=?", gid) or abort(404)
        score = int(request.form["score"])
        if S:
            if grade["dosen_id"] != g.user["id"]:
                log("akses_ditolak", request.path)
                abort(403)
            if not win_left():
                log("input_nilai_di_luar_jadwal", f"grade {gid}")
                abort(403, "Di luar jadwal input nilai")
            if not 0 <= score <= 100:
                abort(400)
        published = 1 if request.form.get("publish") else 0
        run(
            "UPDATE grades SET score=?,published=? WHERE id=?",
            score,
            published,
            gid,
        )
        log("nilai_ubah", f"grade {gid}: {grade['score']}->{score}")
        return redirect("/grades")

    @app.route("/admin/akademik")
    @login_required(["admin"])
    def akademik():
        return render("academic.html", "Jadwal & Sanksi")

    @app.route("/admin/window", methods=["POST"])
    @login_required(["admin"])
    def window():
        opened_until = app.clock() + 60 * int(request.form["menit"])
        run(
            "UPDATE settings SET v=? WHERE k='nilai_open_until'",
            opened_until,
        )
        log("jadwal_nilai_dibuka", request.form["menit"] + " menit")
        return render(
            "notice.html",
            "Jadwal Dibuka",
            message="Jadwal input nilai dibuka.",
        )

    @app.route("/admin/sanction", methods=["POST"])
    @login_required(["admin"])
    def sanction():
        course_id = int(request.form["course_id"])
        score = int(request.form["score"])
        run(
            "UPDATE grades SET score=? WHERE course_id=?",
            score,
            course_id,
        )
        reason = request.form.get("alasan", "-")
        log(
            "nilai_massal",
            f"matkul {course_id} -> {score}; alasan: {reason}",
        )
        return render(
            "notice.html",
            "Sanksi Diterapkan",
            message="Nilai kelas diubah dan tercatat di audit log.",
        )

    @app.route("/materials", methods=["GET", "POST"])
    @login_required(["dosen", "mahasiswa"])
    def materials():
        user = g.user
        if request.method == "POST":
            course_id = int(request.form["course_id"])
            if S:
                is_course_teacher = user["role"] == "dosen" and one(
                    "SELECT 1 FROM courses WHERE id=? AND dosen_id=?",
                    course_id,
                    user["id"],
                )
                if not is_course_teacher:
                    log("akses_ditolak", request.path)
                    abort(403)
            run(
                "INSERT INTO materials(course_id,title,author) VALUES(?,?,?)",
                course_id,
                request.form["title"],
                user["username"],
            )

        materials_query = (
            "SELECT m.*,c.name cname FROM materials m "
            "JOIN courses c ON c.id=m.course_id"
        )
        if S and user["role"] == "mahasiswa":
            rows = many(
                materials_query
                + " WHERE m.course_id IN "
                "(SELECT course_id FROM enroll WHERE student_id=?)",
                user["id"],
            )
        elif S and user["role"] == "dosen":
            rows = many(
                materials_query + " WHERE c.dosen_id=?",
                user["id"],
            )
        else:
            rows = many(materials_query)

        return render(
            "materials.html",
            "Materi",
            rows=rows,
            u=user,
        )

    @app.route("/materials/<int:mid>")
    @login_required(["dosen", "mahasiswa"])
    def material_detail(mid):
        material = one(
            "SELECT m.*,c.name cname,c.dosen_id FROM materials m "
            "JOIN courses c ON c.id=m.course_id WHERE m.id=?",
            mid,
        ) or abort(404)
        user = g.user
        if S:
            is_not_enrolled = user["role"] == "mahasiswa" and not one(
                "SELECT 1 FROM enroll WHERE student_id=? AND course_id=?",
                user["id"],
                material["course_id"],
            )
            is_other_teacher = (
                user["role"] == "dosen"
                and material["dosen_id"] != user["id"]
            )
            if is_not_enrolled or is_other_teacher:
                log("akses_ditolak", request.path)
                abort(403)
        return render(
            "material_detail.html",
            "Detail Materi",
            m=material,
        )

    @app.route("/admin/users")
    @login_required(["superadmin"])
    def admin_users():
        return render(
            "admin_users.html",
            "Pengguna",
            rows=many("SELECT * FROM users"),
            now=app.clock(),
        )

    @app.route("/admin/reset/<int:uid>", methods=["POST"])
    @login_required(["admin", "superadmin"])
    def reset(uid):
        password = (
            generate_password_hash(DEFAULT_PW) if S else DEFAULT_PW
        )
        run(
            "UPDATE users SET password=?,must_change=1,failed=0,"
            "locked_until=0,sid=NULL WHERE id=?",
            password,
            uid,
        )
        log("reset_password", f"user {uid}")
        return render(
            "notice.html",
            "Reset",
            message="Password direset ke password awal; wajib diganti saat login.",
        )

    @app.route("/admin/backup", methods=["POST"])
    @login_required(["superadmin"])
    def backup():
        backup_dir = os.path.join(
            os.path.dirname(os.path.abspath(db_path)),
            "backups",
        )
        os.makedirs(backup_dir, exist_ok=True)
        backup_path = os.path.join(
            backup_dir,
            f"backup_{int(app.clock())}.db",
        )
        destination = sqlite3.connect(backup_path)
        db().backup(destination)
        destination.close()
        with open(backup_path, "rb") as backup_file:
            checksum = hashlib.sha256(backup_file.read()).hexdigest()
        log(
            "backup",
            f"{os.path.basename(backup_path)} sha256={checksum[:16]}",
        )
        return render(
            "backup.html",
            "Backup",
            f=os.path.basename(backup_path),
            h=checksum,
        )

    @app.route("/audit")
    @login_required(["superadmin"])
    def audit():
        ok, bad = verify_audit()
        return render(
            "audit.html",
            "Audit Log",
            rows=many("SELECT * FROM audit ORDER BY id DESC LIMIT 80"),
            ok=ok,
            bad=bad,
        )

    SEV = {
        "akun_terkunci": ("bad", "Brute force terdeteksi"),
        "nilai_massal": ("warn", "Perubahan nilai massal"),
        "input_nilai_di_luar_jadwal": ("warn", "Input nilai di luar jadwal"),
        "akses_ditolak": ("warn", "Percobaan akses tanpa hak"),
        "api_ditolak": ("bad", "API tanpa kunci valid"),
        "otp_salah": ("warn", "OTP salah"),
    }

    @app.route("/security")
    @login_required(["superadmin"])
    def security():
        events = {
            row["action"]: row["n"]
            for row in many(
                "SELECT action,COUNT(*) n FROM audit GROUP BY action"
            )
        }
        event_keys = [
            "login_sukses",
            "login_gagal",
            "otp_salah",
            "akun_terkunci",
            "akses_ditolak",
            "input_nilai_di_luar_jadwal",
            "nilai_massal",
            "api_ditolak",
        ]
        recent_events = many(
            "SELECT * FROM audit ORDER BY id DESC LIMIT 200"
        )
        alerts = [
            row for row in recent_events if row["action"] in SEV
        ][:12]
        return render(
            "security.html",
            "Pusat Keamanan",
            ev=events,
            keys=event_keys,
            mx=max(list(events.values()) + [1]),
            alerts=alerts,
            sev=SEV,
        )

    @app.route("/api/students")
    def api_students():
        if S and not secrets.compare_digest(request.headers.get("X-API-Key", ""), API_KEY):
            log("api_ditolak", actor="api")
            return jsonify(error="unauthorized"), 401
        students = many(
            "SELECT id,username,nama,email FROM users "
            "WHERE role='mahasiswa' AND status='aktif'"
        )
        return jsonify([dict(row) for row in students])

    return app


if __name__ == "__main__":
    app = create_app(
        os.environ.get("MODE", "secure"),
        idle=int(os.environ.get("IDLE", 120)),
        cookie_secure=os.environ.get("COOKIE_SECURE") == "1",
    )
    app.run(port=5000)
