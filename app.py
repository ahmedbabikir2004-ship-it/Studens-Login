import csv
import io
import os
import re
import sqlite3
from functools import wraps
from math import ceil

from flask import (Flask, render_template, request, jsonify,
                   redirect, url_for, session, Response)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-change-me-please")
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "college.db")
PER_PAGE = 10

# أعمدة الفرز المسموحة (تمنع حقن SQL)
SORT_COLUMNS = {
    "id": "s.id", "name": "s.name", "email": "s.email", "phone": "s.phone",
    "age": "s.age", "gender": "s.gender", "course": "c.code",
    "created_at": "s.created_at",
}
PHONE_RE = re.compile(r"^[0-9+\-\s]{7,15}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
CODE_RE = re.compile(r"^[A-Za-z0-9 .\-]{1,20}$")

DEFAULT_COURSES = [
    ("BCA", "Bachelor of Computer Applications"),
    ("BBA", "Bachelor of Business Administration"),
    ("BCom", "Bachelor of Commerce"),
    ("MCA", "Master of Computer Applications"),
]


# ---------------------------------------------------------------- قاعدة البيانات
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")   # لتفعيل المفاتيح الخارجية
    return conn


def create_students_table(conn, name="Students"):
    conn.execute(f"""
        CREATE TABLE {name} (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL,
            phone TEXT NOT NULL,
            age INTEGER NOT NULL,
            gender TEXT NOT NULL,
            course_id INTEGER NOT NULL REFERENCES Courses(id),
            address TEXT NOT NULL,
            created_at TEXT
        )
    """)


def seed_default_courses(conn):
    conn.executemany("INSERT OR IGNORE INTO Courses (code, title) VALUES (?, ?)",
                     DEFAULT_COURSES)


def migrate_students(conn, cols):
    """ينقل الجدول القديم (عمود course نصي) إلى الشكل الجديد (course_id)."""
    if "created_at" not in cols:
        conn.execute("ALTER TABLE Students ADD COLUMN created_at TEXT")
        conn.execute("UPDATE Students SET created_at = datetime('now') "
                     "WHERE created_at IS NULL")

    seed_default_courses(conn)
    # أي مادة مكتوبة في الطلاب القدامى ولم تكن في القائمة تُضاف تلقائيًا
    conn.execute("""
        INSERT OR IGNORE INTO Courses (code, title)
        SELECT DISTINCT TRIM(course), TRIM(course) FROM Students
        WHERE TRIM(course) <> ''
    """)

    conn.execute("DROP TABLE IF EXISTS Students_new")
    create_students_table(conn, "Students_new")
    conn.execute("""
        INSERT INTO Students_new
            (id, name, email, phone, age, gender, course_id, address, created_at)
        SELECT s.id, s.name, s.email, s.phone, s.age, s.gender,
               c.id, s.address, s.created_at
        FROM Students s JOIN Courses c ON c.code = TRIM(s.course)
    """)
    conn.execute("DROP TABLE Students")
    conn.execute("ALTER TABLE Students_new RENAME TO Students")
    print("تم نقل الطلاب إلى بنية المواد الجديدة.")


def init_db():
    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS Courses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT NOT NULL UNIQUE,
            title TEXT NOT NULL
          )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS Admins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL
        )
    """)

    exists = conn.execute("SELECT name FROM sqlite_master "
                          "WHERE type='table' AND name='Students'").fetchone()
    if exists:
        cols = [r["name"] for r in conn.execute("PRAGMA table_info(Students)")]
        if "course_id" not in cols:
            migrate_students(conn, cols)
    else:
        create_students_table(conn)
        seed_default_courses(conn)

    # فهرس منع تكرار البريد
    try:
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_students_email "
                     "ON Students(email)")
    except sqlite3.IntegrityError:
        print("تحذير: توجد رسائل بريد مكررة، احذف المكرر ثم أعد التشغيل.")

    if conn.execute("SELECT COUNT(*) FROM Admins").fetchone()[0] == 0:
        user = os.environ.get("ADMIN_USER", "admin")
        pwd = os.environ.get("ADMIN_PASSWORD", "admin123")
        conn.execute("INSERT INTO Admins (username, password_hash) VALUES (?, ?)",
                     (user, generate_password_hash(pwd)))
        print(f"تم إنشاء مشرف: {user} (غيّر كلمة المرور الافتراضية!)")

    conn.commit()
    conn.close()


def all_courses():
    conn = get_db()
    rows = conn.execute("SELECT * FROM Courses ORDER BY code").fetchall()
    conn.close()
    return rows


# ---------------------------------------------------------------- الحماية
def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not session.get("admin"):
            if request.path.startswith("/api/"):
                return jsonify({"message": "Please log in first"}), 401
            return redirect(url_for("login", next=request.full_path.rstrip("?")))
        return f(*args, **kwargs)
    return wrapper


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    nxt = request.values.get("next", "")
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = get_db()
        admin = conn.execute("SELECT * FROM Admins WHERE username = ?",
                             (username,)).fetchone()
        conn.close()

        if admin and check_password_hash(admin["password_hash"], password):
            session.clear()
            session["admin"] = admin["username"]
            if nxt.startswith("/") and not nxt.startswith("//"):
                return redirect(nxt)
            return redirect(url_for("view_students"))
        error = "Invalid username or password"

    return render_template("login.html", error=error, next=nxt)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------------------------------------------------------------- التحقق
def clean_student(data):
    if not data:
        return None, "Invalid request"

    name = str(data.get("name") or "").strip()
    email = str(data.get("email") or "").strip().lower()
    phone = str(data.get("phone") or "").strip()
    gender = str(data.get("gender") or "").strip()
    address = str(data.get("address") or "").strip()

    if not all([name, email, phone, gender, address,
                data.get("age"), data.get("course_id")]):
        return None, "Please complete all fields"
    if not EMAIL_RE.match(email):
        return None, "Invalid email"
    if not PHONE_RE.match(phone):
        return None, "Invalid phone number"
    try:
        age = int(data.get("age"))
        if age < 1 or age > 120:
            raise ValueError()
    except (ValueError, TypeError):
        return None, "Invalid age"

    try:
        course_id = int(data.get("course_id"))
    except (ValueError, TypeError):
        return None, "Invalid course"

    conn = get_db()
    ok = conn.execute("SELECT 1 FROM Courses WHERE id = ?", (course_id,)).fetchone()
    conn.close()
    if not ok:
        return None, "Course does not exist"

    return (name, email, phone, age, gender, course_id, address), None


def clean_course(data):
    if not data:
        return None, "Invalid request"
    code = str(data.get("code") or "").strip()
    title = str(data.get("title") or "").strip()
    if not code or not title:
        return None, "Please enter both code and title"
    if not CODE_RE.match(code):
        return None, "Code must be 1-20 letters, numbers, spaces, '.' or '-'"
    if len(title) > 100:
        return None, "Title is too long (max 100)"
    return (code, title), None


def build_filter(q):
    if not q:
        return "", ()
    like = f"%{q}%"
    return ("WHERE s.name LIKE ? OR s.email LIKE ? OR s.phone LIKE ? "
            "OR c.code LIKE ? OR c.title LIKE ?",
            (like, like, like, like, like))


# ---------------------------------------------------------------- الصفحات العامة
@app.route("/")
def home():
    return render_template("index.html", courses=all_courses())


@app.route("/register", methods=["POST"])
def register():
    values, error = clean_student(request.get_json(silent=True))
    if error:
        return jsonify({"message": error}), 400

    conn = get_db()
    try:
        conn.execute("""
            INSERT INTO Students
            (name, email, phone, age, gender, course_id, address, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))
        """, values)
        conn.commit()
    except sqlite3.IntegrityError:
        return jsonify({"message": "This email is already registered"}), 409
    finally:
        conn.close()

    return jsonify({"message": "Student registered successfully!"}), 201


# ---------------------------------------------------------------- صفحات المشرف
@app.route("/students")
@login_required
def view_students():
    q = request.args.get("q", "").strip()
    sort = request.args.get("sort", "id")
    order = request.args.get("order", "desc")
    page = request.args.get("page", 1, type=int)

    if sort not in SORT_COLUMNS:
        sort = "id"
    order = "asc" if order == "asc" else "desc"

    where, params = build_filter(q)
    base = "FROM Students s JOIN Courses c ON c.id = s.course_id"
    conn = get_db()

    total = conn.execute(f"SELECT COUNT(*) {base} {where}", params).fetchone()[0]
    pages = max(1, ceil(total / PER_PAGE))
    page = min(max(1, page), pages)

    students = conn.execute(
        f"""SELECT s.*, c.code AS course, c.title AS course_title {base} {where}
            ORDER BY {SORT_COLUMNS[sort]} {order} LIMIT ? OFFSET ?""",
        params + (PER_PAGE, (page - 1) * PER_PAGE)
    ).fetchall()
    conn.close()

    return render_template("students.html", students=students, q=q,
                           sort=sort, order=order, page=page, pages=pages,
                           total=total, courses=all_courses())


@app.route("/export.csv")
@login_required
def export_csv():
    q = request.args.get("q", "").strip()
    where, params = build_filter(q)

    conn = get_db()
    rows = conn.execute(
        f"""SELECT s.*, c.code AS course, c.title AS course_title
            FROM Students s JOIN Courses c ON c.id = s.course_id
            {where} ORDER BY s.id""", params).fetchall()
    conn.close()

    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["ID", "Name", "Email", "Phone", "Age", "Gender",
                     "Course", "Course Title", "Address", "Registered"])
    for r in rows:
        writer.writerow([r["id"], r["name"], r["email"], r["phone"], r["age"],
                         r["gender"], r["course"], r["course_title"],
                         r["address"], r["created_at"]])

    data = "\ufeff" + out.getvalue()
    return Response(data, mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition":
                             "attachment; filename=students.csv"})



@app.route("/courses")
@login_required
def courses_page():
    conn = get_db()
    rows = conn.execute("""
        SELECT c.*, COUNT(s.id) AS students
        FROM Courses c LEFT JOIN Students s ON s.course_id = c.id
        GROUP BY c.id ORDER BY c.code
    """).fetchall()
    conn.close()
    return render_template("courses.html", courses=rows)


# ---------------------------------------------------------------- API الطلاب
@app.route("/api/students/<int:student_id>", methods=["GET"])
@login_required
def get_student(student_id):
    conn = get_db()
    row = conn.execute("SELECT * FROM Students WHERE id = ?",
                       (student_id,)).fetchone()
    conn.close()
    if row is None:
        return jsonify({"message": "Student not found"}), 404
    return jsonify(dict(row))


@app.route("/api/students/<int:student_id>", methods=["PUT"])
@login_required
def update_student(student_id):
    values, error = clean_student(request.get_json(silent=True))
    if error:
        return jsonify({"message": error}), 400

    conn = get_db()
    try:
        cur = conn.execute("""
            UPDATE Students
            SET name=?, email=?, phone=?, age=?, gender=?, course_id=?, address=?
            WHERE id=?
        """, values + (student_id,))
        conn.commit()
    except sqlite3.IntegrityError:
        return jsonify({"message": "This email is already registered"}), 409
    finally:
        conn.close()

    if cur.rowcount == 0:
        return jsonify({"message": "Student not found"}), 404
    return jsonify({"message": "Student updated successfully!"})


@app.route("/api/students/<int:student_id>", methods=["DELETE"])
@login_required
def delete_student(student_id):
    conn = get_db()
    cur = conn.execute("DELETE FROM Students WHERE id = ?", (student_id,))
    conn.commit()
    conn.close()

    if cur.rowcount == 0:
        return jsonify({"message": "Student not found"}), 404
    return jsonify({"message": "Student deleted successfully!"})


# ---------------------------------------------------------------- API المواد
@app.route("/api/courses", methods=["POST"])
@login_required
def add_course():
    values, error = clean_course(request.get_json(silent=True))
    if error:
        return jsonify({"message": error}), 400

    conn = get_db()
    try:
        conn.execute("INSERT INTO Courses (code, title) VALUES (?, ?)", values)
        conn.commit()
    except sqlite3.IntegrityError:
        return jsonify({"message": "A course with this code already exists"}), 409
    finally:
        conn.close()
    return jsonify({"message": "Course added successfully!"}), 201


@app.route("/api/courses/<int:course_id>", methods=["PUT"])
@login_required
def update_course(course_id):
    values, error = clean_course(request.get_json(silent=True))
    if error:
        return jsonify({"message": error}), 400

    conn = get_db()
    try:
        cur = conn.execute("UPDATE Courses SET code=?, title=? WHERE id=?",
                           values + (course_id,))
        conn.commit()
    except sqlite3.IntegrityError:
        return jsonify({"message": "A course with this code already exists"}), 409
    finally:
        conn.close()

    if cur.rowcount == 0:
        return jsonify({"message": "Course not found"}), 404
    return jsonify({"message": "Course updated successfully!"})


@app.route("/api/courses/<int:course_id>", methods=["DELETE"])
@login_required
def delete_course(course_id):
    conn = get_db()
    n = conn.execute("SELECT COUNT(*) FROM Students WHERE course_id = ?",
                     (course_id,)).fetchone()[0]
    if n:
        conn.close()
        return jsonify({"message": f"Cannot delete: {n} student(s) are "
                                   f"enrolled in this course"}), 409

    cur = conn.execute("DELETE FROM Courses WHERE id = ?", (course_id,))
    conn.commit()
    conn.close()

    if cur.rowcount == 0:
        return jsonify({"message": "Course not found"}), 404
    return jsonify({"message": "Course deleted successfully!"})


@app.errorhandler(404)
def not_found(e):
    return render_template("login.html", error="Page not found", next=""), 404


if __name__ == "__main__":
    init_db()
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")