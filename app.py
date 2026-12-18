"""SpendWise - Expense Management System (Flask + SQLite)."""
import hmac
import math
import os
import secrets
import sqlite3
from datetime import date
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("SPENDWISE_DB", os.path.join(BASE_DIR, "spendwise.db"))
CATEGORIES = ["Travel", "Meals", "Accommodation", "Office Supplies",
              "Software", "Training", "Other"]
STATUSES = ["PENDING", "APPROVED", "REJECTED"]

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-me-in-production")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('EMPLOYEE','MANAGER','ADMIN')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS expenses(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  amount REAL NOT NULL CHECK(amount > 0),
  category TEXT NOT NULL,
  expense_date TEXT NOT NULL,
  description TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'PENDING'
         CHECK(status IN ('PENDING','APPROVED','REJECTED')),
  reject_reason TEXT NOT NULL DEFAULT '',
  reviewed_by INTEGER REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE INDEX IF NOT EXISTS ix_expenses_user ON expenses(user_id);
"""


# ---------------------------------------------------------------- database
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def query(sql, args=(), one=False):
    rows = get_db().execute(sql, args).fetchall()
    return (rows[0] if rows else None) if one else rows


def execute(sql, args=()):
    db = get_db()
    cur = db.execute(sql, args)
    db.commit()
    return cur


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript(SCHEMA)
    if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        users = [("Meera Admin", "admin@spendwise.com", "admin123", "ADMIN"),
                 ("Manoj Manager", "manager@spendwise.com", "manager123", "MANAGER"),
                 ("Asha Patel", "employee@spendwise.com", "employee123", "EMPLOYEE"),
                 ("Ravi Kumar", "ravi@spendwise.com", "ravi123", "EMPLOYEE")]
        for name, email, pw, role in users:
            db.execute("INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,?)",
                       (name, email, generate_password_hash(pw), role))
        rows = [(3, 4200, "Travel", "2026-11-10", "Train tickets to Mumbai client visit", "APPROVED", "", 2),
                (3, 1850.5, "Meals", "2026-11-18", "Team lunch during release week", "PENDING", "", None),
                (3, 12000, "Software", "2026-11-20", "Annual design tool licence", "REJECTED",
                 "Please use the company-wide licence instead.", 2),
                (4, 6400, "Accommodation", "2026-11-22", "Hotel for two nights, Pune offsite", "PENDING", "", None),
                (4, 899, "Office Supplies", "2026-11-24", "Notebooks and markers", "APPROVED", "", 2)]
        db.executemany("INSERT INTO expenses(user_id,amount,category,expense_date,description,"
                       "status,reject_reason,reviewed_by) VALUES(?,?,?,?,?,?,?,?)", rows)
    db.commit()
    db.close()


# ------------------------------------------------------------ auth + CSRF
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals.update(csrf_token=csrf_token, CATEGORIES=CATEGORIES,
                             STATUSES=STATUSES, today=lambda: date.today().isoformat())


@app.before_request
def load_user_and_check_csrf():
    g.user = None
    if "uid" in session:
        g.user = query("SELECT * FROM users WHERE id=?", (session["uid"],), one=True)
    if request.method == "POST":
        sent = request.form.get("csrf", "").encode()
        if not hmac.compare_digest(sent, session.get("csrf", "").encode()):
            abort(400, "Invalid form token. Reload the page and try again.")


@app.context_processor
def inject_user():
    return {"user": g.user}


def roles(*allowed):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            if g.user is None:
                return redirect(url_for("login"))
            if g.user["role"] not in allowed:
                abort(403)
            return fn(*a, **kw)
        return wrapper
    return deco


@app.route("/")
def home():
    if g.user is None:
        return redirect(url_for("login"))
    target = {"EMPLOYEE": "employee_home", "MANAGER": "manager_home", "ADMIN": "admin_home"}
    return redirect(url_for(target[g.user["role"]]))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        pw = request.form.get("password", "")
        if not name or "@" not in email:
            flash("Enter your name and a valid email.", "error")
        elif len(pw) < 6:
            flash("Password needs at least 6 characters.", "error")
        elif query("SELECT 1 FROM users WHERE email=?", (email,), one=True):
            flash("That email is already registered.", "error")
        else:
            cur = execute("INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,'EMPLOYEE')",
                          (name, email, generate_password_hash(pw)))
            session.clear()
            session["uid"] = cur.lastrowid
            return redirect(url_for("home"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        u = query("SELECT * FROM users WHERE email=?", (email,), one=True)
        if u and check_password_hash(u["password_hash"], request.form.get("password", "")):
            session.clear()
            session["uid"] = u["id"]
            return redirect(url_for("home"))
        flash("Email or password is incorrect.", "error")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# ----------------------------------------------------------- expense logic
def validate_expense(form):
    """Return (clean_data, errors). Enforces: amount > 0, valid category/date, description."""
    errors = []
    try:
        amount = round(float(form.get("amount", "")), 2)
    except ValueError:
        amount = 0
    if not math.isfinite(amount) or amount <= 0:
        errors.append("Amount must be greater than zero.")
    category = form.get("category", "")
    if category not in CATEGORIES:
        errors.append("Choose a category.")
    try:
        expense_date = date.fromisoformat(form.get("expense_date", "")).isoformat()
    except ValueError:
        expense_date = ""
        errors.append("Enter a valid date.")
    description = form.get("description", "").strip()
    if not description:
        errors.append("Add a short description.")
    return dict(amount=amount, category=category, expense_date=expense_date,
                description=description), errors


def list_expenses(user_id=None, status="", employee="", category=""):
    sql = ("SELECT e.*, u.name AS employee_name, r.name AS reviewer_name FROM expenses e "
           "JOIN users u ON u.id=e.user_id LEFT JOIN users r ON r.id=e.reviewed_by WHERE 1=1")
    args = []
    if user_id:
        sql += " AND e.user_id=?"; args.append(user_id)
    if status in STATUSES:
        sql += " AND e.status=?"; args.append(status)
    if employee.isdigit():
        sql += " AND e.user_id=?"; args.append(int(employee))
    if category in CATEGORIES:
        sql += " AND e.category=?"; args.append(category)
    return query(sql + " ORDER BY e.expense_date DESC, e.id DESC", args)


def summarize(rows):
    s = {k: {"n": 0, "sum": 0.0} for k in ["ALL", *STATUSES]}
    by_cat = {}
    for e in rows:
        for k in ("ALL", e["status"]):
            s[k]["n"] += 1
            s[k]["sum"] += e["amount"]
        by_cat[e["category"]] = by_cat.get(e["category"], 0) + e["amount"]
    return s, dict(sorted(by_cat.items(), key=lambda kv: -kv[1]))


# --------------------------------------------------------------- employee
@app.route("/employee")
@roles("EMPLOYEE")
def employee_home():
    stats, _ = summarize(list_expenses(user_id=g.user["id"]))
    rows = list_expenses(user_id=g.user["id"], status=request.args.get("status", ""))
    return render_template("employee.html", rows=rows, stats=stats,
                           status=request.args.get("status", ""), form={})


@app.route("/expenses", methods=["POST"])
@roles("EMPLOYEE")
def create_expense():
    data, errors = validate_expense(request.form)
    if errors:
        for e in errors:
            flash(e, "error")
        stats, _ = summarize(list_expenses(user_id=g.user["id"]))
        return render_template("employee.html", rows=list_expenses(user_id=g.user["id"]),
                               stats=stats, status="", form=request.form)
    execute("INSERT INTO expenses(user_id,amount,category,expense_date,description) VALUES(?,?,?,?,?)",
            (g.user["id"], data["amount"], data["category"], data["expense_date"], data["description"]))
    flash("Expense submitted.", "ok")
    return redirect(url_for("employee_home"))


def own_expense(eid):
    """Employees can only ever load their own expenses."""
    e = query("SELECT * FROM expenses WHERE id=? AND user_id=?", (eid, g.user["id"]), one=True)
    if e is None:
        abort(404)
    return e


@app.route("/expenses/<int:eid>/edit", methods=["GET", "POST"])
@roles("EMPLOYEE")
def edit_expense(eid):
    e = own_expense(eid)
    if e["status"] != "PENDING":
        flash("Only pending expenses can be edited.", "error")
        return redirect(url_for("employee_home"))
    if request.method == "POST":
        data, errors = validate_expense(request.form)
        if errors:
            for msg in errors:
                flash(msg, "error")
            return render_template("edit.html", e=request.form, eid=eid)
        cur = execute("UPDATE expenses SET amount=?, category=?, expense_date=?, description=?, "
                      "updated_at=CURRENT_TIMESTAMP WHERE id=? AND user_id=? AND status='PENDING'",
                      (data["amount"], data["category"], data["expense_date"], data["description"],
                       eid, g.user["id"]))
        flash("Changes saved." if cur.rowcount else "Only pending expenses can be edited.",
              "ok" if cur.rowcount else "error")
        return redirect(url_for("employee_home"))
    return render_template("edit.html", e=e, eid=eid)


@app.route("/history")
@roles("EMPLOYEE")
def history():
    rows = [r for r in list_expenses(user_id=g.user["id"]) if r["status"] != "PENDING"]
    return render_template("history.html", rows=rows)


# ---------------------------------------------------------------- manager
@app.route("/manager")
@roles("MANAGER")
def manager_home():
    status = request.args.get("status", "PENDING")  # default queue = pending; "" = all
    return render_template("manager.html", rows=list_expenses(status=status), status=status)


def review(eid, decision, reason=""):
    if query("SELECT 1 FROM expenses WHERE id=?", (eid,), one=True) is None:
        abort(404)
    if decision == "REJECTED" and not reason.strip():
        flash("A rejection reason is required.", "error")
        return
    cur = execute("UPDATE expenses SET status=?, reject_reason=?, reviewed_by=?, "
                  "updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='PENDING'",
                  (decision, reason.strip() if decision == "REJECTED" else "", g.user["id"], eid))
    if cur.rowcount:
        flash("Expense " + decision.lower() + ".", "ok")
    else:
        flash("Only pending expenses can be approved or rejected.", "error")


@app.route("/manager/<int:eid>/approve", methods=["POST"])
@roles("MANAGER")
def approve(eid):
    review(eid, "APPROVED")
    return redirect(url_for("manager_home", status=request.form.get("back", "PENDING")))


@app.route("/manager/<int:eid>/reject", methods=["POST"])
@roles("MANAGER")
def reject(eid):
    review(eid, "REJECTED", request.form.get("reason", ""))
    return redirect(url_for("manager_home", status=request.form.get("back", "PENDING")))


# ------------------------------------------------------------------ admin
@app.route("/admin")
@roles("ADMIN")
def admin_home():
    f = {k: request.args.get(k, "") for k in ("employee", "category", "status")}
    rows = list_expenses(**f)
    stats, by_cat = summarize(rows)
    employees = query("SELECT id, name FROM users WHERE role='EMPLOYEE' ORDER BY name")
    return render_template("admin.html", rows=rows, stats=stats, by_cat=by_cat, f=f,
                           employees=employees, max_cat=max(by_cat.values(), default=1))


@app.route("/admin/employees")
@roles("ADMIN")
def admin_employees():
    people = query("SELECT u.*, COUNT(e.id) AS n, COALESCE(SUM(e.amount),0) AS total FROM users u "
                   "LEFT JOIN expenses e ON e.user_id=u.id GROUP BY u.id ORDER BY u.role, u.name")
    return render_template("admin_employees.html", people=people)


init_db()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
