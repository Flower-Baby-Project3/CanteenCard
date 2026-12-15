"""CanteenCard - the campus canteen card.

Practice app for the EPITA Computer Security course.
Do not deploy this anywhere real.
"""
import os
import re
import json
import hmac
import time
import base64
import hashlib
import subprocess
import secrets
from decimal import Decimal, InvalidOperation

import psycopg2
import psycopg2.extras
from werkzeug.security import generate_password_hash, check_password_hash
from flask import (
    Flask, request, session, redirect, url_for,
    render_template, jsonify, flash, abort,
)

# --- Configuration ------------------------------------------------------------
DB_HOST = os.environ.get("DB_HOST", "db")
DB_NAME = os.environ.get("DB_NAME", "canteencard")
DB_USER = os.environ.get("DB_USER", "canteencard")
DB_PASSWORD = os.environ.get("POSTGRES_PASSWORD", "")
JWT_SECRET = os.environ["JWT_SECRET"]
SECRET_KEY = os.environ["SECRET_KEY"]
JWT_TTL_SECONDS = 1800

LOG_FILE = os.environ.get("CANTEENCARD_LOG", "/var/log/canteencard/app.log")
EXPORT_DIR = "/app/exports/"

app = Flask(__name__)
app.secret_key = SECRET_KEY


def log(msg):
    try:
        with open(LOG_FILE, "a") as fh:
            fh.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}\n")
    except OSError:
        pass


# --- CSRF protection for browser forms ----------------------------------------
def csrf_token():
    """A cryptographically random token bound to the current signed session."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def reject_missing_csrf_token():
    if request.method != "POST":
        return

    # The JSON API uses explicit Bearer authentication, not browser cookies.
    if request.endpoint == "api_topup":
        if not request.headers.get("Authorization", "").startswith("Bearer "):
            return jsonify({"error": "Bearer token required"}), 401
        return

    submitted = request.form.get("_csrf_token", "")
    expected = session.get("_csrf_token", "")
    if not expected or not hmac.compare_digest(expected.encode("utf-8"), submitted.encode("utf-8")):
        abort(400, description="Missing or invalid CSRF token")


# --- Database -----------------------------------------------------------------
def get_db():
    conn = psycopg2.connect(
        host=DB_HOST, dbname=DB_NAME, user=DB_USER, password=DB_PASSWORD,
        cursor_factory=psycopg2.extras.RealDictCursor,
    )
    conn.autocommit = True
    return conn


def query(sql, params=None):
    """Run one statement and return all rows (an empty list for writes)."""
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute(sql, params)
        return cur.fetchall() if cur.description else []
    finally:
        conn.close()


# --- Passwords ----------------------------------------------------------------
def hash_password(password):
    """Hash new passwords with a salted, deliberately slow algorithm."""
    return generate_password_hash(password, method="scrypt")


def verify_password_and_upgrade(user, password):
    """Verify passwords using the secure stored hash."""
    try:
        return check_password_hash(user["password"], password)
    except (ValueError, TypeError):
        return False


# --- API tokens (JWT, HS256) --------------------------------------------------
def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(s: str) -> bytes:
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


def _sign(signing_input: str) -> str:
    digest = hmac.new(JWT_SECRET.encode(), signing_input.encode(), hashlib.sha256).digest()
    return _b64url(digest)


def make_jwt(payload: dict) -> str:
    now = int(time.time())
    payload = dict(payload)
    payload["iat"] = now
    payload["exp"] = now + JWT_TTL_SECONDS
    payload["jti"] = secrets.token_urlsafe(16)
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _b64url(json.dumps(payload).encode())
    return f"{header}.{body}.{_sign(header + '.' + body)}"


def verify_jwt(token: str):
    """Return the payload of a valid token, or None."""
    try:
        header_b64, body_b64, signature = token.split(".")
        header = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(body_b64))
    except Exception:
        return None
    if header.get("alg") != "HS256":
        return None
    if not hmac.compare_digest(_sign(header_b64 + "." + body_b64), signature):
        return None
    try:
        exp = int(payload["exp"])
    except (KeyError, TypeError, ValueError):
        return None

    now = int(time.time())

    if exp <= now:
        return None
    jti = payload.get("jti")
    if not isinstance(jti, str) or not jti:
        return None
    query(
        "DELETE FROM revoked_tokens WHERE expires_at <= %s",
        (now,),
    )
    revoked = query(
        "SELECT 1 FROM revoked_tokens WHERE jti = %s",
        (jti,),
    )
    if revoked:
        return None
    return payload


def current_identity():
    """The caller: from a Bearer token if there is one, else from the session."""
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return verify_jwt(auth[7:].strip())
    if "user_id" in session:
        return {"user_id": session["user_id"], "username": session.get("username"),
                "role": session.get("role")}
    return None


def login_required(role=None):
    if "user_id" not in session:
        return False
    if role and session.get("role") != role:
        return False
    return True


def parse_amount(text):
    """Read a money amount typed by the user. Returns None if it is not a number."""
    try:
        return Decimal(text).quantize(Decimal("0.01"))
    except (InvalidOperation, TypeError):
        return None


# --- Login --------------------------------------------------------------------
@app.route("/")
def index():
    role = session.get("role")
    if role == "student":
        return redirect(url_for("wallet"))
    if role == "cashier":
        return redirect(url_for("cashier"))
    if role == "admin":
        return redirect(url_for("admin"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        rows = query(
            "SELECT id, username, role, password FROM users WHERE username = %s",
            (username,),
        )
        if rows and verify_password_and_upgrade(rows[0], password):
            user = rows[0]
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            session["token"] = make_jwt({
                "user_id": user["id"], "username": user["username"], "role": user["role"],
            })
            log(f"login success user={user['username']} role={user['role']}")
            return redirect(url_for("index"))
        error = "Wrong username or password."
        log(f"login failure username={username!r}")
    return render_template("login.html", error=error)


@app.route("/logout", methods=["POST"])
def logout():
    token = session.get("token")
    if token:
        payload = verify_jwt(token)

        if payload:
            query(
                """
                INSERT INTO revoked_tokens (jti, expires_at)
                VALUES (%s, %s)
                ON CONFLICT (jti) DO NOTHING
                """,
                (payload["jti"], int(payload["exp"])),
            )
    session.clear()
    return redirect(url_for("login"))


# --- Student: wallet, transfers, search ---------------------------------------
@app.route("/wallet")
def wallet():
    if not login_required("student"):
        return redirect(url_for("login"))
    me = session["user_id"]
    balance = query("SELECT balance FROM users WHERE id = %s", (me,))[0]["balance"]
    history = query(
        "SELECT t.id, t.kind, t.amount, t.message, t.created_at, "
        "f.username AS sender, d.username AS receiver "
        "FROM transactions t JOIN users f ON f.id = t.from_id "
        "JOIN users d ON d.id = t.to_id "
        "WHERE t.from_id = %s OR t.to_id = %s ORDER BY t.id DESC",
        (me, me),
    )
    return render_template("wallet.html", balance=balance, history=history,
                           token=session.get("token"))


@app.route("/transfer", methods=["POST"])
def transfer():
    if not login_required("student"):
        return redirect(url_for("login"))
    me = session["user_id"]
    amount = parse_amount(request.form.get("amount"))
    message = request.form.get("message", "")
    friend = query(
        "SELECT id FROM users WHERE username = %s AND role = 'student'",
        (request.form.get("to", "").strip(),),
    )
    if amount is None or amount <= 0 or not friend or friend[0]["id"] == me:
        flash("Transfer refused: check the name and the amount.")
        return redirect(url_for("wallet"))
    conn = get_db()
    try:
        conn.autocommit = False
        cur = conn.cursor()

        cur.execute(
            "SELECT balance FROM users WHERE id = %s FOR UPDATE",
            (me,),
        )
        sender = cur.fetchone()

        if not sender or sender["balance"] < amount:
            conn.rollback()
            flash("Transfer refused: insufficient balance.")
            return redirect(url_for("wallet"))

        cur.execute(
            "UPDATE users SET balance = balance - %s WHERE id = %s",
            (amount, me),
        )
        cur.execute(
            "UPDATE users SET balance = balance + %s WHERE id = %s",
            (amount, friend[0]["id"]),
        )
        cur.execute(
            "INSERT INTO transactions (kind, from_id, to_id, amount, message) "
            "VALUES ('transfer', %s, %s, %s, %s)",
            (me, friend[0]["id"], amount, message),
        )

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()

    log(f"transfer from={session['username']} to_id={friend[0]['id']} amount={amount}")
    flash("Money sent.")
    return redirect(url_for("wallet"))


@app.route("/search")
def search():
    if not login_required():
        return redirect(url_for("login"))
    q = request.args.get("q", "")
    results, error = [], None
    if q:
        sql = (
            "SELECT id, username FROM users "
            "WHERE role = 'student' AND username ILIKE %s "
            "ORDER BY username"
        )
        try:
            results = query(sql, (f"%{q}%",))
        except Exception as e:
            error = f"Search error: {e}"
    return render_template("search.html", q=q, results=results, error=error)


@app.route("/api/receipt/<int:receipt_id>")
def api_receipt(receipt_id):
    ident = current_identity()
    if not ident:
        return jsonify({"error": "unauthorized"}), 401
    rows = query(
        "SELECT t.id, t.kind, t.amount, t.message, t.created_at, "
        "f.username AS sender, d.username AS receiver "
        "FROM transactions t JOIN users f ON f.id = t.from_id "
        "JOIN users d ON d.id = t.to_id "
        "WHERE t.id = %s AND (t.from_id = %s OR t.to_id = %s)",
        (receipt_id, ident["user_id"], ident["user_id"]),
    )
    if not rows:
        return jsonify({"error": "not found"}), 404
    receipt = rows[0]
    receipt["amount"] = str(receipt["amount"])
    receipt["created_at"] = receipt["created_at"].isoformat(sep=" ", timespec="seconds")
    return jsonify(receipt)




# --- Cashier: top-ups ---------------------------------------------------------
def credit_card(cashier_id, username, amount):
    """Add money to a student card. Returns False if the card does not exist."""
    card = query(
        "SELECT id FROM users WHERE username = %s AND role = 'student'", (username,),
    )
    if not card:
        return False
    query("UPDATE users SET balance = balance + %s WHERE id = %s", (amount, card[0]["id"]))
    query(
        "INSERT INTO transactions (kind, from_id, to_id, amount, message) "
        "VALUES ('topup', %s, %s, %s, 'Top-up at the desk')",
        (cashier_id, card[0]["id"], amount),
    )
    log(f"topup by_id={cashier_id} card={username} amount={amount}")
    return True


@app.route("/cashier")
def cashier():
    if not login_required("cashier"):
        return redirect(url_for("login"))
    topups = query(
        "SELECT t.id, t.amount, t.created_at, f.username AS cashier, d.username AS card "
        "FROM transactions t JOIN users f ON f.id = t.from_id "
        "JOIN users d ON d.id = t.to_id WHERE t.kind = 'topup' "
        "ORDER BY t.id DESC LIMIT 10"
    )
    return render_template("cashier.html", topups=topups)


@app.route("/topup", methods=["POST"])
def topup():
    if not login_required("cashier"):
        return redirect(url_for("login"))
    amount = parse_amount(request.form.get("amount"))
    username = request.form.get("username", "").strip()
    if amount is None or amount <= 0:
        flash("Top-up refused: the amount must be more than zero.")
    elif credit_card(session["user_id"], username, amount):
        flash(f"Added {amount} to the card of {username}.")
    else:
        flash("Top-up refused: no card with this name.")
    return redirect(url_for("index"))


@app.route("/api/topup", methods=["POST"])
def api_topup():
    ident = current_identity()
    if not ident or ident.get("role") != "cashier":
        return jsonify({"error": "unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    amount = parse_amount(str(data.get("amount")))
    if amount is None or amount <= 0:
        return jsonify({"error": "bad amount"}), 400
    if not credit_card(ident.get("user_id"), str(data.get("username", "")), amount):
        return jsonify({"error": "no such card"}), 404
    return jsonify({"ok": True, "card": data.get("username"), "added": str(amount)})


# --- Admin: users and server tools --------------------------------------------
def render_admin(tool_output=None):
    users = query("SELECT id, username, role, balance FROM users ORDER BY id")
    return render_template("admin.html", users=users, tool_output=tool_output)


@app.route("/admin")
def admin():
    if not login_required("admin"):
        return redirect(url_for("login"))
    return render_admin()


@app.route("/admin/users", methods=["POST"])
def admin_users():
    if not login_required("admin"):
        return redirect(url_for("login"))
    if request.form.get("action") == "create":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not username or not password.strip():
            return render_admin("Username and password cannot be empty.")
        query(
            "INSERT INTO users (username, password, role) VALUES (%s, %s, %s)",
            (username, hash_password(password),
             request.form.get("role", "student")),
        )
    elif request.form.get("action") == "delete":
        query("DELETE FROM users WHERE id = %s", (request.form.get("user_id"),))
    return redirect(url_for("admin"))


@app.route("/admin/export-info", methods=["POST"])
def admin_export_info():
    """Show the size and date of a monthly export file."""
    if not login_required("admin"):
        return redirect(url_for("login"))
    name = request.form.get("name", "")
    # Accept only simple CSV filenames.
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*\.csv", name):
        return render_admin("Invalid export filename.")

    result = subprocess.run(
        ["ls", "-l", "--", EXPORT_DIR + name],
        capture_output=True,
        text=True,
        timeout=10,
    )
    log(f"admin export-info name={name!r}")
    return render_admin(result.stdout + result.stderr)


@app.route("/admin/log-count", methods=["POST"])
def admin_log_count():
    """Count the log lines that contain a word."""
    if not login_required("admin"):
        return redirect(url_for("login"))
    word = request.form.get("word", "")
    result = subprocess.run(
        ["grep", "-c", "--", word, LOG_FILE],
        capture_output=True, text=True, timeout=10,
    )
    return render_admin(f"{result.stdout.strip() or 0} line(s) contain {word!r}")


@app.route("/healthz")
def healthz():
    try:
        get_db().close()
        return "ok", 200
    except Exception as e:
        return f"db error: {e}", 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
