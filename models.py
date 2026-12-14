"""SQLite storage, rule encryption, OTP hashing."""
import hashlib
import os
import secrets
import sqlite3
import time

from cryptography.fernet import Fernet

DB_PATH = os.path.join(os.path.dirname(__file__), "ruleauth.db")
KEY_FILE = os.path.join(os.path.dirname(__file__), ".rule_key")


def _fernet():
    key = os.environ.get("RULE_ENCRYPTION_KEY", "").strip()
    if not key:                      # dev fallback: persistent generated key
        if not os.path.exists(KEY_FILE):
            with open(KEY_FILE, "wb") as f:
                f.write(Fernet.generate_key())
            try: os.chmod(KEY_FILE, 0o600)
            except OSError: pass
        key = open(KEY_FILE, "rb").read().decode()
    return Fernet(key.encode())


def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    with db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            rule_enc BLOB NOT NULL,
            failed_attempts INTEGER DEFAULT 0,
            locked_until REAL DEFAULT 0,
            created_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS reset_codes(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            code_hash TEXT NOT NULL, salt TEXT NOT NULL,
            expires_at REAL NOT NULL, tries INTEGER DEFAULT 0, used INTEGER DEFAULT 0,
            FOREIGN KEY(user_id) REFERENCES users(id));
        """)


# ---- users ----
def create_user(username, email, rule_json):
    with db() as con:
        con.execute("INSERT INTO users(username,email,rule_enc,created_at) VALUES(?,?,?,?)",
                    (username, email.lower(), _fernet().encrypt(rule_json.encode()), time.time()))


def get_user(username):
    with db() as con:
        return con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()


def get_user_by_email(email):
    with db() as con:
        return con.execute("SELECT * FROM users WHERE email=?", (email.lower(),)).fetchone()


def get_user_by_id(uid):
    with db() as con:
        return con.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


def decrypt_rule(user):
    return _fernet().decrypt(user["rule_enc"]).decode()


def set_rule(uid, rule_json):
    with db() as con:
        con.execute("UPDATE users SET rule_enc=?, failed_attempts=0, locked_until=0 WHERE id=?",
                    (_fernet().encrypt(rule_json.encode()), uid))


# ---- lockout ----
MAX_FAILS, LOCK_SECONDS = 5, 300


def is_locked(user):
    return user["locked_until"] > time.time()


def register_failure(uid):
    with db() as con:
        con.execute("UPDATE users SET failed_attempts=failed_attempts+1 WHERE id=?", (uid,))
        row = con.execute("SELECT failed_attempts FROM users WHERE id=?", (uid,)).fetchone()
        if row["failed_attempts"] >= MAX_FAILS:
            con.execute("UPDATE users SET locked_until=?, failed_attempts=0 WHERE id=?",
                        (time.time() + LOCK_SECONDS, uid))


def clear_failures(uid):
    with db() as con:
        con.execute("UPDATE users SET failed_attempts=0, locked_until=0 WHERE id=?", (uid,))


# ---- OTP ----
OTP_TTL, OTP_MAX_TRIES = 600, 5


def _h(salt, code):
    return hashlib.sha256((salt + code).encode()).hexdigest()


def create_otp(uid):
    code = f"{secrets.randbelow(10**6):06d}"
    salt = secrets.token_hex(8)
    with db() as con:
        con.execute("UPDATE reset_codes SET used=1 WHERE user_id=?", (uid,))  # invalidate old
        con.execute("INSERT INTO reset_codes(user_id,code_hash,salt,expires_at) VALUES(?,?,?,?)",
                    (uid, _h(salt, code), salt, time.time() + OTP_TTL))
    return code


def check_otp(uid, code):
    """True if valid. Consumes the code on success; counts tries on failure."""
    with db() as con:
        row = con.execute("SELECT * FROM reset_codes WHERE user_id=? AND used=0 "
                          "ORDER BY id DESC LIMIT 1", (uid,)).fetchone()
        if not row or row["expires_at"] < time.time() or row["tries"] >= OTP_MAX_TRIES:
            return False
        if secrets.compare_digest(row["code_hash"], _h(row["salt"], code.strip())):
            con.execute("UPDATE reset_codes SET used=1 WHERE id=?", (row["id"],))
            return True
        con.execute("UPDATE reset_codes SET tries=tries+1 WHERE id=?", (row["id"],))
        return False
