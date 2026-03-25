"""
GOAT'S GAME BOT — License Server
Host this on any server/VPS (e.g. Railway, Render, your own VPS).

Install: pip install flask
Run:     python license_server.py

The bot will call POST /validate with {key, machine_id}.
The server checks the key and locks it to the first machine that activates it.
"""

import sqlite3
import os
import hashlib
from datetime import datetime
from flask import Flask, request, jsonify

# ── Config ──────────────────────────────────────────────────────────────────
SECRET_ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "change_this_secret_token")
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "keys.db")
PORT = int(os.environ.get("PORT", 5000))

app = Flask(__name__)


# ── DB helpers ───────────────────────────────────────────────────────────────
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS license_keys (
            key          TEXT PRIMARY KEY,
            created_at   TEXT NOT NULL,
            activated    INTEGER DEFAULT 0,
            activated_at TEXT,
            machine_id   TEXT,
            revoked      INTEGER DEFAULT 0,
            note         TEXT
        )
    """)
    conn.commit()
    return conn


def hash_machine(raw_id: str) -> str:
    """Hash the machine fingerprint before storing it."""
    return hashlib.sha256(raw_id.encode()).hexdigest()


# ── Routes ───────────────────────────────────────────────────────────────────
@app.route("/validate", methods=["POST"])
def validate():
    data = request.get_json(silent=True) or {}
    key = str(data.get("key", "")).strip().upper()
    machine_raw = str(data.get("machine_id", "")).strip()

    if not key or not machine_raw:
        return jsonify({"ok": False, "reason": "Missing key or machine_id"}), 400

    machine_hash = hash_machine(machine_raw)

    conn = get_db()
    row = conn.execute(
        "SELECT activated, machine_id, revoked FROM license_keys WHERE key=?",
        (key,)
    ).fetchone()

    if row is None:
        conn.close()
        return jsonify({"ok": False, "reason": "Invalid key"}), 403

    activated, stored_machine, revoked = row

    if revoked:
        conn.close()
        return jsonify({"ok": False, "reason": "Key has been revoked"}), 403

    if not activated:
        # First activation — lock to this machine
        conn.execute(
            "UPDATE license_keys SET activated=1, activated_at=?, machine_id=? WHERE key=?",
            (datetime.utcnow().isoformat(), machine_hash, key)
        )
        conn.commit()
        conn.close()
        return jsonify({"ok": True, "reason": "Activated successfully"})

    # Already activated — check machine fingerprint
    if stored_machine == machine_hash:
        conn.close()
        return jsonify({"ok": True, "reason": "Valid"})

    conn.close()
    return jsonify({"ok": False, "reason": "Key is already activated on another machine"}), 403


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


# ── Admin endpoints (protected by token) ─────────────────────────────────────
def require_admin(req):
    return req.headers.get("X-Admin-Token") == SECRET_ADMIN_TOKEN


@app.route("/admin/generate", methods=["POST"])
def admin_generate():
    if not require_admin(request):
        return jsonify({"error": "Unauthorized"}), 401
    import secrets, string
    data = request.get_json(silent=True) or {}
    n = min(int(data.get("count", 1)), 100)
    chars = string.ascii_uppercase + string.digits
    keys = []
    conn = get_db()
    for _ in range(n):
        groups = [secrets.choice(chars) for _ in range(16)]
        parts = ["GOAT"] + ["".join(groups[i:i+4]) for i in range(0, 16, 4)]
        k = "-".join(parts)
        conn.execute(
            "INSERT OR IGNORE INTO license_keys (key, created_at) VALUES (?, ?)",
            (k, datetime.utcnow().isoformat())
        )
        keys.append(k)
    conn.commit()
    conn.close()
    return jsonify({"keys": keys})


@app.route("/admin/revoke", methods=["POST"])
def admin_revoke():
    if not require_admin(request):
        return jsonify({"error": "Unauthorized"}), 401
    key = (request.get_json(silent=True) or {}).get("key", "").upper()
    conn = get_db()
    conn.execute("UPDATE license_keys SET revoked=1 WHERE key=?", (key,))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/admin/reset", methods=["POST"])
def admin_reset():
    if not require_admin(request):
        return jsonify({"error": "Unauthorized"}), 401
    key = (request.get_json(silent=True) or {}).get("key", "").upper()
    conn = get_db()
    conn.execute(
        "UPDATE license_keys SET machine_id=NULL, activated=0, activated_at=NULL WHERE key=?",
        (key,)
    )
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/admin/list", methods=["GET"])
def admin_list():
    if not require_admin(request):
        return jsonify({"error": "Unauthorized"}), 401
    conn = get_db()
    rows = conn.execute(
        "SELECT key, created_at, activated, activated_at, revoked FROM license_keys"
    ).fetchall()
    conn.close()
    return jsonify([
        {"key": r[0], "created": r[1], "activated": bool(r[2]),
         "activated_at": r[3], "revoked": bool(r[4])}
        for r in rows
    ])


if __name__ == "__main__":
    print(f"🔑 License server running on port {PORT}")
    app.run(host="0.0.0.0", port=PORT, debug=False)