# database.py
# everything that touches the sqlite file is here,
# so the gateway (flask) and the soc dashboard (streamlit) use the same code
import json
import sqlite3
from datetime import datetime

DB = "xphishguard.db"

# the 3 ready policies: (warn from, block from) on the phishing probability
POLICIES = {
    "Lenient": (0.50, 0.85),
    "Balanced": (0.40, 0.70),
    "Strict": (0.25, 0.50),
}


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def connect():
    con = sqlite3.connect(DB, timeout=10)
    con.row_factory = sqlite3.Row   # lets us write row['url'] instead of row[3]
    return con


def init_db():
    con = connect()
    con.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            time TEXT,
            source_ip TEXT,
            url TEXT,
            mode TEXT,
            probability REAL,
            risk TEXT,
            action TEXT,
            policy TEXT,
            reasons TEXT,
            evidence TEXT,
            time_ms REAL
        )
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS settings (
            name TEXT PRIMARY KEY,
            value TEXT
        )
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            time TEXT,
            user TEXT,
            action TEXT,
            details TEXT
        )
    """)
    # default policy the first time only (OR IGNORE = skip if it already exists)
    con.execute("INSERT OR IGNORE INTO settings (name, value) VALUES ('policy', 'Balanced')")
    con.commit()
    con.close()


def get_setting(name, default=None):
    con = connect()
    row = con.execute("SELECT value FROM settings WHERE name = ?", (name,)).fetchone()
    con.close()
    if row is None:
        return default
    return row["value"]


def set_setting(name, value):
    con = connect()
    con.execute("INSERT OR REPLACE INTO settings (name, value) VALUES (?, ?)", (name, value))
    con.commit()
    con.close()


def get_policy():
    policy = get_setting("policy", "Balanced")
    if policy not in POLICIES:
        policy = "Balanced"
    return policy


def add_audit(user, action, details=""):
    con = connect()
    con.execute("INSERT INTO audit_log (time, user, action, details) VALUES (?, ?, ?, ?)",
                (now(), user, action, details))
    con.commit()
    con.close()


def set_policy(new_policy, user):
    old = get_policy()
    set_setting("policy", new_policy)
    add_audit(user, "policy changed", old + " -> " + new_policy)


def save_event(source_ip, url, result):
    con = connect()
    # the ? marks keep the values separate from the sql (stops sql injection)
    con.execute(
        "INSERT INTO events (time, source_ip, url, mode, probability, risk, action, policy, "
        "reasons, evidence, time_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (now(), source_ip, url, result["mode"], result["probability"], result["risk"],
         result["action"], result["policy"], json.dumps(result["reasons"]),
         json.dumps(result["evidence"]), result["time_ms"]),
    )
    con.commit()
    con.close()


def last_events(limit=10):
    con = connect()
    rows = con.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    con.close()
    return rows
