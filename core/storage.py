"""SQLite storage for the security history log and key management."""
import sqlite3
from datetime import datetime
from pathlib import Path

DEFAULT_DB = Path.home() / ".secureai" / "secureai.db"


class Storage:
    def __init__(self, db_path=DEFAULT_DB):
        db_path = Path(db_path)
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                operation TEXT NOT NULL,
                details TEXT
            );
            CREATE TABLE IF NOT EXISTS keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                kind TEXT NOT NULL,
                created TEXT NOT NULL,
                public_key TEXT,
                private_key TEXT
            );
        """)
        self.conn.commit()

    # ---------------------------------------------------------------- history
    def log(self, operation, details=""):
        self.conn.execute(
            "INSERT INTO history (ts, operation, details) VALUES (?, ?, ?)",
            (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), operation, details),
        )
        self.conn.commit()

    def get_history(self, limit=200):
        return [dict(r) for r in self.conn.execute(
            "SELECT ts, operation, details FROM history ORDER BY id DESC LIMIT ?", (limit,))]

    def count(self, operation_prefix):
        return self.conn.execute(
            "SELECT COUNT(*) FROM history WHERE operation LIKE ?", (operation_prefix + "%",)
        ).fetchone()[0]

    # ------------------------------------------------------------------- keys
    def save_key(self, name, kind, public_key, private_key=None):
        self.conn.execute(
            "INSERT INTO keys (name, kind, created, public_key, private_key) VALUES (?,?,?,?,?)",
            (name, kind, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), public_key, private_key),
        )
        self.conn.commit()
        self.log("Key Management", f"Saved {kind} key '{name}'")

    def list_keys(self):
        return [dict(r) for r in self.conn.execute(
            "SELECT name, kind, created FROM keys ORDER BY id DESC")]

    def get_key(self, name):
        row = self.conn.execute("SELECT * FROM keys WHERE name = ?", (name,)).fetchone()
        return dict(row) if row else None

    def delete_key(self, name):
        self.conn.execute("DELETE FROM keys WHERE name = ?", (name,))
        self.conn.commit()
        self.log("Key Management", f"Deleted key '{name}'")
