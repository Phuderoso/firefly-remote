#!/usr/bin/env python3
"""Local restore drill for Firefly Remote storage.

The local Workers runtime does not implement Durable Object point-in-time recovery,
so this drill checks the other half of the backup story: a SQLite database with the
same tables as the coordinator and one account can be dumped and restored, and the
restored copy matches the original row for row.

It uses a temporary database with sample rows only. It never touches production.
"""
import sqlite3
import sys
import tempfile
from pathlib import Path

SCHEMA = """
CREATE TABLE accounts (account_id TEXT PRIMARY KEY, email_hash TEXT UNIQUE NOT NULL, handle TEXT UNIQUE NOT NULL, is_reviewer INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE profile (id INTEGER PRIMARY KEY, handle TEXT NOT NULL, role TEXT);
CREATE TABLE links (peer_account_id TEXT PRIMARY KEY, peer_handle TEXT NOT NULL);
CREATE TABLE messages (id TEXT PRIMARY KEY, from_handle TEXT NOT NULL, body TEXT NOT NULL, created_ms INTEGER NOT NULL);
"""

SAMPLE = [
    ("INSERT INTO accounts VALUES ('acct_sample_1', 'hash-sample-1', 'sample-a', 0, 1)", ()),
    ("INSERT INTO accounts VALUES ('acct_sample_2', 'hash-sample-2', 'sample-b', 0, 2)", ()),
    ("INSERT INTO profile VALUES (1, 'sample-a', 'tester')", ()),
    ("INSERT INTO links VALUES ('acct_sample_2', 'sample-b')", ()),
    ("INSERT INTO messages VALUES ('msg_1', 'sample-b', 'hello', 10)", ()),
    ("INSERT INTO messages VALUES ('msg_2', 'sample-b', 'second', 20)", ()),
]


def snapshot(conn: sqlite3.Connection) -> dict:
    out = {}
    tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
    for t in tables:
        out[t] = conn.execute(f"SELECT * FROM {t} ORDER BY 1").fetchall()
    return out


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "source.sqlite"
        dump = Path(tmp) / "backup.sql"
        restored = Path(tmp) / "restored.sqlite"

        conn = sqlite3.connect(src)
        conn.executescript(SCHEMA)
        for sql, args in SAMPLE:
            conn.execute(sql, args)
        conn.commit()
        before = snapshot(conn)
        dump.write_text("\n".join(conn.iterdump()) + "\n")
        conn.close()

        # Simulate loss, then restore from the dump into an empty database.
        dst = sqlite3.connect(restored)
        dst.executescript(dump.read_text())
        dst.commit()
        after = snapshot(dst)
        integrity = dst.execute("PRAGMA integrity_check").fetchone()[0]
        dst.close()

        if before != after or integrity != "ok":
            print("RESTORE DRILL FAILED")
            print("before", before)
            print("after", after)
            print("integrity", integrity)
            return 1
        rows = sum(len(v) for v in after.values())
        print(f"RESTORE DRILL OK: {len(after)} tables, {rows} rows, integrity_check={integrity}")
        return 0


if __name__ == "__main__":
    sys.exit(main())
