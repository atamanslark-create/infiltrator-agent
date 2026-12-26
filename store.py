import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS admins (
 id INTEGER PRIMARY KEY, role TEXT NOT NULL DEFAULT 'admin', enabled INTEGER NOT NULL DEFAULT 1,
 pin TEXT NOT NULL DEFAULT '', failures INTEGER NOT NULL DEFAULT 0, locked_until REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS groups (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS agents (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, group_id INTEGER REFERENCES groups(id) ON DELETE SET NULL,
 enabled INTEGER NOT NULL DEFAULT 1, seen REAL NOT NULL DEFAULT 0, version TEXT NOT NULL DEFAULT '', latest TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS grants (
 admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE, scope TEXT NOT NULL,
 target TEXT NOT NULL, permission TEXT NOT NULL, PRIMARY KEY(admin_id,scope,target,permission)
);
CREATE TABLE IF NOT EXISTS pairing (
 code_hash TEXT PRIMARY KEY, group_id INTEGER REFERENCES groups(id) ON DELETE CASCADE,
 created_by INTEGER NOT NULL, expires REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS actions (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, filename TEXT NOT NULL, sha256 TEXT NOT NULL,
 size INTEGER NOT NULL, args TEXT NOT NULL DEFAULT '[]', category TEXT NOT NULL DEFAULT 'Общие',
 version INTEGER NOT NULL DEFAULT 1, enabled INTEGER NOT NULL DEFAULT 0, risky INTEGER NOT NULL DEFAULT 1,
 timeout INTEGER NOT NULL DEFAULT 300
);
CREATE TABLE IF NOT EXISTS policies (
 scope TEXT NOT NULL, target TEXT NOT NULL, action_id TEXT NOT NULL REFERENCES actions(id) ON DELETE CASCADE,
 allowed INTEGER NOT NULL, PRIMARY KEY(scope,target,action_id)
);
CREATE TABLE IF NOT EXISTS jobs (
 id TEXT PRIMARY KEY, agent_id TEXT NOT NULL REFERENCES agents(id), admin_id INTEGER NOT NULL,
 action_id TEXT NOT NULL, payload TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending',
 created REAL NOT NULL, expires REAL NOT NULL, result TEXT, finished REAL
);
CREATE TABLE IF NOT EXISTS telemetry (
 id INTEGER PRIMARY KEY, event_id TEXT NOT NULL, agent_id TEXT NOT NULL, ts REAL NOT NULL,
 payload TEXT NOT NULL, UNIQUE(agent_id,event_id)
);
CREATE TABLE IF NOT EXISTS audit (
 id INTEGER PRIMARY KEY, ts REAL NOT NULL, actor TEXT NOT NULL, agent_id TEXT,
 kind TEXT NOT NULL, detail TEXT NOT NULL, event_id TEXT UNIQUE
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS catalog_status (
 agent_id TEXT PRIMARY KEY REFERENCES agents(id), revision TEXT NOT NULL,
 ready INTEGER NOT NULL DEFAULT 0, checked REAL NOT NULL, detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS catalog_file_status (
 agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
 action_id TEXT NOT NULL, filename TEXT NOT NULL, state TEXT NOT NULL,
 sha256 TEXT NOT NULL, size INTEGER NOT NULL,
 PRIMARY KEY(agent_id,action_id)
);
CREATE TABLE IF NOT EXISTS callbacks (id TEXT PRIMARY KEY,user_id INTEGER NOT NULL,data TEXT NOT NULL,expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS releases (
 version TEXT PRIMARY KEY, sha256 TEXT NOT NULL, size INTEGER NOT NULL, created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS rollouts (
 id TEXT PRIMARY KEY,admin_id INTEGER NOT NULL,version TEXT NOT NULL,targets TEXT NOT NULL,
 wave TEXT NOT NULL DEFAULT '[]',state TEXT NOT NULL DEFAULT 'pending',created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS update_tracking (
 job_id TEXT PRIMARY KEY REFERENCES jobs(id) ON DELETE CASCADE, dispatched REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS update_notifications (
 id INTEGER PRIMARY KEY, job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
 stage TEXT NOT NULL, user_id INTEGER NOT NULL, text TEXT NOT NULL,
 state TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
 next_attempt REAL NOT NULL DEFAULT 0, message_id INTEGER, created REAL NOT NULL,
 UNIQUE(job_id,stage)
);
CREATE INDEX IF NOT EXISTS update_notifications_pending ON update_notifications(state,next_attempt);
CREATE INDEX IF NOT EXISTS jobs_agent ON jobs(agent_id,state);
CREATE INDEX IF NOT EXISTS telemetry_ts ON telemetry(ts);
CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts);
"""


class Store:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        try:
            with db:
                yield db
        finally:
            db.close()

    def rows(self, sql, params=()):
        with self.connect() as db:
            return [dict(row) for row in db.execute(sql, params)]

    def one(self, sql, params=()):
        rows = self.rows(sql, params)
        return rows[0] if rows else None

    def execute(self, sql, params=()):
        with self.connect() as db:
            return db.execute(sql, params).lastrowid

    def audit(self, actor, kind, detail, agent_id=None, event_id=None):
        self.execute(
            "INSERT OR IGNORE INTO audit(ts,actor,agent_id,kind,detail,event_id) VALUES(?,?,?,?,?,?)",
            (time.time(), str(actor), agent_id, kind, json.dumps(detail, ensure_ascii=False), event_id),
        )

    def setting(self, key, default=None):
        row = self.one("SELECT value FROM settings WHERE key=?", (key,))
        return json.loads(row["value"]) if row else default

    def set_setting(self, key, value):
        self.execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (key, json.dumps(value)))

    def cleanup(self):
        now = time.time()
        with self.connect() as db:
            db.execute("DELETE FROM telemetry WHERE ts<?", (now - 21 * 86400,))
            db.execute("DELETE FROM audit WHERE ts<?", (now - 30 * 86400,))
            db.execute("DELETE FROM jobs WHERE created<?", (now - 30 * 86400,))
            db.execute("DELETE FROM rollouts WHERE created<? AND state IN ('finished','paused')", (now - 30 * 86400,))
            db.execute("DELETE FROM pairing WHERE expires<?", (now,))
            db.execute("DELETE FROM callbacks WHERE expires<?", (now,))
            db.execute("UPDATE jobs SET state='expired' WHERE state='pending' AND expires<?", (now,))
