import json
import os
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(os.environ.get("PROGRAMDATA", "C:/ProgramData")) / "InfiltratorAgent"


def atomic_json(path, value):
    temporary = path.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


class LocalState:
    def __init__(self, root=ROOT):
        self.root = root
        self.db_path = root / "state.db"
        self.root.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY,kind TEXT,ts REAL,payload TEXT);
                CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,state TEXT,result TEXT,created REAL);
            """)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.db_path, timeout=10)
        try:
            with db:
                yield db
        finally:
            db.close()

    def event(self, kind, payload):
        encoded = json.dumps(payload, ensure_ascii=False)
        if len(encoded) > 24000:
            encoded = json.dumps({"error": "event_too_large"})
        with self.connect() as db:
            db.execute("INSERT INTO events VALUES(?,?,?,?)", (uuid.uuid4().hex, kind, time.time(), encoded))
            count = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            if count > 5000:
                db.execute(
                    "DELETE FROM events WHERE id IN (SELECT id FROM events WHERE kind='telemetry' ORDER BY ts LIMIT ?)",
                    (count - 5000,),
                )
            db.execute("DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY ts DESC LIMIT -1 OFFSET 10000)")

    def events(self):
        with self.connect() as db:
            rows = db.execute("SELECT * FROM events ORDER BY ts LIMIT 50").fetchall()
        result = []
        size = 0
        for row in rows:
            size += len(row[3].encode())
            if size > 350000:
                break
            result.append({"id": row[0], "kind": row[1], "ts": row[2], "payload": json.loads(row[3])})
        return result

    def acknowledge(self, ids):
        with self.connect() as db:
            db.executemany("DELETE FROM events WHERE id=?", ((x,) for x in ids))

    def begin_job(self, job_id):
        with self.connect() as db:
            cursor = db.execute("INSERT OR IGNORE INTO jobs VALUES(?,'running',NULL,?)", (job_id, time.time()))
            return cursor.rowcount == 1

    def finish_job(self, job_id, result):
        with self.connect() as db:
            db.execute("UPDATE jobs SET state='finished',result=? WHERE id=?", (json.dumps(result), job_id))
        self.event("job.result", {"job": job_id, **result})

    def recover_jobs(self):
        active = set()
        for filename in ("maintenance.json", "versions.json"):
            path = self.root / filename
            if path.exists():
                value = json.loads(path.read_text(encoding="utf-8"))
                if filename == "maintenance.json" or value.get("phase") in {"trial", "switching"}:
                    active.add(value.get("id") or value.get("job"))
        with self.connect() as db:
            rows = db.execute("SELECT id FROM jobs WHERE state='running'").fetchall()
        for row in rows:
            if row[0] in active:
                continue
            self.finish_job(
                row[0], {"status": "interrupted", "error": "Процесс агента был прерван; повторный запуск запрещён"}
            )
