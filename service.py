import base64
import hashlib
import json
import os
import re
import secrets
import time
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from infiltrator.security import digest, pin_hash, pin_matches, sign
from infiltrator.server.access import Access
from infiltrator.server.store import Store
from infiltrator.server.notifications import UpdateNotifications
from infiltrator.catalog import revision, validate_spec


class Service:
    def __init__(self, root: Path, owners: list[int]):
        self.root = root
        self.files = root / "files"
        self.files.mkdir(parents=True, exist_ok=True)
        self.store = Store(root / "server.db")
        self.access = Access(self.store, owners)
        self.updates = UpdateNotifications(self.store, self.access)
        keyfile = root / "signing.key"
        if not keyfile.exists():
            with keyfile.open("xb") as stream:
                stream.write(Ed25519PrivateKey.generate().private_bytes_raw())
            os.chmod(keyfile, 0o600)
        self.key = Ed25519PrivateKey.from_private_bytes(keyfile.read_bytes())
        self.public_key = base64.b64encode(self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()
        for owner in owners:
            self.store.execute(
                "INSERT INTO admins(id,role) VALUES(?,'super') ON CONFLICT(id) DO UPDATE SET role='super',enabled=1",
                (owner,),
            )

    def pair_code(self, user, group_id):
        self.access.require_super(user)
        code = secrets.token_urlsafe(18)
        self.store.execute(
            "INSERT INTO pairing(code_hash,group_id,created_by,expires) VALUES(?,?,?,?)",
            (digest(code), group_id, user, time.time() + 900),
        )
        self.store.audit(user, "pairing.created", {"group": group_id})
        return code

    def register(self, code, name, install_id):
        token = secrets.token_urlsafe(32)
        uuid.UUID(install_id)
        if not name or len(name) > 128:
            raise ValueError("Некорректное имя ПК")
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            pairing = db.execute(
                "SELECT * FROM pairing WHERE code_hash=? AND expires>?", (digest(code), time.time())
            ).fetchone()
            if not pairing or not self.access.super(pairing["created_by"]):
                raise PermissionError("Код недействителен")
            existing = db.execute("SELECT id FROM agents WHERE id=?", (install_id,)).fetchone()
            if existing:
                raise ValueError("Устройство уже зарегистрировано")
            db.execute(
                "INSERT INTO agents(id,name,token_hash,group_id) VALUES(?,?,?,?)",
                (install_id, name, digest(token), pairing["group_id"]),
            )
            db.execute("DELETE FROM pairing WHERE code_hash=?", (digest(code),))
        self.store.audit("agent", "agent.registered", {"name": name}, install_id)
        return {"id": install_id, "token": token, "public_key": self.public_key}

    def set_admin(self, actor, target, pin=None, role="admin", enabled=True):
        self.access.require_super(actor)
        if target in self.access.owners and (role != "super" or not enabled):
            raise PermissionError("Владелец защищён")
        if role not in {"admin", "super"}:
            raise ValueError("Некорректная роль")
        encoded = pin_hash(pin) if pin else None
        with self.store.connect() as db:
            if not enabled or role != "super":
                supers = db.execute(
                    "SELECT COUNT(*) FROM admins WHERE role='super' AND enabled=1 AND id<>?", (target,)
                ).fetchone()[0]
                if not supers:
                    raise ValueError("Нельзя отключить последнего SuperAdmin")
            db.execute(
                "INSERT INTO admins(id,role,enabled) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET role=excluded.role,enabled=excluded.enabled",
                (target, role, int(enabled)),
            )
            if encoded:
                db.execute("UPDATE admins SET pin=?,failures=0,locked_until=0 WHERE id=?", (encoded, target))
            db.execute("UPDATE jobs SET state='cancelled' WHERE admin_id=? AND state='pending'", (target,))
        self.store.audit(
            actor, "admin.updated", {"target": target, "role": role, "enabled": enabled, "pin_changed": bool(pin)}
        )

    def check_pin(self, user, pin):
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM admins WHERE id=? AND enabled=1", (user,)).fetchone()
            if not row or row["locked_until"] > time.time():
                return False
            success = pin_matches(pin, row["pin"])
            failures = 0 if success else row["failures"] + 1
            locked = time.time() + 900 if failures >= 5 else 0
            db.execute("UPDATE admins SET failures=?,locked_until=? WHERE id=?", (failures, locked, user))
        self.store.audit(user, "pin.accepted" if success else "pin.rejected", {})
        return success

    def upload(self, user, filename, content, action_id=None):
        self.access.require_super(user)
        if not re.fullmatch(r"[A-Za-z0-9_+-][A-Za-z0-9_.+-]{0,99}\.(bat|exe|ps1)", filename, re.I):
            raise ValueError("Имя файла: латиница, цифры, точка, дефис; расширение BAT, EXE или PS1")
        if not content or len(content) > 20 * 1024 * 1024:
            raise ValueError("Размер файла должен быть от 1 байта до 20 МБ")
        checksum = hashlib.sha256(content).hexdigest()
        validate_spec({"id": action_id or "0" * 16, "filename": filename, "sha256": checksum, "size": len(content)})
        target = self.files / checksum
        if not target.exists():
            temporary = self.files / (checksum + ".part")
            temporary.write_bytes(content)
            os.replace(temporary, target)
        action_id = action_id or uuid.uuid4().hex[:16]
        with self.store.connect() as db:
            db.execute(
                "INSERT INTO actions(id,name,filename,sha256,size) VALUES(?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET filename=excluded.filename,sha256=excluded.sha256,size=excluded.size,version=version+1,enabled=0",
                (action_id, filename, filename, checksum, len(content)),
            )
            db.execute("UPDATE jobs SET state='cancelled' WHERE action_id=? AND state='pending'", (action_id,))
        self.store.audit(user, "action.uploaded", {"id": action_id, "sha256": checksum, "filename": filename})
        return action_id

    def manifest(self, agent):
        files = self.catalog_files(agent)
        return sign(
            {"agent_id": agent["id"], "issued": time.time(), "revision": revision(files), "files": files}, self.key
        )

    def catalog_files(self, agent):
        return [
            self.file_spec(a)
            for a in self.store.rows("SELECT * FROM actions WHERE enabled=1 ORDER BY id")
            if self.access.action_enabled(agent, a)
        ]

    def catalog_ready(self, agent):
        if self.store.one(
            "SELECT 1 FROM jobs WHERE agent_id=? AND action_id='@catalog_sync' AND state IN ('pending','dispatched') AND expires>?",
            (agent["id"], time.time()),
        ):
            return False
        status = self.store.one("SELECT * FROM catalog_status WHERE agent_id=?", (agent["id"],))
        return bool(
            agent["enabled"]
            and status
            and status["ready"]
            and time.time() - status["checked"] < 90
            and status["revision"] == revision(self.catalog_files(agent))
        )

    def queue_catalog(self, user, agent_id):
        agent = self.store.one("SELECT * FROM agents WHERE id=? AND enabled=1", (agent_id,))
        if not agent or not (
            self.access.super(user)
            or any(self.access.can_run(user, agent, a) for a in self.store.rows("SELECT * FROM actions"))
        ):
            raise PermissionError("Нет права синхронизации")
        files = self.catalog_files(agent)
        self.store.execute("DELETE FROM catalog_status WHERE agent_id=?", (agent_id,))
        return self.queue_transfer(user, agent_id, "catalog_sync", {"files": files, "revision": revision(files)})

    def queue_transfer(self, user, agent_id, kind, extra):
        if kind not in self.store.setting("capabilities:" + agent_id, []):
            raise ValueError("Сначала обновите агент до версии 0.2.0 или новее")
        now = time.time()
        payload = {"id": uuid.uuid4().hex, "agent_id": agent_id, "kind": kind, "expires": now + 900, **extra}
        self.store.execute(
            "INSERT INTO jobs(id,agent_id,admin_id,action_id,payload,created,expires) VALUES(?,?,?,?,?,?,?)",
            (payload["id"], agent_id, user, "@" + kind, json.dumps(payload), now, now + 900),
        )
        self.store.audit(user, "transfer.queued", {"job": payload["id"], "kind": kind}, agent_id)
        return payload["id"]

    def send_zip(self, user, agent_id, filename, content):
        import io
        import zipfile

        self.access.require_super(user)
        if not self.store.one("SELECT 1 FROM agents WHERE id=? AND enabled=1", (agent_id,)):
            raise ValueError("Устройство недоступно")
        spec = {
            "id": uuid.uuid4().hex[:16],
            "filename": filename,
            "sha256": hashlib.sha256(content).hexdigest(),
            "size": len(content),
            "version": 1,
        }
        validate_spec(spec)
        if not filename.lower().endswith(".zip") or not zipfile.is_zipfile(io.BytesIO(content)):
            raise ValueError("Нужен ZIP-архив до 20 МБ")
        target = self.files / spec["sha256"]
        if not target.exists():
            temporary = self.files / (uuid.uuid4().hex + ".part")
            temporary.write_bytes(content)
            os.replace(temporary, target)
        return self.queue_transfer(user, agent_id, "desktop_zip", {"archive": spec})

    @staticmethod
    def file_spec(action):
        return {key: action[key] for key in ("id", "filename", "sha256", "size", "version")}

    def enqueue(self, user, agent_id, action_id, pin, expected_version):
        agent = self.store.one("SELECT * FROM agents WHERE id=?", (agent_id,))
        action = self.store.one("SELECT * FROM actions WHERE id=?", (action_id,))
        if not agent or not action or not self.access.can_run(user, agent, action):
            raise PermissionError("Запуск запрещён")
        if action["version"] != expected_version:
            raise ValueError("Действие изменено. Откройте подтверждение заново")
        if not self.catalog_ready(agent):
            raise ValueError("Требуется полная ручная синхронизация каталога")
        if action["risky"] and not self.check_pin(user, pin):
            raise PermissionError("PIN неверен или временно заблокирован")
        job_id = uuid.uuid4().hex
        now = time.time()
        payload = {
            "id": job_id,
            "agent_id": agent_id,
            "kind": "execute",
            "file": self.file_spec(action),
            "args": json.loads(action["args"]),
            "timeout": action["timeout"],
            "expires": now + 300,
        }
        payload["catalog"] = self.catalog_files(agent)
        payload["revision"] = revision(payload["catalog"])
        self.store.execute(
            "INSERT INTO jobs(id,agent_id,admin_id,action_id,payload,created,expires) VALUES(?,?,?,?,?,?,?)",
            (job_id, agent_id, user, action_id, json.dumps(payload), now, now + 300),
        )
        self.store.audit(
            user, "job.queued", {"job": job_id, "action": action_id, "version": action["version"]}, agent_id
        )
        return job_id

    def queue_shell(self, user, agent_id, shell, code, pin):
        """Выдать подписанную прямую команду только обновлённому агенту и только superadmin."""
        self.access.require_super(user)
        if not self.store.setting("execution_enabled", True):
            raise PermissionError("Запуск заданий отключён")
        agent = self.store.one("SELECT * FROM agents WHERE id=? AND enabled=1", (agent_id,))
        if not agent:
            raise PermissionError("Устройство недоступно")
        if shell not in {"cmd", "powershell"}:
            raise ValueError("Поддерживаются cmd и powershell")
        if "shell" not in self.store.setting("capabilities:" + agent_id, []):
            raise ValueError("Обновите агент перед использованием прямых команд")
        limit = 4000 if shell == "cmd" else 16000
        if not isinstance(code, str) or not code.strip() or len(code) > limit or "\x00" in code:
            raise ValueError(f"Код должен содержать от 1 до {limit} символов без NUL")
        if not self.check_pin(user, pin):
            raise PermissionError("PIN неверен или временно заблокирован")
        job_id = uuid.uuid4().hex
        now = time.time()
        payload = {
            "id": job_id,
            "agent_id": agent_id,
            "kind": "shell",
            "shell": shell,
            "code": code,
            "timeout": 300,
            "expires": now + 300,
        }
        self.store.execute(
            "INSERT INTO jobs(id,agent_id,admin_id,action_id,payload,created,expires) VALUES(?,?,?,?,?,?,?)",
            (job_id, agent_id, user, "@shell_" + shell, json.dumps(payload), now, now + 300),
        )
        self.store.audit(
            user,
            "shell.queued",
            {"job": job_id, "shell": shell, "length": len(code), "sha256": hashlib.sha256(code.encode()).hexdigest()},
            agent_id,
        )
        return job_id

    def claim(self, agent):
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            jobs = db.execute(
                "SELECT * FROM jobs WHERE agent_id=? AND state='pending' ORDER BY created", (agent["id"],)
            ).fetchall()
            for job in jobs:
                action = db.execute("SELECT * FROM actions WHERE id=?", (job["action_id"],)).fetchone()
                payload = json.loads(job["payload"])
                if payload["kind"] != "execute":
                    permitted = self.access.super(job["admin_id"])
                    if payload["kind"] == "catalog_sync":
                        permitted = permitted or any(
                            self.access.can_run(job["admin_id"], agent, a)
                            for a in self.store.rows("SELECT * FROM actions")
                        )
                        permitted = permitted and payload["revision"] == revision(self.catalog_files(agent))
                    if payload["kind"] in {"catalog_sync", "desktop_zip"}:
                        permitted = permitted and payload["kind"] in self.store.setting(
                            "capabilities:" + agent["id"], []
                        )
                    if payload["kind"] == "shell":
                        permitted = permitted and "shell" in self.store.setting(
                            "capabilities:" + agent["id"], []
                        )
                    if job["expires"] < time.time() or not permitted:
                        db.execute("UPDATE jobs SET state='cancelled' WHERE id=?", (job["id"],))
                        continue
                    db.execute("UPDATE jobs SET state='dispatched' WHERE id=?", (job["id"],))
                    if payload["kind"] in {"update", "rollback"}:
                        self.updates.dispatched(db, job["id"], time.time())
                    return sign(payload, self.key)
                if (
                    job["expires"] < time.time()
                    or not action
                    or not self.access.can_run(job["admin_id"], agent, dict(action))
                    or action["version"] != payload["file"]["version"]
                    or not self.catalog_ready(agent)
                    or payload.get("revision") != revision(self.catalog_files(agent))
                ):
                    db.execute("UPDATE jobs SET state='cancelled' WHERE id=?", (job["id"],))
                    continue
                db.execute("UPDATE jobs SET state='dispatched' WHERE id=?", (job["id"],))
                return sign(payload, self.key)
        return None

    def upload_release(self, user, version, content):
        import io
        import zipfile

        self.access.require_super(user)
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", version):
            raise ValueError("Некорректная версия")
        if not content or len(content) > 20 * 1024 * 1024:
            raise ValueError("Размер пакета обновления должен быть от 1 байта до 20 МБ")
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            if "infiltrator-agent.exe" not in archive.namelist():
                raise ValueError("В корне ZIP должен находиться infiltrator-agent.exe")
        checksum = hashlib.sha256(content).hexdigest()
        target = self.files / checksum
        if not target.exists():
            temporary = target.with_suffix(".part")
            temporary.write_bytes(content)
            os.replace(temporary, target)
        self.store.execute("INSERT INTO releases VALUES(?,?,?,?)", (version, checksum, len(content), time.time()))
        self.store.audit(user, "release.uploaded", {"version": version, "sha256": checksum})

    def maintenance(self, user, agent_id, kind, pin, version=None):
        self.access.require_super(user)
        if kind not in {"update", "rollback", "uninstall"}:
            raise ValueError("Неизвестная операция")
        agent = self.store.one("SELECT * FROM agents WHERE id=? AND enabled=1", (agent_id,))
        if not agent:
            raise ValueError("Устройство недоступно")
        if not self.check_pin(user, pin):
            raise PermissionError("PIN неверен или заблокирован")
        return self._maintenance(user, agent_id, kind, version)

    def _maintenance(self, user, agent_id, kind, version=None):
        now = time.time()
        payload = {"id": uuid.uuid4().hex, "agent_id": agent_id, "kind": kind, "expires": now + 300}
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            active = db.execute(
                "SELECT id FROM jobs WHERE agent_id=? AND action_id IN ('@update','@rollback','@uninstall') "
                "AND state IN ('pending','dispatched') AND expires>? ORDER BY created LIMIT 1",
                (agent_id, now),
            ).fetchone()
            if active:
                raise ValueError("Обслуживание уже выполняется: " + active["id"])
            if kind == "update":
                release = db.execute("SELECT * FROM releases WHERE version=?", (version,)).fetchone()
                if not release:
                    raise ValueError("Версия отсутствует")
                payload["release"] = dict(release)
            db.execute(
                "INSERT INTO jobs(id,agent_id,admin_id,action_id,payload,created,expires) VALUES(?,?,?,?,?,?,?)",
                (payload["id"], agent_id, user, "@" + kind, json.dumps(payload), now, now + 300),
            )
        self.store.audit(user, "maintenance.queued", {"kind": kind, "version": version, "job": payload["id"]}, agent_id)
        return payload["id"]

    def rollout(self, user, targets, version, pin):
        self.access.require_super(user)
        if not self.check_pin(user, pin):
            raise PermissionError("PIN неверен или заблокирован")
        if not self.store.one("SELECT version FROM releases WHERE version=?", (version,)):
            raise ValueError("Версия отсутствует")
        if not targets:
            raise ValueError("Нет устройств для обновления")
        rollout_id = uuid.uuid4().hex
        self.store.execute(
            "INSERT INTO rollouts(id,admin_id,version,targets,created) VALUES(?,?,?,?,?)",
            (rollout_id, user, version, json.dumps(targets), time.time()),
        )
        self.store.audit(user, "rollout.created", {"id": rollout_id, "version": version, "targets": targets})
        return rollout_id

    def tick_rollouts(self):
        for rollout in self.store.rows("SELECT * FROM rollouts WHERE state IN ('pending','running')"):
            if not self.access.super(rollout["admin_id"]):
                self.store.execute("UPDATE rollouts SET state='paused' WHERE id=?", (rollout["id"],))
                continue
            wave = json.loads(rollout["wave"])
            if wave:
                jobs = [self.store.one("SELECT * FROM jobs WHERE id=?", (job_id,)) for job_id in wave]
                failed = any(
                    not job
                    or job["state"] in {"cancelled", "expired"}
                    or (job["state"] == "finished" and json.loads(job["result"] or "{}").get("status") != "ok")
                    or (job["state"] != "finished" and time.time() - job["created"] > 900)
                    for job in jobs
                )
                if failed:
                    self.store.execute("UPDATE rollouts SET state='paused' WHERE id=?", (rollout["id"],))
                    self.store.audit(
                        rollout["admin_id"], "rollout.paused", {"id": rollout["id"], "reason": "wave_failed"}
                    )
                    continue
                if any(job["state"] != "finished" for job in jobs):
                    continue
            targets = json.loads(rollout["targets"])
            if not targets:
                self.store.execute("UPDATE rollouts SET state='finished' WHERE id=?", (rollout["id"],))
                self.store.audit(rollout["admin_id"], "rollout.finished", {"id": rollout["id"]})
                continue
            count = 1 if rollout["state"] == "pending" else 5
            selected = targets[:count]
            if any(
                not self.store.one("SELECT 1 FROM agents WHERE id=? AND enabled=1", (target,)) for target in selected
            ):
                self.store.execute("UPDATE rollouts SET state='paused' WHERE id=?", (rollout["id"],))
                continue
            release = self.store.one("SELECT * FROM releases WHERE version=?", (rollout["version"],))
            now = time.time()
            jobs = []
            with self.store.connect() as db:
                db.execute("BEGIN IMMEDIATE")
                for target in selected:
                    job_id = uuid.uuid4().hex
                    payload = {
                        "id": job_id,
                        "agent_id": target,
                        "kind": "update",
                        "expires": now + 300,
                        "release": release,
                    }
                    db.execute(
                        "INSERT INTO jobs(id,agent_id,admin_id,action_id,payload,created,expires) VALUES(?,?,?,?,?,?,?)",
                        (job_id, target, rollout["admin_id"], "@update", json.dumps(payload), now, now + 300),
                    )
                    jobs.append(job_id)
                db.execute(
                    "UPDATE rollouts SET wave=?,targets=?,state='running' WHERE id=?",
                    (json.dumps(jobs), json.dumps(targets[count:]), rollout["id"]),
                )
                db.execute(
                    "INSERT INTO audit(ts,actor,kind,detail) VALUES(?,?,?,?)",
                    (
                        now,
                        str(rollout["admin_id"]),
                        "rollout.wave",
                        json.dumps({"id": rollout["id"], "targets": selected, "jobs": jobs}),
                    ),
                )
