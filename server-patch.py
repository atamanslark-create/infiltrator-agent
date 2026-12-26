import argparse
import base64
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import time
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

BASE = Path("/opt/infiltrator")
DATA = Path("/var/lib/infiltrator")
JOURNAL = BASE / "patch-state.json"


def save(value):
    temporary = JOURNAL.with_suffix(".tmp")
    with temporary.open("w") as stream:
        json.dump(value, stream)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, JOURNAL)


def run(*args):
    subprocess.run(args, check=True, timeout=300, stdout=subprocess.DEVNULL)


def switch(target):
    temporary = BASE / "next"
    temporary.unlink(missing_ok=True)
    temporary.symlink_to(target, target_is_directory=True)
    os.replace(temporary, BASE / "current")


def recover(start=True):
    if not JOURNAL.exists():
        return
    state = json.loads(JOURNAL.read_text())
    if state["phase"] != "trial":
        return
    run("systemctl", "stop", "infiltrator")
    switch(Path(state["previous"]))
    with sqlite3.connect(state["backup"]) as source, sqlite3.connect(DATA / "server.db") as destination:
        source.backup(destination)
    run("chown", "infiltrator:infiltrator", str(DATA / "server.db"))
    state["phase"] = "rolled_back"
    save(state)
    if start:
        run("systemctl", "start", "infiltrator")


def apply(package, envelope_path, public_key_path):
    from infiltrator.agent.updater import unpack_release

    if os.geteuid() != 0:
        raise PermissionError("Требуются права root")
    recover()
    envelope = json.loads(envelope_path.read_text())
    payload = envelope["payload"]
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_path.read_text().strip(), validate=True)).verify(
        base64.b64decode(envelope["signature"], validate=True), encoded
    )
    if payload.get("kind") != "server_patch":
        raise ValueError("Неверный тип пакета")
    import re

    version = payload["version"]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", version):
        raise ValueError("Некорректная версия")
    with package.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != payload["sha256"]:
            raise ValueError("Контрольная сумма не совпадает")
    current = (BASE / "current").resolve(strict=True)
    destination = BASE / "releases" / version
    if not current.is_relative_to(BASE / "releases"):
        raise ValueError("Текущая версия вне каталога releases")
    unpack_release(package, destination, "pyproject.toml")
    run("chown", "-R", "infiltrator:infiltrator", str(destination))
    run("runuser", "-u", "infiltrator", "--", "python3", "-m", "venv", str(destination / ".venv"))
    run(
        "runuser",
        "-u",
        "infiltrator",
        "--",
        str(destination / ".venv/bin/pip"),
        "install",
        "--no-index",
        "--find-links",
        str(destination / "wheelhouse"),
        str(destination) + "[server]",
    )
    run("chown", "-R", "root:root", str(destination))
    backup = BASE / "backups" / (time.strftime("%Y%m%d-%H%M%S") + ".db")
    backup.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    run("systemctl", "stop", "infiltrator")
    try:
        with sqlite3.connect(DATA / "server.db") as source, sqlite3.connect(backup) as output:
            source.backup(output)
        os.chmod(backup, 0o600)
        shutil.copy2("/etc/infiltrator/server.env", backup.with_suffix(".env"))
        os.chmod(backup.with_suffix(".env"), 0o600)
        save({"phase": "trial", "previous": str(current), "current": str(destination), "backup": str(backup)})
        switch(destination)
        run("systemctl", "start", "infiltrator")
        config = {}
        for line in Path("/etc/infiltrator/server.env").read_text().splitlines():
            if line.strip() and not line.lstrip().startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                config[key.strip()] = value.strip().strip("'\"").strip()
        bind = config.get("INFILTRATOR_BIND", "127.0.0.1")
        port = int(config.get("INFILTRATOR_PORT", "8080"))
        health_host = "127.0.0.1" if bind in {"0.0.0.0", "::"} else bind
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        successes = 0
        for _ in range(36):
            time.sleep(5)
            try:
                with opener.open(f"http://{health_host}:{port}/health", timeout=3) as response:
                    status = json.load(response)
                successes = successes + 1 if status.get("status") == "ok" and status.get("version") == version else 0
            except (OSError, ValueError):
                successes = 0
            if successes >= 12:
                state = json.loads(JOURNAL.read_text())
                state["phase"] = "stable"
                save(state)
                return
        raise RuntimeError("Новая версия не прошла проверку")
    except BaseException:
        recover()
        run("systemctl", "start", "infiltrator")
        raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--package", type=Path)
    parser.add_argument("--envelope", type=Path)
    parser.add_argument("--public-key", type=Path, default=Path("/etc/infiltrator/update.pub"))
    parser.add_argument("--recover", action="store_true")
    parser.add_argument("--boot", action="store_true")
    args = parser.parse_args()
    if args.recover:
        recover(start=not args.boot)
    elif args.package and args.envelope:
        apply(args.package, args.envelope, args.public_key)
    else:
        parser.error("Укажите --package и --envelope либо --recover")
