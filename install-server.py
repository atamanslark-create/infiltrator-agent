#!/usr/bin/env python3
"""Первоначальная установка Infiltrator на новый Linux-сервер."""

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import time
import tomllib
import urllib.request
import zipfile

BASE = Path("/opt/infiltrator")
DATA = Path("/var/lib/infiltrator")
CONFIG = Path("/etc/infiltrator")


def run(*args, timeout=600):
    subprocess.run(args, check=True, timeout=timeout)


def safe_unpack(package, target):
    with zipfile.ZipFile(package) as archive:
        members = archive.infolist()
        names = set()
        total = 0
        for member in members:
            name = member.filename.replace("\\", "/")
            pure = PurePosixPath(name)
            kind = (member.external_attr >> 16) & 0o170000
            if (
                pure.is_absolute() or ".." in pure.parts or ":" in name
                or kind == 0o120000 or name.lower() in names or member.flag_bits & 1
            ):
                raise ValueError("Небезопасный или повторяющийся объект ZIP: " + name)
            if member.compress_size and member.file_size / member.compress_size > 250:
                raise ValueError("Подозрительная степень сжатия: " + name)
            names.add(name.lower())
            total += member.file_size
        if len(members) > 10000 or total > 1024 * 1024 * 1024:
            raise ValueError("Пакет превышает ограничения установки")
        target.mkdir(mode=0o755)
        archive.extractall(target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("--sha256", required=True, help="Ожидаемый SHA-256 серверного ZIP")
    parser.add_argument("--owner-ids", required=True, help="Telegram ID владельцев через запятую")
    parser.add_argument("--public-url", required=True, help="Например: https://agents.example.com")
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--online", action="store_true", help="Скачать зависимости вместо offline wheelhouse")
    args = parser.parse_args()

    if os.geteuid() != 0:
        raise SystemExit("Запустите установку через sudo")
    token = os.environ.get("INFILTRATOR_BOT_TOKEN", "").strip()
    if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]{20,}", token):
        raise SystemExit("Задайте INFILTRATOR_BOT_TOKEN в окружении; не передавайте токен аргументом")
    owners = [value.strip() for value in args.owner_ids.split(",") if value.strip()]
    if not owners or any(not value.isdigit() for value in owners):
        raise SystemExit("INFILTRATOR_OWNER_IDS должен содержать числовые Telegram ID")
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?", args.public_url):
        raise SystemExit("PUBLIC_URL должен быть HTTPS-адресом без пути")
    if not 1 <= args.port <= 65535:
        raise SystemExit("Некорректный порт")
    if not re.fullmatch(r"[a-f0-9]{64}", args.sha256.lower()):
        raise SystemExit("Некорректный SHA-256")
    with args.package.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != args.sha256.lower():
            raise SystemExit("SHA-256 пакета не совпадает")
    with (args.package).open("rb") as stream:
        with zipfile.ZipFile(stream) as archive:
            metadata = tomllib.loads(archive.read("pyproject.toml").decode())
    version = metadata["project"]["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise SystemExit("Некорректная версия пакета")
    if sys.version_info < (3, 12):
        raise SystemExit("Требуется Python 3.12 или новее")
    if not args.online and sys.version_info[:2] != (3, 14):
        raise SystemExit("Прилагаемый offline wheelhouse рассчитан на Python 3.14; используйте его или --online")

    if not shutil.which("python3") or not shutil.which("runuser") or not shutil.which("systemctl"):
        raise SystemExit("Нужны python3, runuser и systemd")
    if not shutil.which("id") or subprocess.run(["id", "-u", "infiltrator"], capture_output=True).returncode:
        run("useradd", "--system", "--home", "/opt/infiltrator", "--shell", "/usr/sbin/nologin", "infiltrator")
    for directory, mode in ((BASE, 0o750), (BASE / "releases", 0o750), (DATA, 0o700), (CONFIG, 0o755)):
        directory.mkdir(parents=True, exist_ok=True)
        os.chmod(directory, mode)
    shutil.chown(BASE, "infiltrator", "infiltrator")
    shutil.chown(BASE / "releases", "infiltrator", "infiltrator")
    shutil.chown(DATA, "infiltrator", "infiltrator")

    target = BASE / "releases" / version
    if target.exists() or (BASE / "current").exists():
        raise SystemExit("Установка уже существует; для обновления используйте server-patch.py")
    safe_unpack(args.package, target)
    run("chown", "-R", "infiltrator:infiltrator", str(target))
    run("runuser", "-u", "infiltrator", "--", "python3", "-m", "venv", str(target / ".venv"))
    pip = str(target / ".venv/bin/pip")
    if args.online:
        run("runuser", "-u", "infiltrator", "--", pip, "install", "--only-binary=:all:", "-r", str(target / "requirements-server.lock"))
        run("runuser", "-u", "infiltrator", "--", pip, "install", "--no-deps", str(target))
    else:
        run("runuser", "-u", "infiltrator", "--", pip, "install", "--no-index", "--find-links", str(target / "wheelhouse"), str(target) + "[server]")
    run("runuser", "-u", "infiltrator", "--", str(target / ".venv/bin/pip"), "check")
    run("chown", "-R", "root:root", str(target))

    environment = (
        f"INFILTRATOR_BOT_TOKEN='{token}'\n"
        f"INFILTRATOR_OWNER_IDS='{','.join(owners)}'\n"
        "INFILTRATOR_DATA_DIR='/var/lib/infiltrator'\n"
        f"INFILTRATOR_PUBLIC_URL='{args.public_url}'\n"
        f"INFILTRATOR_BIND='{args.bind}'\n"
        f"INFILTRATOR_PORT='{args.port}'\n"
    )
    env_path = CONFIG / "server.env"
    env_path.write_text(environment, encoding="utf-8")
    os.chmod(env_path, 0o600)
    shutil.copy2(target / "deploy/infiltrator.service", "/etc/systemd/system/infiltrator.service")
    (BASE / "current").symlink_to(target, target_is_directory=True)
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", "infiltrator")

    health_host = "127.0.0.1" if args.bind in {"0.0.0.0", "::"} else args.bind
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for _ in range(30):
        try:
            with opener.open(f"http://{health_host}:{args.port}/health", timeout=2) as response:
                health = json.load(response)
            if health.get("status") == "ok" and health.get("version") == version:
                print(json.dumps({"status": "installed", "version": version, "health": health}, ensure_ascii=False))
                return
        except (OSError, ValueError):
            pass
        time.sleep(2)
    raise SystemExit("Служба установлена, но health-проверка не прошла: journalctl -u infiltrator -n 100")


if __name__ == "__main__":
    main()
