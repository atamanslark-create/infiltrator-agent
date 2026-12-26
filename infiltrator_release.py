#!/usr/bin/env python3
"""Сборка, подпись и проверка релизов Infiltrator без внешних CLI-зависимостей."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tomllib
import zipfile
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

MAX_AGENT_ZIP = 20 * 1024 * 1024
VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[A-Za-z0-9_.-]*)")


class ReleaseError(RuntimeError):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sign(payload, key):
    return {"payload": payload, "signature": base64.b64encode(key.sign(canonical(payload))).decode()}


def verify_envelope(envelope, public_key):
    key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key, validate=True))
    key.verify(base64.b64decode(envelope["signature"], validate=True), canonical(envelope["payload"]))
    return envelope["payload"]


def file_hash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def artifact(path, kind):
    return {"kind": kind, "filename": path.name, "size": path.stat().st_size, "sha256": file_hash(path)}


def read_versions(project):
    with (project / "pyproject.toml").open("rb") as stream:
        package = tomllib.load(stream)["project"]["version"]
    values = {"pyproject.toml": package}
    for name in ("src/infiltrator/__init__.py", "src/infiltrator/server/__init__.py"):
        text = (project / name).read_text(encoding="utf-8")
        match = re.search(r'__version__\s*=\s*"([^"]+)"', text)
        if not match:
            raise ReleaseError(f"Версия не найдена: {name}")
        values[name] = match.group(1)
    installer = project / "packaging/setup.iss"
    if installer.exists():
        match = re.search(r"^AppVersion=(.+)$", installer.read_text(encoding="utf-8"), re.M)
        if match:
            values["packaging/setup.iss"] = match.group(1).strip()
    if len(set(values.values())) != 1 or not VERSION_RE.fullmatch(package):
        raise ReleaseError("Версии не совпадают: " + json.dumps(values, ensure_ascii=False))
    return package


def check_project(project):
    project = project.resolve()
    version = read_versions(project)
    required = (
        "src/infiltrator/security.py",
        "src/infiltrator/server/api.py",
        "src/infiltrator/agent/updater.py",
        "requirements-server.lock",
        "deploy/server-patch.py",
        "tests",
    )
    missing = [name for name in required if not (project / name).exists()]
    if missing:
        raise ReleaseError("Отсутствуют обязательные файлы: " + ", ".join(missing))
    forbidden = []
    for path in (project / "src").rglob("*"):
        if path.is_file() and (path.suffix in {".key", ".env", ".db"} or path.name == ".env"):
            forbidden.append(str(path.relative_to(project)))
    if forbidden:
        raise ReleaseError("Секреты или данные в src: " + ", ".join(forbidden))
    return version


def run_tests(project):
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(project / "src")
    print("Запуск тестов...")
    result = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
        cwd=project,
        env=environment,
    )
    if result.returncode:
        raise ReleaseError("Тесты не пройдены; артефакты не созданы")


def zip_info(name, executable=False):
    info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3
    info.external_attr = (0o100755 if executable else 0o100644) << 16
    return info


def checked_zip(target, entries):
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".part")
    try:
        with zipfile.ZipFile(temporary, "w", compresslevel=9) as bundle:
            for source, name in sorted(entries, key=lambda item: item[1]):
                pure = PurePosixPath(name)
                if pure.is_absolute() or ".." in pure.parts or not name:
                    raise ReleaseError("Небезопасное имя в архиве: " + name)
                bundle.writestr(zip_info(name, source.suffix.lower() == ".exe"), source.read_bytes())
        with zipfile.ZipFile(temporary) as bundle:
            if bundle.testzip() is not None:
                raise ReleaseError("Повреждён архив: " + target.name)
        os.replace(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)


def server_entries(project, wheelhouse=None):
    entries = []
    for path in (project / "src/infiltrator").rglob("*.py"):
        entries.append((path, path.relative_to(project).as_posix()))
    for path in (project / "tests").glob("test_*.py"):
        entries.append((path, path.relative_to(project).as_posix()))
    for name in ("pyproject.toml", "requirements-server.lock", "deploy/server-patch.py", "deploy/install-server.py"):
        entries.append((project / name, name))
    for name in ("deploy/infiltrator.service", "deploy/infiltrator-recover.service", "deploy/nginx.conf"):
        if (project / name).is_file():
            entries.append((project / name, name))
    if (project / "README.md").is_file():
        entries.append((project / "README.md", "README.md"))
    if wheelhouse:
        wheels = list(wheelhouse.glob("*.whl")) if wheelhouse.is_dir() else []
        if not wheels:
            raise ReleaseError("Wheelhouse должен содержать .whl для offline-установки")
        names = {path.name.lower() for path in wheels}
        if not any(name.startswith("setuptools-") for name in names) or not any(name.startswith("wheel-") for name in names):
            raise ReleaseError("Wheelhouse должен включать setuptools>=75 и wheel для изолированной сборки")
        for path in wheels:
            entries.append((path, "wheelhouse/" + path.name))
    return entries


def build_server(project, output, wheelhouse=None):
    target = output / f"infiltrator-server-{read_versions(project)}.zip"
    checked_zip(target, server_entries(project, wheelhouse))
    return target


def build_agent(output, agent_dir, version):
    agent_dir = agent_dir.resolve()
    executable = agent_dir / "infiltrator-agent.exe"
    if not executable.is_file():
        raise ReleaseError("В корне agent-dir нет infiltrator-agent.exe")
    entries = []
    for path in agent_dir.rglob("*"):
        if not path.is_file():
            continue
        if path.is_symlink() or path.suffix.lower() in {".key", ".db", ".env"} or path.name == ".env":
            raise ReleaseError("Ссылка, секрет или БД в сборке агента: " + str(path))
        entries.append((path, path.relative_to(agent_dir).as_posix()))
    target = output / f"agent-release-{version}.zip"
    checked_zip(target, entries)
    if target.stat().st_size > MAX_AGENT_ZIP:
        target.unlink()
        raise ReleaseError("ZIP агента превышает лимит Telegram 20 МиБ")
    return target


def load_signing_key(path, generate=False):
    path = path.resolve()
    if generate:
        if path.exists():
            raise ReleaseError("Ключ уже существует; не перезаписываю: " + str(path))
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(Ed25519PrivateKey.generate().private_bytes_raw())
        os.chmod(path, 0o600)
        path.with_suffix(".pub").write_text(
            base64.b64encode(Ed25519PrivateKey.from_private_bytes(path.read_bytes()).public_key().public_bytes_raw()).decode(),
            encoding="ascii",
        )
        print("Создан новый ключ; сохраните его отдельно от релиза:", path)
    if not path.is_file():
        raise ReleaseError("Укажите существующий --key или безопасно создайте его с --generate-key")
    return Ed25519PrivateKey.from_private_bytes(path.read_bytes())


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def write_checksums(output):
    paths = [p for p in output.iterdir() if p.is_file() and p.suffix in {".zip", ".exe", ".json"}]
    lines = [f"{file_hash(path)}  {path.name}" for path in sorted(paths)]
    (output / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="ascii")


def command_build(args):
    project = args.project.resolve()
    output = args.output.resolve()
    version = check_project(project)
    if output.exists():
        raise ReleaseError("Каталог результата уже существует; выберите новый: " + str(output))
    key_path = args.key.resolve()
    if key_path.is_relative_to(output):
        raise ReleaseError("Закрытый ключ нельзя хранить в каталоге релиза")
    if args.run_tests:
        run_tests(project)
    if args.installer and not args.agent_dir:
        raise ReleaseError("--installer требует --agent-dir")
    if args.self_test:
        if not args.agent_dir:
            raise ReleaseError("--self-test требует --agent-dir")
        result = subprocess.run([str(args.agent_dir.resolve() / "infiltrator-agent.exe"), "self-test"])
        if result.returncode:
            raise ReleaseError("Self-test агента не пройден")
    output.mkdir(parents=True)
    key = load_signing_key(key_path, args.generate_key)
    server = build_server(project, output, args.wheelhouse)
    artifacts = [artifact(server, "server")]
    patch = sign(
        {"kind": "server_patch", "version": version, "sha256": file_hash(server)},
        key,
    )
    write_json(output / "server-patch.json", patch)
    if args.agent_dir:
        agent = build_agent(output, args.agent_dir, version)
        artifacts.append(artifact(agent, "agent"))
        if args.installer:
            if not args.installer.is_file():
                raise ReleaseError("Installer не найден")
            destination = output / args.installer.name
            if destination.suffix.lower() != ".exe":
                raise ReleaseError("Installer должен быть EXE")
            destination.write_bytes(args.installer.read_bytes())
            artifacts.append(artifact(destination, "installer"))
    manifest = {
        "schema": 1,
        "kind": "infiltrator.release",
        "version": version,
        "created": datetime.now(timezone.utc).isoformat(),
        "server_deployment_ready": bool(args.wheelhouse),
        "artifacts": artifacts,
    }
    write_json(output / "manifest.json", sign(manifest, key))
    write_checksums(output)
    print(json.dumps({"output": str(output), "version": version, "artifacts": artifacts}, ensure_ascii=False, indent=2))
    if not args.wheelhouse:
        print("ВНИМАНИЕ: без --wheelhouse серверный ZIP не готов к offline-установке.")


def command_verify(args):
    bundle = args.bundle.resolve()
    envelope = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    public_key = args.public_key.read_text(encoding="ascii").strip()
    manifest = verify_envelope(envelope, public_key)
    if manifest.get("kind") != "infiltrator.release" or manifest.get("schema") != 1:
        raise ReleaseError("Неизвестный формат manifest")
    for item in manifest["artifacts"]:
        path = bundle / item["filename"]
        if path.parent != bundle or not path.is_file():
            raise ReleaseError("Артефакт отсутствует или имеет небезопасное имя")
        if path.stat().st_size != item["size"] or file_hash(path) != item["sha256"]:
            raise ReleaseError("Хеш или размер не совпал: " + path.name)
        if item["kind"] == "agent" and path.stat().st_size > MAX_AGENT_ZIP:
            raise ReleaseError("Агентский ZIP превышает лимит")
    server = next(item for item in manifest["artifacts"] if item["kind"] == "server")
    patch = json.loads((bundle / "server-patch.json").read_text(encoding="utf-8"))
    payload = verify_envelope(patch, public_key)
    if payload != {"kind": "server_patch", "version": manifest["version"], "sha256": server["sha256"]}:
        raise ReleaseError("Серверный patch envelope не соответствует manifest")
    print(json.dumps({"status": "ok", "version": manifest["version"], "artifacts": len(manifest["artifacts"]),
                      "server_deployment_ready": manifest["server_deployment_ready"]}, ensure_ascii=False))


def parser():
    root = Path(__file__).resolve().parents[1]
    result = argparse.ArgumentParser(description=__doc__)
    commands = result.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="Проверить версии и структуру")
    check.add_argument("--project", type=Path, default=root)
    check.add_argument("--run-tests", action="store_true")
    build = commands.add_parser("build", help="Собрать и подписать новый комплект")
    build.add_argument("--project", type=Path, default=root)
    build.add_argument("--output", type=Path, required=True)
    build.add_argument("--key", type=Path, required=True)
    build.add_argument("--generate-key", action="store_true")
    build.add_argument("--wheelhouse", type=Path, help="Каталог offline wheel-пакетов сервера")
    build.add_argument("--agent-dir", type=Path, help="Собранный PyInstaller onedir агента")
    build.add_argument("--installer", type=Path, help="Необязательный Inno Setup EXE")
    build.add_argument("--self-test", action="store_true", help="Запустить безопасный self-test EXE")
    build.add_argument("--run-tests", action="store_true")
    verify = commands.add_parser("verify", help="Проверить подпись и хеши комплекта")
    verify.add_argument("--bundle", type=Path, required=True)
    verify.add_argument("--public-key", type=Path, required=True)
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "check":
            version = check_project(args.project)
            if args.run_tests:
                run_tests(args.project.resolve())
            print(json.dumps({"status": "ok", "version": version}))
        elif args.command == "build":
            command_build(args)
        else:
            command_verify(args)
    except (ReleaseError, InvalidSignature, OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
        print("ОШИБКА:", exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
