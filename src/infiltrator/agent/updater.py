import hashlib
import json
import os
import re
import shutil
import zipfile
import time

from infiltrator.agent.state import atomic_json
from infiltrator.security import verify


MAX_RELEASE_FILES = 2000
MAX_RELEASE_SIZE = 256 * 1024 * 1024
MAX_COMPRESSION_RATIO = 200


def unpack_release(archive, destination, entry):
    """Распаковать только обычные файлы с ограничением реального объёма."""
    with zipfile.ZipFile(archive) as bundle:
        files = bundle.infolist()
        declared_size = sum(f.file_size for f in files)
        if len(files) > MAX_RELEASE_FILES or declared_size > MAX_RELEASE_SIZE:
            raise ValueError("Пакет превышает лимиты")
        names = set()
        for member in files:
            name = member.filename.replace("\\", "/")
            parts = name.split("/")
            file_type = (member.external_attr >> 16) & 0o170000
            if (
                not name
                or name.startswith("/")
                or ":" in name
                or "\x00" in name
                or any(p in {"..", "."} for p in parts)
                or file_type not in {0, 0o040000, 0o100000}
                or member.flag_bits & 0x1
            ):
                raise ValueError("Небезопасный путь или тип объекта в пакете")
            if name.lower() in names:
                raise ValueError("Повторяющийся путь в пакете")
            if member.file_size > 1024 * 1024 and member.compress_size > 0:
                if member.file_size / member.compress_size > MAX_COMPRESSION_RATIO:
                    raise ValueError("Подозрительная степень сжатия пакета")
            names.add(name.lower())
        destination.mkdir(parents=True, exist_ok=False)
        extracted_size = 0
        try:
            for member in files:
                name = member.filename.replace("\\", "/")
                target = destination.joinpath(*name.rstrip("/").split("/"))
                if member.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with bundle.open(member, "r") as source, target.open("xb") as output:
                    while chunk := source.read(1024 * 1024):
                        extracted_size += len(chunk)
                        if extracted_size > MAX_RELEASE_SIZE:
                            raise ValueError("Фактический размер пакета превышает лимит")
                        output.write(chunk)
                    output.flush()
                    os.fsync(output.fileno())
            if not (destination / entry).is_file():
                raise ValueError("Нет исполняемого файла в пакете")
        except Exception:
            shutil.rmtree(destination)
            raise


class Updater:
    def __init__(self, root, state):
        self.root = root
        self.state = state
        self.path = root / "versions.json"

    def read(self):
        return json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {}

    def executable(self):
        current = self.read().get("current")
        if current and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", current):
            return self.root / "versions" / current / "infiltrator-agent.exe"
        return None

    def recover(self):
        data = self.read()
        if data.get("phase") == "switching":
            self.rollback_trial()

    def activate(self, request):
        config = json.loads((self.root / "config.json").read_text(encoding="utf-8"))
        payload = verify(request["envelope"], config["public_key"])
        if payload["agent_id"] != config["id"] or payload["id"] != request["id"] or payload["kind"] != request["kind"]:
            raise ValueError("Некорректное задание обслуживания")
        if payload["expires"] < time.time():
            raise ValueError("Задание обслуживания просрочено")
        data = self.read()
        previous = data.get("current")
        if not previous:
            raise ValueError("Нет установленной версии для отката")
        if request["kind"] == "rollback":
            target = data.get("previous")
            if not target or not (self.root / "versions" / target / "infiltrator-agent.exe").is_file():
                raise ValueError("Нет сохранённой стабильной версии")
        else:
            release = payload["release"]
            target = release["version"]
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", target) or target in {".", ".."} or target == previous:
                raise ValueError("Некорректная версия")
            if target in data.get("blocked", []):
                raise ValueError("Версия ранее завершилась неудачей")
            archive = self.root / "downloads" / (release["sha256"] + ".zip")
            with archive.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != release["sha256"]:
                    raise ValueError("Контрольная сумма обновления не совпала")
            destination = self.root / "versions" / target
            if destination.exists():
                raise ValueError("Каталог версии уже существует")
            unpack_release(archive, destination, "infiltrator-agent.exe")
        data.update({"previous": previous, "current": target, "phase": "switching", "job": request["id"]})
        atomic_json(self.path, data)
        data["phase"] = "trial"
        atomic_json(self.path, data)
        atomic_json(self.root / "public" / "status.json", {"state": "updating", "time": __import__("time").time()})
        self.state.event("update.trial", {"version": target, "previous": previous})

    def rollback_trial(self):
        data = self.read()
        if data.get("phase") not in {"trial", "switching"}:
            return
        bad = data["current"]
        data["current"] = data["previous"]
        data["blocked"] = list(set(data.get("blocked", []) + [bad]))
        data["phase"] = "stable"
        atomic_json(self.path, data)
        self.state.finish_job(data["job"], {"status": "rolled_back", "failed_version": bad, "version": data["current"]})

    def commit(self):
        data = self.read()
        if data.get("phase") != "trial":
            return
        data["phase"] = "stable"
        atomic_json(self.path, data)
        self.state.finish_job(data["job"], {"status": "ok", "version": data["current"]})
