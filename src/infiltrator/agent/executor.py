import base64
import ctypes
import hashlib
import os
import re
import subprocess
import tempfile
import time
import json
import uuid
from pathlib import Path

from infiltrator.catalog import revision, validate_spec
from infiltrator.agent.state import atomic_json, ROOT


def checksum(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class Executor:
    def __init__(self, root, state, client, server):
        self.base = root
        # Каталог должен совпадать с каталогом, создаваемым установщиком.
        self.root = root / "SYSTEM"
        parent = self.root.parent
        parent.mkdir(parents=True, exist_ok=True)
        self.no_links(parent)
        if os.name == "nt" and root.resolve() == ROOT.resolve():
            from infiltrator.agent.install import protect

            protect(parent)
        self.root.mkdir(exist_ok=True)
        self.no_links(self.root)
        if os.name == "nt" and root.resolve() == ROOT.resolve():
            protect(self.root)
            for existing in self.root.rglob("*"):
                self.no_links(existing)
                protect(existing)
        self.state = state
        self.client = client
        self.server = server
        self.manifest_loader = None
        self.catalog_status = {"ready": False, "revision": "", "checked": 0, "detail": "Требуется проверка"}

    @staticmethod
    def no_links(path):
        for item in (path, *path.parents):
            if item.is_symlink() or item.is_junction():
                raise ValueError("Перенаправление пути запрещено")

    def file_path(self, spec):
        validate_spec(spec)
        path = self.root / spec["id"] / spec["filename"]
        self.no_links(path)
        return path

    def catalog_report(self, files, expected):
        """Вернуть состояние каждого файла, не прерывая проверку на первой ошибке."""
        report = []
        wanted = set()
        valid_revision = revision(files) == expected
        for spec in files:
            path = self.file_path(spec)
            relative = path.relative_to(self.root).as_posix()
            wanted.add(relative)
            state = "missing"
            try:
                if path.is_file():
                    state = "match" if path.stat().st_size == spec["size"] and checksum(path) == spec["sha256"] else "mismatch"
            except OSError:
                state = "error"
            report.append({
                "id": spec["id"], "filename": spec["filename"], "state": state,
                "sha256": spec["sha256"], "size": spec["size"],
            })
        extras = []
        for path in self.root.rglob("*"):
            self.no_links(path)
            if not path.is_dir() and path.relative_to(self.root).as_posix() not in wanted:
                extras.append(path.relative_to(self.root).as_posix()[:120])
        return {"valid_revision": valid_revision, "files": report, "extras": extras[:50]}

    def inspect_catalog(self, files, expected):
        report = self.catalog_report(files, expected)
        if not report["valid_revision"]:
            raise ValueError("Некорректная версия каталога")
        mismatch = next((item for item in report["files"] if item["state"] != "match"), None)
        if mismatch:
            raise ValueError("Отсутствует или изменён файл: " + mismatch["filename"])
        if report["extras"]:
            raise ValueError("Посторонний файл в SYSTEM")

    def check_catalog(self, files, expected):
        report = self.catalog_report(files, expected)
        try:
            approved = json.loads((self.base / "catalog.json").read_text(encoding="utf-8"))
            if approved.get("revision") != expected:
                raise ValueError("Требуется ручная синхронизация")
            self.inspect_catalog(files, expected)
            self.catalog_status = {
                "ready": True,
                "revision": expected,
                "checked": time.time(),
                "detail": "Синхронизирован",
                "files": report["files"],
            }
        except Exception as exc:
            self.catalog_status = {
                "ready": False,
                "revision": expected,
                "checked": time.time(),
                "detail": str(exc)[:300],
                "files": report["files"],
            }
        return self.catalog_status

    def sync_catalog(self, payload):
        files, expected = payload["files"], payload["revision"]
        if revision(files) != expected:
            raise ValueError("Некорректный манифест")
        self.catalog_status = {"ready": False, "revision": expected, "checked": time.time(), "detail": "Синхронизация"}
        old = self.base / "catalog.json"
        old_files = json.loads(old.read_text(encoding="utf-8")).get("files", []) if old.exists() else []
        inflight = self.base / "catalog-inflight.json"
        if inflight.exists():
            old_files += json.loads(inflight.read_text(encoding="utf-8")).get("files", [])
        known = {(spec["id"], spec["filename"]): spec for spec in old_files}
        wanted = {(spec["id"], spec["filename"]) for spec in files}
        for spec in known.values():
            if (spec["id"], spec["filename"]) not in wanted:
                path = self.file_path(spec)
                for managed in (path, path.with_suffix(path.suffix + ".download")):
                    self.no_links(managed)
                    if managed.exists():
                        quarantine = self.base / "quarantine" / uuid.uuid4().hex
                        quarantine.mkdir(parents=True)
                        self.no_links(quarantine)
                        os.replace(managed, quarantine / managed.name)
        atomic_json(inflight, {"files": files})
        for spec in files:
            if payload["expires"] < time.time():
                raise ValueError("Задание просрочено")
            self.ensure_file(spec)
        self.inspect_catalog(files, expected)
        atomic_json(old, {"revision": expected, "files": files})
        inflight.unlink(missing_ok=True)
        self.check_catalog(files, expected)
        return {"status": "ok", "revision": expected, "files": len(files)}

    def transfer(self, payload):
        if not self.state.begin_job(payload["id"]):
            return
        try:
            if payload["expires"] < time.time():
                raise ValueError("Задание просрочено")
            if payload["kind"] == "catalog_sync":
                result = self.sync_catalog(payload)
            else:
                from infiltrator.agent.desktop import deliver_zip

                result = deliver_zip(self, payload)
        except Exception as exc:
            result = {"status": "error", "error": str(exc)[:300]}
            if payload["kind"] == "catalog_sync":
                self.catalog_status = {
                    "ready": False,
                    "revision": payload.get("revision", ""),
                    "checked": time.time(),
                    "detail": str(exc)[:300],
                }
        self.state.finish_job(payload["id"], result)

    def ensure_file(self, spec):
        path = self.file_path(spec)
        directory = self.root / spec["id"]
        directory.mkdir(exist_ok=True)
        if directory.is_symlink() or directory.is_junction():
            raise ValueError("Перенаправление каталога запрещено")
        if path.is_symlink():
            raise ValueError("Символическая ссылка запрещена")
        if path.is_file() and path.stat().st_size == spec["size"] and checksum(path) == spec["sha256"]:
            return path
        self.state.event(
            "file.mismatch" if path.exists() else "file.missing", {"action": spec["id"], "version": spec["version"]}
        )
        temporary = path.with_suffix(path.suffix + ".download")
        self.no_links(temporary)
        try:
            size = 0
            with temporary.open("wb") as stream:
                with self.client.stream("GET", self.server + "/v1/files/" + spec["sha256"]) as response:
                    response.raise_for_status()
                    for chunk in response.iter_bytes():
                        size += len(chunk)
                        if size > spec["size"]:
                            raise ValueError("Размер загрузки превышен")
                        stream.write(chunk)
                stream.flush()
                os.fsync(stream.fileno())
            if size != spec["size"] or checksum(temporary) != spec["sha256"]:
                raise ValueError("Файл не соответствует эталону")
            os.replace(temporary, path)
            self.state.event(
                "file.installed", {"action": spec["id"], "version": spec["version"], "sha256": spec["sha256"]}
            )
            return path
        finally:
            temporary.unlink(missing_ok=True)

    def shell(self, payload):
        """Выполнить подписанную команду администратора и вернуть ограниченный вывод."""
        job_id = payload["id"]
        if not self.state.begin_job(job_id):
            return
        started = time.monotonic()
        try:
            if payload["expires"] < time.time():
                raise ValueError("Задание просрочено")
            shell = payload["shell"]
            code = payload["code"]
            limit = 4000 if shell == "cmd" else 16000
            if shell not in {"cmd", "powershell"} or not isinstance(code, str) or not code.strip():
                raise ValueError("Некорректная команда")
            if len(code) > limit or "\x00" in code:
                raise ValueError("Команда превышает лимит")
            if shell == "cmd":
                command = [os.environ.get("COMSPEC", "C:\\Windows\\System32\\cmd.exe"), "/d", "/s", "/c", code]
            else:
                encoded = base64.b64encode(code.encode("utf-16le")).decode("ascii")
                command = [
                    str(Path(os.environ.get("SystemRoot", "C:/Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"),
                    "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded,
                ]
            self.state.event("shell.started", {"job": job_id, "shell": shell})
            result = run_windows(command, self.root, 300, capture=True)
            result["duration_seconds"] = round(time.monotonic() - started, 2)
        except Exception as exc:
            result = {"status": "error", "error": type(exc).__name__ + ": " + str(exc)[:300]}
        self.state.finish_job(job_id, result)

    def execute(self, payload):
        job_id = payload["id"]
        if not self.state.begin_job(job_id):
            return
        started = time.monotonic()
        try:
            if payload["expires"] < time.time():
                raise ValueError("Задание просрочено")
            if self.manifest_loader and self.manifest_loader()["revision"] != payload["revision"]:
                self.catalog_status = {
                    "ready": False,
                    "revision": "",
                    "checked": time.time(),
                    "detail": "Каталог сервера изменился",
                }
                raise ValueError("Каталог сервера изменился после выдачи задания")
            if not self.check_catalog(payload["catalog"], payload["revision"])["ready"]:
                raise ValueError("Каталог не готов. Запустите ручную синхронизацию")
            if payload["file"] not in payload["catalog"]:
                raise ValueError("Файл отсутствует в каталоге")
            path = self.file_path(payload["file"])
            args = payload["args"]
            if (
                not isinstance(args, list)
                or len(args) > 32
                or any(not isinstance(a, str) or len(a) > 500 or "\x00" in a for a in args)
            ):
                raise ValueError("Некорректные аргументы")
            timeout = int(payload["timeout"])
            if not 1 <= timeout <= 3600:
                raise ValueError("Некорректный таймаут")
            if payload["expires"] < time.time():
                raise ValueError("Задание истекло во время загрузки")
            if path.suffix.lower() == ".bat":
                if any(re.search(r'[&|<>^%!"\r\n]', arg) for arg in args):
                    raise ValueError("Метасимволы CMD в аргументах BAT запрещены")
                command = [
                    os.environ.get("COMSPEC", "C:\\Windows\\System32\\cmd.exe"),
                    "/d",
                    "/s",
                    "/c",
                    '""' + str(path) + '" ' + " ".join('"' + arg + '"' for arg in args) + '"',
                ]
            elif path.suffix.lower() == ".ps1":
                command = [
                    str(
                        Path(os.environ.get("SystemRoot", "C:/Windows"))
                        / "System32/WindowsPowerShell/v1.0/powershell.exe"
                    ),
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(path),
                    *args,
                ]
            elif path.suffix.lower() == ".exe":
                command = [str(path), *args]
            else:
                raise ValueError("Тип файла не предназначен для выполнения")
            self.state.event("job.started", {"job": job_id, "action": payload["file"]["id"]})
            result = run_windows(command, path.parent, timeout)
            result["duration_seconds"] = round(time.monotonic() - started, 2)
        except Exception as exc:
            result = {"status": "error", "error": type(exc).__name__ + ": " + str(exc)[:300]}
        self.state.finish_job(job_id, result)


def run_windows(command, directory, timeout, capture=False):
    import msvcrt
    import win32api
    import win32con
    import win32event
    import win32job
    import win32process

    def output(stream):
        if not stream:
            return "", False
        stream.seek(0)
        content = stream.read(65537)
        encoding = f"cp{ctypes.windll.kernel32.GetOEMCP()}"
        return content[:65536].decode(encoding, errors="replace"), len(content) > 65536

    job = win32job.CreateJobObject(None, "")
    limits = win32job.QueryInformationJobObject(job, win32job.JobObjectExtendedLimitInformation)
    limits["BasicLimitInformation"]["LimitFlags"] = win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    win32job.SetInformationJobObject(job, win32job.JobObjectExtendedLimitInformation, limits)
    process = thread = None
    stdout = tempfile.TemporaryFile() if capture else None
    stderr = tempfile.TemporaryFile() if capture else None
    try:
        startup = win32process.STARTUPINFO()
        startup.dwFlags |= win32con.STARTF_USESHOWWINDOW
        startup.wShowWindow = win32con.SW_HIDE
        if capture:
            for stream in (stdout, stderr):
                os.set_handle_inheritable(msvcrt.get_osfhandle(stream.fileno()), True)
            startup.dwFlags |= win32con.STARTF_USESTDHANDLES
            startup.hStdOutput = msvcrt.get_osfhandle(stdout.fileno())
            startup.hStdError = msvcrt.get_osfhandle(stderr.fileno())
        if len(command) >= 5 and command[1:4] == ["/d", "/s", "/c"]:
            command_line = subprocess.list2cmdline(command[:4]) + " " + command[4]
        else:
            command_line = subprocess.list2cmdline(command)
        process, thread, _, _ = win32process.CreateProcess(
            None,
            command_line,
            None,
            None,
            capture,
            win32con.CREATE_SUSPENDED | win32con.CREATE_NO_WINDOW,
            None,
            str(directory),
            startup,
        )
        for stream in (stdout, stderr):
            if stream:
                os.set_handle_inheritable(msvcrt.get_osfhandle(stream.fileno()), False)
        win32job.AssignProcessToJobObject(job, process)
        win32process.ResumeThread(thread)
        status = win32event.WaitForSingleObject(process, timeout * 1000)
        if status == win32event.WAIT_TIMEOUT:
            win32job.TerminateJobObject(job, 124)
            result = {"status": "timeout", "exit_code": 124}
        else:
            code = win32process.GetExitCodeProcess(process)
            result = {"status": "ok" if code == 0 else "failed", "exit_code": code}
        if capture:
            result["stdout"], result["stdout_truncated"] = output(stdout)
            result["stderr"], result["stderr_truncated"] = output(stderr)
        return result
    finally:
        if process:
            try:
                if win32process.GetExitCodeProcess(process) == 259:
                    win32process.TerminateProcess(process, 125)
            finally:
                win32api.CloseHandle(process)
        if thread:
            win32api.CloseHandle(thread)
        win32api.CloseHandle(job)
        if stdout:
            stdout.close()
        if stderr:
            stderr.close()
