import os
import time
import zipfile
import tempfile
import uuid
from pathlib import Path

from infiltrator.catalog import validate_spec
from infiltrator.agent.executor import checksum


def copy_to_desktop(source, filename, job_id):
    import win32api
    import win32security
    import win32ts
    from win32com.shell import shell, shellcon

    sessions = [
        s for s in win32ts.WTSEnumerateSessions(None, 1, 0) if s["State"] == win32ts.WTSActive and s["SessionId"] != 0
    ]
    if len(sessions) != 1:
        raise ValueError("Для доставки нужен ровно один активный пользовательский сеанс")
    token = win32ts.WTSQueryUserToken(sessions[0]["SessionId"])
    try:
        desktop = Path(shell.SHGetFolderPath(0, shellcon.CSIDL_DESKTOPDIRECTORY, token, 0))
        with source.open("rb") as incoming:
            win32security.ImpersonateLoggedOnUser(token)
            try:
                if not desktop.is_dir():
                    raise ValueError("Рабочий стол пользователя недоступен")
                target = desktop / (Path(filename).stem + "-" + job_id + ".zip")
                temporary = desktop / (".infiltrator-" + uuid.uuid4().hex + ".part")
                created = False
                try:
                    with temporary.open("xb") as outgoing:
                        created = True
                        while chunk := incoming.read(1024 * 1024):
                            outgoing.write(chunk)
                        outgoing.flush()
                        os.fsync(outgoing.fileno())
                    temporary.rename(target)
                finally:
                    if created:
                        temporary.unlink(missing_ok=True)
                return str(target)
            finally:
                win32security.RevertToSelf()
    finally:
        win32api.CloseHandle(token)


def deliver_zip(executor, payload):
    spec = payload["archive"]
    validate_spec(spec)
    if not spec["filename"].lower().endswith(".zip"):
        raise ValueError("Разрешена доставка только ZIP")
    directory = executor.base / "downloads"
    directory.mkdir(exist_ok=True)
    executor.no_links(directory)
    fd, name = tempfile.mkstemp(prefix="desktop-", suffix=".zip", dir=directory)
    path = Path(name)
    try:
        size = 0
        with os.fdopen(fd, "wb") as output:
            with executor.client.stream("GET", executor.server + "/v1/files/" + spec["sha256"]) as response:
                response.raise_for_status()
                for chunk in response.iter_bytes():
                    size += len(chunk)
                    if size > spec["size"]:
                        raise ValueError("Размер ZIP превышен")
                    if payload["expires"] < time.time():
                        raise ValueError("Задание просрочено")
                    output.write(chunk)
        if size != spec["size"] or checksum(path) != spec["sha256"] or not zipfile.is_zipfile(path):
            raise ValueError("Проверка ZIP не пройдена")
        if payload["expires"] < time.time():
            raise ValueError("Задание просрочено")
        target = copy_to_desktop(path, spec["filename"], payload["id"])
        return {"status": "ok", "path": target, "sha256": spec["sha256"]}
    finally:
        path.unlink(missing_ok=True)
