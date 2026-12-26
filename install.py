import ctypes
import json
import os
import shutil
import socket
import subprocess
import sys
import uuid
from pathlib import Path
from urllib.parse import urlparse

import httpx

from infiltrator import __version__
from infiltrator.agent.state import ROOT, LocalState, atomic_json


def command(*args):
    result = subprocess.run(args, capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode:
        raise RuntimeError(f"Ошибка {args[0]}: код {result.returncode}")


def protect(path, readable=False):
    import win32security

    descriptor = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" + ("(A;OICI;GRGX;;;BU)" if readable else ""),
        win32security.SDDL_REVISION_1,
    )
    win32security.SetNamedSecurityInfo(
        str(path),
        win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        None,
        None,
        descriptor.GetSecurityDescriptorDacl(),
        None,
    )


def install(server, code):
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise PermissionError("Установка требует прав администратора Windows")
    if not getattr(sys, "frozen", False):
        raise ValueError("Установка службы выполняется из собранного EXE")
    parsed = urlparse(server)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        raise ValueError("Требуется адрес HTTPS без пути и учётных данных")
    service_query = subprocess.run(
        ["sc.exe", "query", "InfiltratorAgent"], capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW
    )
    if service_query.returncode == 0:
        raise ValueError("Служба уже установлена. Обновления выполняются через сервер")
    ROOT.mkdir(parents=True, exist_ok=True)
    if ROOT.is_symlink() or ROOT.is_junction():
        raise ValueError("Каталог агента не должен быть ссылкой")
    protect(ROOT)
    for existing in ROOT.rglob("*"):
        if existing.is_symlink() or existing.is_junction():
            raise ValueError("Ссылки внутри каталога агента запрещены")
        protect(existing)
    public = ROOT / "public"
    public.mkdir(exist_ok=True)
    protect(public, readable=True)
    (ROOT / "SYSTEM").mkdir(exist_ok=True)
    source = Path(sys.executable).parent
    controller = ROOT / "controller"
    version = ROOT / "versions" / __version__
    shutil.copytree(source, controller, dirs_exist_ok=True)
    shutil.copytree(source, version, dirs_exist_ok=True)
    tray = public / "app"
    shutil.copytree(source, tray, dirs_exist_ok=True)
    protect(ROOT)
    if (ROOT / "config.json").exists():
        config = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
        if config["server"] != server.rstrip("/"):
            raise ValueError("Незавершённая установка относится к другому серверу")
    else:
        with httpx.Client(timeout=20) as client:
            response = client.post(
                server.rstrip("/") + "/v1/register",
                json={"code": code, "name": socket.gethostname(), "install_id": str(uuid.uuid4())},
            )
            response.raise_for_status()
            config = {**response.json(), "server": server.rstrip("/")}
        atomic_json(ROOT / "config.json", config)
    atomic_json(ROOT / "versions.json", {"current": __version__, "phase": "stable", "blocked": []})
    executable = controller / "infiltrator-agent.exe"
    command(
        "sc.exe",
        "create",
        "InfiltratorAgent",
        "binPath=",
        f'"{executable}" service',
        "start=",
        "auto",
        "obj=",
        "LocalSystem",
        "DisplayName=",
        "Infiltrator Agent",
    )
    command(
        "sc.exe",
        "failure",
        "InfiltratorAgent",
        "reset=",
        "86400",
        "actions=",
        "restart/5000/restart/15000/restart/60000",
    )
    command("sc.exe", "failureflag", "InfiltratorAgent", "1")
    import winreg

    with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run") as key:
        winreg.SetValueEx(key, "InfiltratorAgentTray", 0, winreg.REG_SZ, f'"{tray / "infiltrator-agent.exe"}" tray')
    LocalState(ROOT).event("agent.installed", {"version": __version__, "system_directory": str(ROOT / "SYSTEM")})
    command("sc.exe", "start", "InfiltratorAgent")


def schedule_uninstall(root):
    if root.resolve() != ROOT.resolve():
        raise ValueError("Неверный каталог удаления")
    controller = root / "controller" / "infiltrator-agent.exe"
    command(
        "schtasks.exe",
        "/Create",
        "/TN",
        "InfiltratorAgentUninstall",
        "/TR",
        f'"{controller}" uninstall-local',
        "/SC",
        "ONCE",
        "/ST",
        "23:59",
        "/RU",
        "SYSTEM",
        "/RL",
        "HIGHEST",
        "/F",
    )
    command("schtasks.exe", "/Run", "/TN", "InfiltratorAgentUninstall")


def uninstall_local():
    import time
    import winreg

    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise PermissionError("Требуются права администратора")
    subprocess.run(
        ["sc.exe", "stop", "InfiltratorAgent"], capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW
    )
    time.sleep(10)
    command("sc.exe", "delete", "InfiltratorAgent")
    with winreg.OpenKey(
        winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_SET_VALUE
    ) as key:
        try:
            winreg.DeleteValue(key, "InfiltratorAgentTray")
        except FileNotFoundError:
            pass
    command("schtasks.exe", "/Delete", "/TN", "InfiltratorAgentUninstall", "/F")
    import psutil

    for process in psutil.process_iter(["pid", "exe"]):
        try:
            if (
                process.pid != os.getpid()
                and process.info["exe"]
                and Path(process.info["exe"]).resolve().is_relative_to(ROOT.resolve())
            ):
                process.terminate()
        except (psutil.Error, OSError):
            continue
    script = ROOT / "remove.ps1"
    script.write_text(
        "Start-Sleep -Seconds 8\n$target = 'C:\\ProgramData\\InfiltratorAgent'\n$resolved = [IO.Path]::GetFullPath($target)\nif ($resolved -eq 'C:\\ProgramData\\InfiltratorAgent') { Remove-Item -LiteralPath $resolved -Recurse -Force }\n",
        encoding="utf-8",
    )
    if str(ROOT.resolve()).lower() != r"c:\programdata\infiltratoragent":
        raise ValueError("Автоудаление нестандартного каталога требует ручного обслуживания")
    subprocess.Popen(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-File", str(script)],
        creationflags=subprocess.CREATE_NO_WINDOW | subprocess.DETACHED_PROCESS,
    )
