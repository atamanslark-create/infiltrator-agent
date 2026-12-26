import json
import os
import subprocess
import sys
import time

import win32event
import win32service
import win32serviceutil

from infiltrator.agent.state import ROOT, LocalState
from infiltrator.agent.updater import Updater


class AgentService(win32serviceutil.ServiceFramework):
    _svc_name_ = "InfiltratorAgent"
    _svc_display_name_ = "Infiltrator Agent"
    _svc_description_ = "Телеметрия и выполнение разрешённых заданий администратора"

    def __init__(self, args):
        super().__init__(args)
        self.stop_event = win32event.CreateEvent(None, 0, 0, None)

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self.stop_event)

    def SvcDoRun(self):
        state = LocalState(ROOT)
        updater = Updater(ROOT, state)
        failures = 0
        process = None
        try:
            while win32event.WaitForSingleObject(self.stop_event, 1000) != win32event.WAIT_OBJECT_0:
                if process is None:
                    updater.recover()
                    executable = updater.executable()
                    command = (
                        [str(executable), "worker"]
                        if executable
                        else [sys.executable, "-m", "infiltrator.agent.main", "worker"]
                    )
                    try:
                        process = subprocess.Popen(command, creationflags=subprocess.CREATE_NO_WINDOW)
                    except OSError:
                        updater.rollback_trial()
                        state.event("worker.start_failed", {})
                        if win32event.WaitForSingleObject(self.stop_event, 15000) == win32event.WAIT_OBJECT_0:
                            break
                        continue
                    started = time.time()
                    state.event("worker.started", {"pid": process.pid})
                healthy = False
                try:
                    heartbeat = json.loads((ROOT / "heartbeat.json").read_text(encoding="utf-8"))
                    healthy = (
                        heartbeat["pid"] == process.pid
                        and time.time() - heartbeat["time"] < 90
                        and heartbeat.get("telemetry_ok", False)
                        and heartbeat.get("version") == updater.read().get("current")
                    )
                except (OSError, ValueError, KeyError):
                    pass
                if process.poll() is not None or (time.time() - started > 90 and not healthy):
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=10)
                    state.event("worker.restarted", {"exit_code": process.returncode})
                    updater.rollback_trial()
                    process = None
                    failures += 1
                    if (
                        win32event.WaitForSingleObject(self.stop_event, min(60, failures * 5) * 1000)
                        == win32event.WAIT_OBJECT_0
                    ):
                        break
                    continue
                if healthy and time.time() - started > 180:
                    updater.commit()
                    failures = 0
                request = ROOT / "maintenance.json"
                if request.exists():
                    data = json.loads(request.read_text(encoding="utf-8"))
                    if data["kind"] in {"update", "rollback"}:
                        process.kill()
                        process.wait(timeout=10)
                        process = None
                        try:
                            updater.activate(data)
                        except Exception as exc:
                            state.finish_job(data["id"], {"status": "error", "error": type(exc).__name__})
                            updater.recover()
                        finally:
                            request.unlink(missing_ok=True)
                    elif data["kind"] == "uninstall":
                        from infiltrator.agent.install import schedule_uninstall
                        from infiltrator.security import verify

                        config = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
                        payload = verify(data["envelope"], config["public_key"])
                        if (
                            payload["id"] != data["id"]
                            or payload["agent_id"] != config["id"]
                            or payload["kind"] != "uninstall"
                            or payload["expires"] < time.time()
                        ):
                            raise ValueError("Недействительное подтверждение удаления")
                        state.finish_job(data["id"], {"status": "accepted", "detail": "Удаление службы запланировано"})
                        import httpx

                        with httpx.Client(timeout=10) as client:
                            try:
                                events = state.events()
                                response = client.post(
                                    config["server"] + "/v1/sync",
                                    headers={"Authorization": "Bearer " + config["token"]},
                                    json={
                                        "name": __import__("socket").gethostname(),
                                        "version": "uninstalling",
                                        "events": events,
                                        "ready": False,
                                    },
                                )
                                response.raise_for_status()
                                state.acknowledge(response.json()["accepted"])
                            except httpx.HTTPError:
                                state.event("uninstall.report_failed", {})
                        request.unlink(missing_ok=True)
                        schedule_uninstall(ROOT)
                        break
        finally:
            if process and process.poll() is None:
                process.kill()
                process.wait(timeout=10)


def dispatch():
    import servicemanager

    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(AgentService)
    servicemanager.StartServiceCtrlDispatcher()
