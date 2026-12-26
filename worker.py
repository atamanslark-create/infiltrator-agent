import json
import random
import socket
import time
import hashlib
import os
from concurrent.futures import ThreadPoolExecutor

import httpx

from infiltrator import __version__
from infiltrator.agent.executor import Executor
from infiltrator.agent.state import LocalState, atomic_json
from infiltrator.agent.telemetry import Telemetry
from infiltrator.security import verify


def run(root):
    config = json.loads((root / "config.json").read_text(encoding="utf-8"))
    state = LocalState(root)
    state.recover_jobs()
    telemetry = Telemetry(config["server"])
    headers = {"Authorization": "Bearer " + config["token"]}
    failures = 0
    last_sample = last_manifest = 0
    last_good_sample = 0
    next_sync = 0
    recent_failures = []
    execution = sample = manifest = None
    with (
        httpx.Client(headers=headers, timeout=httpx.Timeout(20, connect=5), follow_redirects=False) as client,
        ThreadPoolExecutor(max_workers=3) as pool,
    ):
        executor = Executor(root, state, client, config["server"])

        def load_manifest():
            response = client.get(config["server"] + "/v1/manifest")
            response.raise_for_status()
            payload = verify(response.json(), config["public_key"])
            if payload["agent_id"] != config["id"]:
                raise ValueError("Манифест другого устройства")
            if abs(time.time() - payload["issued"]) > 120:
                raise ValueError("Манифест устарел")
            return payload

        executor.manifest_loader = load_manifest

        def check_files():
            payload = load_manifest()
            executor.check_catalog(payload["files"], payload["revision"])

        def maintenance(envelope, payload):
            if not state.begin_job(payload["id"]):
                return
            try:
                if payload["expires"] < time.time():
                    raise ValueError("Задание просрочено")
                if payload["kind"] == "update":
                    release = payload["release"]
                    checksum = release["sha256"]
                    if len(checksum) != 64 or any(c not in "0123456789abcdef" for c in checksum):
                        raise ValueError("Некорректный хеш")
                    downloads = root / "downloads"
                    downloads.mkdir(exist_ok=True)
                    path = downloads / (checksum + ".zip")
                    temporary = path.with_suffix(".part")
                    size = 0
                    digest = hashlib.sha256()
                    try:
                        with temporary.open("wb") as stream:
                            with client.stream("GET", config["server"] + "/v1/files/" + checksum) as response:
                                response.raise_for_status()
                                for chunk in response.iter_bytes():
                                    size += len(chunk)
                                    if size > min(release["size"], 200 * 1024 * 1024):
                                        raise ValueError("Размер обновления превышен")
                                    digest.update(chunk)
                                    stream.write(chunk)
                            stream.flush()
                            os.fsync(stream.fileno())
                        if size != release["size"] or digest.hexdigest() != checksum:
                            raise ValueError("Проверка обновления не пройдена")
                        os.replace(temporary, path)
                    finally:
                        temporary.unlink(missing_ok=True)
                atomic_json(
                    root / "maintenance.json", {"id": payload["id"], "kind": payload["kind"], "envelope": envelope}
                )
            except Exception as exc:
                state.finish_job(payload["id"], {"status": "error", "error": type(exc).__name__})

        while True:
            now = time.monotonic()
            atomic_json(
                root / "heartbeat.json",
                {
                    "pid": os.getpid(),
                    "time": time.time(),
                    "version": __version__,
                    "telemetry_ok": bool(last_good_sample and now - last_good_sample < 90),
                },
            )
            if sample is None and now - last_sample >= 30:
                sample = pool.submit(telemetry.sample)
                last_sample = now
            if sample and sample.done():
                try:
                    state.event("telemetry", sample.result())
                    last_good_sample = now
                except Exception as exc:
                    state.event("telemetry.error", {"type": type(exc).__name__})
                sample = None
            if sample and now - last_sample > 60:
                os._exit(71)
            if manifest and manifest.done():
                try:
                    manifest.result()
                except Exception as exc:
                    executor.catalog_status = {
                        "ready": False,
                        "revision": "",
                        "checked": time.time(),
                        "detail": "Ошибка проверки каталога",
                    }
                    state.event("files.error", {"type": type(exc).__name__})
                manifest = None
            if execution and execution.done():
                execution.result()
                execution = None
            if now < next_sync:
                time.sleep(1)
                continue
            try:
                response = client.post(
                    config["server"] + "/v1/sync",
                    json={
                        "name": socket.gethostname(),
                        "version": __version__,
                        "events": state.events(),
                        "ready": execution is None and manifest is None and not (root / "maintenance.json").exists(),
                        "capabilities": ["catalog_sync", "desktop_zip", "shell", "diagnostics_v1"],
                        "catalog": executor.catalog_status,
                    },
                )
                response.raise_for_status()
                data = response.json()
                state.acknowledge(data["accepted"])
                recent_failures = [t for t in recent_failures if now - t < 300]
                versions = (
                    json.loads((root / "versions.json").read_text(encoding="utf-8"))
                    if (root / "versions.json").exists()
                    else {}
                )
                status = "updating" if versions.get("phase") == "trial" else "unstable" if recent_failures else "online"
                atomic_json(root / "public" / "status.json", {"state": status, "time": time.time()})
                failures = 0
                next_sync = now + max(5, min(60, data.get("interval", 15)))
                if data.get("job"):
                    payload = verify(data["job"], config["public_key"])
                    if payload["agent_id"] != config["id"] or payload["kind"] not in {
                        "execute",
                        "update",
                        "rollback",
                        "uninstall",
                        "catalog_sync",
                        "desktop_zip",
                        "shell",
                    }:
                        raise ValueError("Неверный получатель или тип задания")
                    if payload["kind"] in {"catalog_sync", "desktop_zip"}:
                        execution = pool.submit(executor.transfer, payload)
                    elif payload["kind"] == "shell":
                        execution = pool.submit(executor.shell, payload)
                    else:
                        execution = (
                            pool.submit(executor.execute, payload)
                            if payload["kind"] == "execute"
                            else pool.submit(maintenance, data["job"], payload)
                        )
                elif manifest is None and execution is None and now - last_manifest >= 30:
                    manifest = pool.submit(check_files)
                    last_manifest = now
            except Exception as exc:
                failures += 1
                recent_failures.append(now)
                delay = min(60, 5 * 2 ** min(failures - 1, 4))
                next_sync = now + delay + random.uniform(0, delay * 0.1)
                atomic_json(root / "public" / "status.json", {"state": "offline", "time": time.time()})
                if failures == 1 or failures % 20 == 0:
                    state.event("connection.failed", {"type": type(exc).__name__, "attempt": failures})
