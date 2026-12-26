import hashlib
import io
import json
import tempfile
import time
import unittest
import uuid
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from infiltrator.agent.state import LocalState, atomic_json
from infiltrator.agent.updater import Updater, unpack_release
from infiltrator.security import sign, verify
from infiltrator.server.api import create_api
from infiltrator.server.service import Service


class SystemTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.service = Service(self.root / "server", [100])
        self.client = TestClient(create_api(self.service))
        self.group = self.service.store.execute("INSERT INTO groups(name) VALUES('Sales')")
        self.service.set_admin(100, 100, "987654", "super")
        self.service.set_admin(100, 200, "123456")
        code = self.service.pair_code(100, self.group)
        self.registration = self.client.post(
            "/v1/register", json={"code": code, "name": "PC-01", "install_id": str(uuid.uuid4())}
        ).json()
        self.agent_id = self.registration["id"]
        self.headers = {"Authorization": "Bearer " + self.registration["token"]}
        self.action = self.service.upload(100, "example.bat", b"exit /b 0\r\n")
        self.service.store.execute("UPDATE actions SET enabled=1 WHERE id=?", (self.action,))
        self.service.store.execute("INSERT INTO policies VALUES('group',?,?,1)", (str(self.group), self.action))
        self.report_ready()

    def report_ready(self):
        from infiltrator.catalog import revision

        return self.client.post(
            "/v1/sync",
            headers=self.headers,
            json={
                "name": "PC-01",
                "version": "0.2.0",
                "events": [],
                "capabilities": ["catalog_sync", "desktop_zip"],
                "catalog": {
                    "ready": True,
                    "checked": time.time(),
                    "revision": revision(self.service.catalog_files(self.agent())),
                },
            },
        )

    def tearDown(self):
        self.client.close()
        self.temp.cleanup()

    def grant(self):
        for permission in ("view", "run:" + self.action):
            self.service.store.execute("INSERT INTO grants VALUES(200,'group',?,?)", (str(self.group), permission))

    def agent(self):
        return self.service.store.one("SELECT * FROM agents WHERE id=?", (self.agent_id,))

    def test_pairing_is_single_use(self):
        code = self.service.pair_code(100, None)
        payload = {"code": code, "name": "PC", "install_id": str(uuid.uuid4())}
        self.assertEqual(self.client.post("/v1/register", json=payload).status_code, 200)
        payload["install_id"] = str(uuid.uuid4())
        self.assertEqual(self.client.post("/v1/register", json=payload).status_code, 403)

    def test_catalog_not_ready_blocks_execution(self):
        self.service.store.execute("DELETE FROM catalog_status")
        with self.assertRaises(ValueError):
            self.service.enqueue(100, self.agent_id, self.action, "987654", 1)

    def test_catalog_change_cancels_queued_execution(self):
        job = self.service.enqueue(100, self.agent_id, self.action, "987654", 1)
        second = self.service.upload(100, "second.ps1", b"Write-Output 'ok'")
        self.service.store.execute("UPDATE actions SET enabled=1 WHERE id=?", (second,))
        self.service.store.execute("INSERT INTO policies VALUES('agent',?,?,1)", (self.agent_id, second))
        self.assertFalse(self.service.catalog_ready(self.agent()))
        self.assertIsNone(self.service.claim(self.agent()))
        self.assertEqual(self.service.store.one("SELECT state FROM jobs WHERE id=?", (job,))["state"], "cancelled")

    def test_old_agent_cannot_auto_download_manifest(self):
        self.service.store.set_setting("capabilities:" + self.agent_id, [])
        self.assertEqual(self.client.get("/v1/manifest", headers=self.headers).status_code, 409)
        with self.assertRaises(ValueError):
            self.service.queue_catalog(100, self.agent_id)

    def test_catalog_sync_respects_permissions_and_blocks_run(self):
        with self.assertRaises(PermissionError):
            self.service.queue_catalog(200, self.agent_id)
        self.grant()
        job = self.service.queue_catalog(200, self.agent_id)
        self.report_ready()
        self.assertFalse(self.service.catalog_ready(self.agent()))
        payload = verify(self.service.claim(self.agent()), self.registration["public_key"])
        self.assertEqual(payload["id"], job)
        self.assertEqual(payload["kind"], "catalog_sync")

    def test_stale_readiness_is_rejected(self):
        self.service.store.execute("UPDATE catalog_status SET checked=?", (time.time() - 91,))
        self.assertFalse(self.service.catalog_ready(self.agent()))

    def test_zip_delivery_authorized_only_for_target_job(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("report.txt", "report")
        with self.assertRaises(PermissionError):
            self.service.send_zip(200, self.agent_id, "report.zip", buffer.getvalue())
        job = self.service.send_zip(100, self.agent_id, "report.zip", buffer.getvalue())
        checksum = hashlib.sha256(buffer.getvalue()).hexdigest()
        self.assertEqual(self.client.get("/v1/files/" + checksum, headers=self.headers).status_code, 403)
        payload = verify(self.service.claim(self.agent()), self.registration["public_key"])
        self.assertEqual(payload["id"], job)
        self.assertEqual(payload["kind"], "desktop_zip")
        self.assertEqual(self.client.get("/v1/files/" + checksum, headers=self.headers).content, buffer.getvalue())
        self.service.store.execute("UPDATE jobs SET state='finished' WHERE id=?", (job,))
        self.assertEqual(self.client.get("/v1/files/" + checksum, headers=self.headers).status_code, 403)

    def test_zip_invalid_filename_or_content_rejected(self):
        for filename in ("../bad.zip", "CON.zip", "test.zip"):
            with self.assertRaises(ValueError):
                self.service.send_zip(100, self.agent_id, filename, b"not zip")

    def test_manual_sync_end_to_end(self):
        from infiltrator.agent.executor import Executor
        from unittest.mock import patch

        root = self.root / "worker"
        state = LocalState(root)
        self.client.headers.update(self.headers)
        executor = Executor(root, state, self.client, "http://testserver")
        self.service.queue_catalog(100, self.agent_id)
        envelope = self.service.claim(self.agent())
        executor.transfer(verify(envelope, self.registration["public_key"]))
        self.assertTrue(executor.catalog_status["ready"])
        result = self.client.post(
            "/v1/sync",
            json={
                "name": "PC-01",
                "version": "0.2.0",
                "events": state.events(),
                "catalog": executor.catalog_status,
                "capabilities": ["catalog_sync", "desktop_zip"],
            },
        )
        self.assertEqual(result.status_code, 200)
        self.assertTrue(self.service.catalog_ready(self.agent()))
        self.service.enqueue(100, self.agent_id, self.action, "987654", 1)
        payload = verify(self.service.claim(self.agent()), self.registration["public_key"])
        with patch("infiltrator.agent.executor.run_windows", return_value={"status": "ok", "exit_code": 0}) as run:
            executor.execute(payload)
            run.assert_called_once()

    def test_transfer_cancelled_after_agent_downgrade(self):
        job = self.service.queue_catalog(100, self.agent_id)
        self.service.store.set_setting("capabilities:" + self.agent_id, [])
        self.assertIsNone(self.service.claim(self.agent()))
        self.assertEqual(self.service.store.one("SELECT state FROM jobs WHERE id=?", (job,))["state"], "cancelled")

    def test_catalog_watch_handles_revoked_view_permission(self):
        import asyncio
        from unittest.mock import AsyncMock
        from infiltrator.server.bot import Bot

        async def exercise():
            self.grant()
            bot = Bot(self.service, "test-token")
            bot.panel = AsyncMock()
            try:
                job = self.service.queue_catalog(200, self.agent_id)
                bot.catalog_watches[200] = (self.agent_id, job, time.time() + 60)
                self.service.store.execute("UPDATE jobs SET state='finished' WHERE id=?", (job,))
                self.service.store.execute("DELETE FROM grants WHERE admin_id=200")
                await bot.refresh_catalog_watches()
                self.assertNotIn(200, bot.catalog_watches)
                bot.panel.assert_not_called()
            finally:
                await bot.client.aclose()

        asyncio.run(exercise())

    def test_owner_cannot_be_disabled_or_demoted(self):
        with self.assertRaises(PermissionError):
            self.service.set_admin(100, 100, role="admin")
        with self.assertRaises(PermissionError):
            self.service.set_admin(100, 100, role="super", enabled=False)

    def test_denied_by_default_and_direct_agent_deny(self):
        with self.assertRaises(PermissionError):
            self.service.enqueue(200, self.agent_id, self.action, "123456", 1)
        self.grant()
        self.service.store.execute("INSERT INTO policies VALUES('agent',?,?,0)", (self.agent_id, self.action))
        with self.assertRaises(PermissionError):
            self.service.enqueue(200, self.agent_id, self.action, "123456", 1)

    def test_pin_lockout(self):
        for _ in range(5):
            self.assertFalse(self.service.check_pin(200, "000000"))
        self.assertFalse(self.service.check_pin(200, "123456"))
        self.service.set_admin(100, 200, "654321")
        self.assertTrue(self.service.check_pin(200, "654321"))
        self.assertNotIn("654321", self.service.store.one("SELECT pin FROM admins WHERE id=200")["pin"])

    def test_revoke_before_dispatch_cancels_job(self):
        self.grant()
        job = self.service.enqueue(200, self.agent_id, self.action, "123456", 1)
        self.service.store.execute("DELETE FROM grants WHERE admin_id=200")
        self.assertIsNone(self.service.claim(self.agent()))
        self.assertEqual(self.service.store.one("SELECT state FROM jobs WHERE id=?", (job,))["state"], "cancelled")

    def test_dispatch_once_and_verify_signature(self):
        job = self.service.enqueue(100, self.agent_id, self.action, "987654", 1)
        envelope = self.service.claim(self.agent())
        self.assertEqual(verify(envelope, self.registration["public_key"])["id"], job)
        self.assertIsNone(self.service.claim(self.agent()))
        envelope["payload"]["timeout"] = 9999
        with self.assertRaises(Exception):
            verify(envelope, self.registration["public_key"])

    def test_expired_command_not_dispatched(self):
        job = self.service.enqueue(100, self.agent_id, self.action, "987654", 1)
        self.service.store.execute("UPDATE jobs SET expires=0 WHERE id=?", (job,))
        self.assertIsNone(self.service.claim(self.agent()))

    def test_changed_version_invalidates_confirmation(self):
        self.service.upload(100, "example.bat", b"exit /b 1\r\n", self.action)
        self.service.store.execute("UPDATE actions SET enabled=1 WHERE id=?", (self.action,))
        with self.assertRaises(ValueError):
            self.service.enqueue(100, self.agent_id, self.action, "987654", 1)

    def test_telemetry_deduplicates_and_auth_required(self):
        body = {
            "name": "PC",
            "version": "0.1.0",
            "events": [{"id": "event1", "kind": "telemetry", "ts": time.time(), "payload": {"cpu_percent": 15}}],
        }
        self.assertEqual(self.client.post("/v1/sync", json=body).status_code, 401)
        for _ in range(2):
            self.assertEqual(self.client.post("/v1/sync", json=body, headers=self.headers).status_code, 200)
        self.assertEqual(self.service.store.one("SELECT COUNT(*) AS n FROM telemetry")["n"], 1)
        self.service.store.execute("UPDATE agents SET enabled=0 WHERE id=?", (self.agent_id,))
        self.assertEqual(self.client.post("/v1/sync", json=body, headers=self.headers).status_code, 401)

    def test_file_manifest_and_download_permissions(self):
        manifest = self.client.get("/v1/manifest", headers=self.headers)
        payload = verify(manifest.json(), self.registration["public_key"])
        checksum = payload["files"][0]["sha256"]
        self.assertEqual(self.client.get("/v1/files/" + checksum, headers=self.headers).status_code, 200)
        self.service.store.execute("UPDATE actions SET enabled=0 WHERE id=?", (self.action,))
        self.assertEqual(self.client.get("/v1/files/" + checksum, headers=self.headers).status_code, 403)

    def test_archive_path_traversal_rejected(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("../escape.exe", b"x")
        buffer.seek(0)
        with self.assertRaises(ValueError):
            unpack_release(buffer, self.root / "extract", "infiltrator-agent.exe")
        self.assertFalse((self.root / "escape.exe").exists())

    def test_update_trial_rolls_back_without_executing_binary(self):
        root = self.root / "agent"
        root.mkdir()
        (root / "public").mkdir()
        (root / "downloads").mkdir()
        (root / "versions" / "0.1.0").mkdir(parents=True)
        atomic_json(root / "config.json", self.registration)
        atomic_json(root / "versions.json", {"current": "0.1.0", "phase": "stable"})
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("infiltrator-agent.exe", b"test artifact, never executed")
        content = buffer.getvalue()
        checksum = hashlib.sha256(content).hexdigest()
        (root / "downloads" / (checksum + ".zip")).write_bytes(content)
        payload = {
            "id": "update1",
            "agent_id": self.agent_id,
            "kind": "update",
            "expires": time.time() + 300,
            "release": {"version": "0.2.0", "sha256": checksum, "size": len(content)},
        }
        state = LocalState(root)
        state.begin_job("update1")
        updater = Updater(root, state)
        updater.activate({"id": "update1", "kind": "update", "envelope": sign(payload, self.service.key)})
        self.assertEqual(updater.read()["phase"], "trial")
        updater.rollback_trial()
        self.assertEqual(updater.read()["current"], "0.1.0")
        self.assertIn("0.2.0", updater.read()["blocked"])
        self.assertEqual(state.events()[-1]["payload"]["status"], "rolled_back")

    def test_local_job_is_not_repeated_after_restart(self):
        state = LocalState(self.root / "local")
        self.assertTrue(state.begin_job("one"))
        state.recover_jobs()
        self.assertFalse(state.begin_job("one"))
        self.assertEqual(state.events()[0]["payload"]["status"], "interrupted")

    def test_rollout_waits_for_canary_and_stops_on_failure(self):
        self.service.store.execute("INSERT INTO releases VALUES('0.2.0',?,10,?)", ("a" * 64, time.time()))
        code = self.service.pair_code(100, self.group)
        second = self.service.register(code, "PC-02", str(uuid.uuid4()))
        rollout = self.service.rollout(100, [self.agent_id, second["id"]], "0.2.0", "987654")
        self.service.tick_rollouts()
        jobs = self.service.store.rows("SELECT * FROM jobs")
        self.assertEqual(len(jobs), 1)
        self.service.tick_rollouts()
        self.assertEqual(len(self.service.store.rows("SELECT * FROM jobs")), 1)
        self.service.store.execute(
            "UPDATE jobs SET state='finished',result=? WHERE id=?", ('{"status":"rolled_back"}', jobs[0]["id"])
        )
        self.service.tick_rollouts()
        self.assertEqual(self.service.store.one("SELECT state FROM rollouts WHERE id=?", (rollout,))["state"], "paused")
        self.assertEqual(len(self.service.store.rows("SELECT * FROM jobs")), 1)

    def test_bot_navigation_and_button_permissions(self):
        import asyncio
        from unittest.mock import AsyncMock
        from infiltrator.server.bot import Bot

        async def exercise():
            bot = Bot(self.service, "test-token")
            bot.panel = AsyncMock()
            try:
                for route in (
                    "home",
                    "agents:0",
                    "pc:" + self.agent_id,
                    "deactivate:" + self.agent_id,
                    "runlist:" + self.agent_id,
                    "desktopzip:" + self.agent_id,
                    "groups",
                    "group:" + str(self.group),
                    "admins",
                    "admin:200",
                    "grant:200",
                    "grantscope:200:group:" + str(self.group),
                    "actions",
                    "action:" + self.action,
                    "features",
                    "rollouts",
                    "jobs:" + self.agent_id,
                ):
                    await bot.callback(100, route)
                await bot.callback(100, f"granttoggle:200:group:{self.group}:view")
                self.assertTrue(self.service.access.allowed(200, self.agent(), "view"))
                await bot.callback(100, f"granttoggle:200:group:{self.group}:view")
                self.assertFalse(self.service.access.allowed(200, self.agent(), "view"))
                with self.assertRaises(PermissionError):
                    await bot.callback(200, "admins")
            finally:
                await bot.client.aclose()

        asyncio.run(exercise())


if __name__ == "__main__":
    unittest.main()
