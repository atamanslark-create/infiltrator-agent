import asyncio
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from infiltrator.agent.telemetry import Telemetry
from infiltrator.server.api import create_api
from infiltrator.server.bot import Bot
from infiltrator.server.service import Service


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.service = Service(self.root / "server", [100])
        self.client = TestClient(create_api(self.service))
        self.group = self.service.store.execute("INSERT INTO groups(name) VALUES('Sales')")
        self.service.set_admin(100, 100, "987654", "super")
        self.service.set_admin(100, 200, "123456")
        code = self.service.pair_code(100, self.group)
        registration = self.client.post(
            "/v1/register", json={"code": code, "name": "PC-UI", "install_id": str(uuid.uuid4())}
        ).json()
        self.agent_id = registration["id"]
        self.action = self.service.upload(100, "example.bat", b"exit /b 0\r\n")
        self.latest = {
            "cpu_percent": 25,
            "cpu_logical": 16,
            "ram_percent": 45,
            "ram_used_mb": 8000,
            "ram_total_mb": 16000,
            "process_count": 200,
            "uptime_seconds": 90061,
            "os": "Windows-Test",
            "connections": {"available": True, "total": 120, "established": 25, "listening": 15, "time_wait": 8},
            "network": {
                "server": {"reachable": True, "latency_ms": 10, "failed_probes_percent": 0, "icmp": {"latency_ms": 9}},
                "internet": {"reachable": True, "latency_ms": 20, "icmp": {"packet_loss_percent": 0}},
                "wifi": {"signal": ["80%"]},
            },
            "interfaces": [{"name": "Ethernet", "up": True, "ipv4": ["192.0.2.10"], "speed_mbps": 1000}],
            "disks": [{"mount": "C:\\", "used_percent": 50, "free_gb": 200}],
            "sample_time": time.time(),
        }
        self.service.store.execute(
            "UPDATE agents SET latest=?,seen=? WHERE id=?", (__import__("json").dumps(self.latest), time.time(), self.agent_id)
        )

    def tearDown(self):
        self.client.close()
        self.temp.cleanup()

    def agent(self):
        return self.service.store.one("SELECT * FROM agents WHERE id=?", (self.agent_id,))

    def test_telemetry_includes_connections_and_processes(self):
        telemetry = Telemetry("https://example.test")
        with (
            patch("infiltrator.agent.telemetry.probe", return_value={"reachable": True}),
            patch("infiltrator.agent.telemetry.icmp_probe", return_value={"available": True}),
            patch("infiltrator.agent.telemetry.wifi", return_value=None),
            patch("infiltrator.agent.telemetry.collect_diagnostics", return_value={"storage": {"items": []}}),
            patch.object(telemetry, "connection_counts", return_value={"available": True, "total": 10}),
        ):
            sample = telemetry.sample()
        self.assertEqual(sample["connections"]["total"], 10)
        self.assertGreater(sample["process_count"], 0)
        self.assertIn("ram_used_mb", sample)

    def test_dashboard_routes_and_network_details(self):
        async def exercise():
            bot = Bot(self.service, "test-token")
            bot.panel = AsyncMock()
            try:
                for route in (
                    "pc:" + self.agent_id,
                    "pcnet:" + self.agent_id,
                    "pcerrors:" + self.agent_id,
                    "pcdiag:" + self.agent_id,
                    "remote:" + self.agent_id,
                    "cypish:" + self.agent_id,
                    "remoteactions:" + self.agent_id,
                    f"agentaction:{self.agent_id}:{self.action}",
                    f"agentgrant:{self.agent_id}:{self.action}",
                ):
                    await bot.callback(100, route)
                text = bot.panel.call_args.args[1]
                self.assertIn("ВЫДАЧА ПРАВ", text)
                await bot.callback(100, "pcnet:" + self.agent_id)
                network_text = bot.panel.call_args.args[1]
                self.assertIn("Всего: <code>120</code>", network_text)
                self.assertIn("активные: <code>25</code>", network_text)
                self.assertIn("ICMP", network_text)
            finally:
                await bot.client.aclose()

        asyncio.run(exercise())

    def test_authorize_and_admin_grant_are_convenient_and_reversible(self):
        async def exercise():
            bot = Bot(self.service, "test-token")
            bot.panel = AsyncMock()
            try:
                await bot.callback(100, f"agentauthorize:{self.agent_id}:{self.action}")
                self.assertTrue(self.service.access.can_run(200, self.agent(), {"enabled": 0}) is False)
                action = self.service.store.one("SELECT * FROM actions WHERE id=?", (self.action,))
                self.assertEqual(action["enabled"], 1)
                self.assertTrue(self.service.access.action_enabled(self.agent(), action))
                await bot.callback(100, f"agentgrantset:{self.agent_id}:{self.action}:200")
                self.assertTrue(self.service.access.can_run(200, self.agent(), action))
                await bot.callback(100, f"agentgrantset:{self.agent_id}:{self.action}:200")
                self.assertFalse(self.service.access.can_run(200, self.agent(), action))
            finally:
                await bot.client.aclose()

        asyncio.run(exercise())

    def test_agent_policy_cycles_allow_deny_inherit(self):
        self.service.store.execute("UPDATE actions SET enabled=1 WHERE id=?", (self.action,))
        self.service.store.execute("INSERT INTO policies VALUES('group',?,?,1)", (str(self.group), self.action))
        action = self.service.store.one("SELECT * FROM actions WHERE id=?", (self.action,))

        async def exercise():
            bot = Bot(self.service, "test-token")
            bot.panel = AsyncMock()
            try:
                for expected in (True, False, True):
                    await bot.callback(100, f"agentpolicy:{self.agent_id}:{self.action}")
                    self.assertEqual(self.service.access.action_enabled(self.agent(), action), expected)
            finally:
                await bot.client.aclose()

        asyncio.run(exercise())

    @unittest.skipUnless(__import__("os").name == "nt", "Windows-only process capture")
    def test_cmd_capture_returns_stdout_and_stderr(self):
        import os
        from infiltrator.agent.executor import run_windows

        result = run_windows(
            [os.environ.get("COMSPEC", "cmd.exe"), "/d", "/s", "/c", "echo shell-ok & echo shell-error 1>&2"],
            self.root,
            10,
            capture=True,
        )
        self.assertEqual(result["status"], "ok")
        self.assertIn("shell-ok", result["stdout"])
        self.assertIn("shell-error", result["stderr"])

    def test_extended_diagnostics_card(self):
        self.latest["cpu_per_core"] = [10, 80, 20, 30]
        self.latest["disk_io"] = {"read_mb_s": 1.5, "write_mb_s": 2.5}
        self.latest["diagnostics"] = {
            "storage": {"available": True, "items": [{
                "model": "NVMe Test", "bus": "NVMe", "health": "Healthy", "size_gb": 512,
                "temperature_c": 42, "wear_percent": 3, "read_errors": 0, "write_errors": 1,
            }]},
            "battery": {"available": True, "percent": 80, "plugged": False, "seconds_left": 7200},
            "temperatures": {"available": True, "items": [{"sensor": "CPU", "temperature_c": 55}]},
            "network_errors": {"available": True, "items": [{
                "name": "Wi-Fi", "errors_in": 1, "errors_out": 2, "drops_in": 3, "drops_out": 4,
            }]},
            "os_errors": {"available": True, "items": [{"ProviderName": "Disk", "Id": 7, "message": "bad block"}]},
        }
        agent = self.agent()
        bot = Bot(self.service, "test-token")
        text = bot.diagnostics_card(agent, self.latest)
        for expected in ("NVMe Test", "42 °C", "Батарея: 80%", "Wi-Fi", "Disk", "bad block", "2.5 МБ/с"):
            self.assertIn(expected, text)
        asyncio.run(bot.client.aclose())

    def test_shell_requires_capability_pin_and_superadmin(self):
        from infiltrator.security import verify

        with self.assertRaises(ValueError):
            self.service.queue_shell(100, self.agent_id, "cmd", "whoami", "987654")
        self.service.store.set_setting("capabilities:" + self.agent_id, ["shell"])
        with self.assertRaises(PermissionError):
            self.service.queue_shell(200, self.agent_id, "cmd", "whoami", "123456")
        with self.assertRaises(PermissionError):
            self.service.queue_shell(100, self.agent_id, "cmd", "whoami", "000000")
        job = self.service.queue_shell(100, self.agent_id, "powershell", "$PSVersionTable", "987654")
        envelope = self.service.claim(self.agent())
        payload = verify(envelope, self.service.public_key)
        self.assertEqual(payload["id"], job)
        self.assertEqual(payload["kind"], "shell")
        self.assertEqual(payload["shell"], "powershell")
        self.assertEqual(payload["code"], "$PSVersionTable")

    def test_home_counts_online_agents_within_user_permissions(self):
        async def exercise():
            bot = Bot(self.service, "test-token")
            bot.panel = AsyncMock()
            try:
                await bot.home(100)
                text = bot.panel.call_args.args[1]
                self.assertIn("ПК онлайн: <b>1</b>", text)
                self.assertIn("Всего агентов: <b>1</b>", text)
                self.assertNotIn("Сначала мониторинг", text)
                self.assertNotIn("При переходе прежнее меню", text)

                await bot.home(200)
                restricted_text = bot.panel.call_args.args[1]
                self.assertIn("ПК онлайн: <b>0</b>", restricted_text)
                self.assertIn("Всего агентов: <b>0</b>", restricted_text)
            finally:
                await bot.client.aclose()

        asyncio.run(exercise())

    def test_pc_tabs_keep_one_order_in_all_sections(self):
        async def exercise():
            bot = Bot(self.service, "test-token")
            bot.panel = AsyncMock()
            try:
                orders = []
                for section in ("pc", "pcnet", "pcerrors"):
                    await bot.callback(100, f"{section}:{self.agent_id}")
                    rows = bot.panel.call_args.args[2]
                    orders.append([value for _, value in rows[0]])
                    self.assertIn(f"jobs:{self.agent_id}", [value for _, value in rows[1]])
                    self.assertIn(f"remote:{self.agent_id}", [value for _, value in rows[1]])
                self.assertEqual(orders[0], orders[1])
                self.assertEqual(orders[1], orders[2])
                self.assertEqual(
                    orders[0],
                    [f"pc:{self.agent_id}", f"pcnet:{self.agent_id}", f"pcerrors:{self.agent_id}"],
                )
            finally:
                await bot.client.aclose()

        asyncio.run(exercise())

    def test_upload_accepts_plus_in_filename(self):
        action_id = self.service.upload(100, "stop+delete.bat", b"exit /b 0\r\n")
        action = self.service.store.one("SELECT * FROM actions WHERE id=?", (action_id,))
        self.assertEqual(action["name"], "stop+delete.bat")

    def test_cypish_buttons_use_filename_and_hash_state(self):
        self.service.store.execute("UPDATE actions SET enabled=1,filename='stop+delete.bat' WHERE id=?", (self.action,))
        self.service.store.execute("INSERT INTO policies VALUES('agent',?,?,1)", (self.agent_id, self.action))
        action = self.service.store.one("SELECT * FROM actions WHERE id=?", (self.action,))
        self.service.store.execute(
            "INSERT INTO catalog_file_status VALUES(?,?,?,?,?,?)",
            (self.agent_id, self.action, "stop+delete.bat", "mismatch", action["sha256"], action["size"]),
        )

        async def exercise():
            bot = Bot(self.service, "test-token")
            bot.panel = AsyncMock()
            try:
                await bot.callback(100, "cypish:" + self.agent_id)
                rows = bot.panel.call_args.args[2]
                self.assertEqual(rows[0][0][0], "🟠 stop+delete.bat")
                self.assertEqual(rows[0][0][1], "catalogsync:" + self.agent_id)
            finally:
                await bot.client.aclose()

        asyncio.run(exercise())

    def test_parallel_maintenance_is_rejected(self):
        self.service._maintenance(100, self.agent_id, "rollback")
        with self.assertRaisesRegex(ValueError, "уже выполняется"):
            self.service._maintenance(100, self.agent_id, "rollback")

    def test_panel_replaces_old_menu_and_clears_sent_replies(self):
        async def exercise():
            bot = Bot(self.service, "test-token")
            self.service.store.set_setting("panel:100", 44)
            now = time.time()
            self.service.store.execute(
                "INSERT INTO jobs(id,agent_id,admin_id,action_id,payload,created,expires) "
                "VALUES('notice-job',?,100,'@update','{}',?,?)",
                (self.agent_id, now, now + 300),
            )
            self.service.store.execute(
                "INSERT INTO update_notifications(job_id,stage,user_id,text,state,message_id,created) "
                "VALUES('notice-job','final',100,'done','sent',45,?)",
                (now,),
            )

            async def telegram(method, **payload):
                if method == "sendMessage":
                    return {"message_id": 46}
                return True

            bot.call = AsyncMock(side_effect=telegram)
            try:
                await bot.panel(100, "new section", [[("Главная", "home")]])
                self.assertEqual(self.service.store.setting("panel:100"), 46)
                methods = [call.args[0] for call in bot.call.await_args_list]
                self.assertEqual(methods, ["sendMessage", "deleteMessage", "deleteMessage"])
                deleted = {
                    call.kwargs["message_id"]
                    for call in bot.call.await_args_list
                    if call.args[0] == "deleteMessage"
                }
                self.assertEqual(deleted, {44, 45})
                self.assertEqual(
                    self.service.store.one(
                        "SELECT state FROM update_notifications WHERE job_id='notice-job'"
                    )["state"],
                    "cleared",
                )
            finally:
                await bot.client.aclose()

        asyncio.run(exercise())


if __name__ == "__main__":
    unittest.main()
