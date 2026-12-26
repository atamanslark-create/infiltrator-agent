import hashlib
import io
import os
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import httpx

from infiltrator.agent.executor import Executor
from infiltrator.agent.desktop import deliver_zip, copy_to_desktop
from infiltrator.agent.state import LocalState
from infiltrator.catalog import revision


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.state = LocalState(self.root)
        self.content = b"exit /b 0\r\n"
        self.requests = []

        def respond(request):
            self.requests.append(request)
            return httpx.Response(200, content=self.content)

        self.client = httpx.Client(transport=httpx.MockTransport(respond))
        self.executor = Executor(self.root, self.state, self.client, "https://example.test")
        self.spec = {
            "id": "a" * 16,
            "filename": "test.bat",
            "version": 1,
            "size": len(self.content),
            "sha256": hashlib.sha256(self.content).hexdigest(),
        }

    def tearDown(self):
        self.client.close()
        self.temp.cleanup()

    def payload(self):
        return {
            "id": "job1",
            "kind": "catalog_sync",
            "files": [self.spec],
            "revision": revision([self.spec]),
            "expires": time.time() + 60,
        }

    def test_check_does_not_download_and_manual_sync_readies_catalog(self):
        payload = self.payload()
        self.assertFalse(self.executor.check_catalog(payload["files"], payload["revision"])["ready"])
        self.assertEqual(len(self.requests), 0)
        self.executor.sync_catalog(payload)
        self.assertTrue(self.executor.check_catalog(payload["files"], payload["revision"])["ready"])
        self.assertEqual(len(self.requests), 1)
        self.executor.sync_catalog(payload)
        self.assertEqual(len(self.requests), 1)

    def test_corruption_blocks_execution_without_redownload(self):
        payload = self.payload()
        self.executor.sync_catalog(payload)
        self.executor.file_path(self.spec).write_bytes(b"modified")
        execute = {
            **payload,
            "id": "exec1",
            "kind": "execute",
            "file": self.spec,
            "catalog": payload["files"],
            "args": [],
            "timeout": 5,
        }
        with patch("infiltrator.agent.executor.run_windows") as run:
            self.executor.execute(execute)
            run.assert_not_called()
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(self.state.events()[-1]["payload"]["status"], "error")

    def test_catalog_changed_after_dispatch_is_rejected(self):
        payload = self.payload()
        self.executor.sync_catalog(payload)
        self.executor.manifest_loader = lambda: {"revision": "new"}
        execute = {**payload, "id": "stale1", "file": self.spec, "catalog": payload["files"], "args": [], "timeout": 5}
        with patch("infiltrator.agent.executor.run_windows") as run:
            self.executor.execute(execute)
            run.assert_not_called()
        self.assertEqual(self.state.events()[-1]["payload"]["status"], "error")

    def test_missing_second_file_blocks_first_action(self):
        second = {**self.spec, "id": "b" * 16, "filename": "other.bat"}
        payload = self.payload()
        payload.update(files=[self.spec, second], revision=revision([self.spec, second]))
        self.executor.sync_catalog(payload)
        self.executor.file_path(second).unlink()
        self.assertFalse(self.executor.check_catalog(payload["files"], payload["revision"])["ready"])

    def test_extra_file_blocks_readiness_and_is_preserved(self):
        self.executor.sync_catalog(self.payload())
        extra = self.executor.root / "unknown.exe"
        extra.write_bytes(b"unknown")
        with self.assertRaises(ValueError):
            self.executor.sync_catalog(self.payload())
        self.assertTrue(extra.exists())

    def test_removed_managed_file_moves_to_quarantine(self):
        self.executor.sync_catalog(self.payload())
        self.executor.sync_catalog({"files": [], "revision": revision([]), "expires": time.time() + 60})
        self.assertFalse(self.executor.file_path(self.spec).exists())
        self.assertEqual(len(list((self.root / "quarantine").rglob("test.bat"))), 1)

    def test_bad_download_never_becomes_ready(self):
        self.content = b"bad"
        with self.assertRaises(ValueError):
            self.executor.sync_catalog(self.payload())
        self.assertFalse(self.executor.file_path(self.spec).exists())
        self.assertFalse(self.executor.catalog_status["ready"])

    def test_powershell_command_uses_file_argument(self):
        self.spec["filename"] = "test.ps1"
        payload = self.payload()
        self.executor.sync_catalog(payload)
        execute = {
            **payload,
            "id": "ps1",
            "file": self.spec,
            "catalog": payload["files"],
            "args": ["hello"],
            "timeout": 5,
        }
        with patch("infiltrator.agent.executor.run_windows", return_value={"status": "ok", "exit_code": 0}) as run:
            self.executor.execute(execute)
            self.assertIn("-File", run.call_args.args[0])
            self.assertNotIn("-Command", run.call_args.args[0])

    def test_plus_filename_and_per_file_status(self):
        self.spec["filename"] = "stop+delete.bat"
        payload = self.payload()
        self.executor.sync_catalog(payload)
        status = self.executor.check_catalog(payload["files"], payload["revision"])
        self.assertEqual(status["files"][0]["filename"], "stop+delete.bat")
        self.assertEqual(status["files"][0]["state"], "match")
        self.executor.file_path(self.spec).write_bytes(b"changed")
        status = self.executor.check_catalog(payload["files"], payload["revision"])
        self.assertFalse(status["ready"])
        self.assertEqual(status["files"][0]["state"], "mismatch")
        self.executor.file_path(self.spec).unlink()
        status = self.executor.check_catalog(payload["files"], payload["revision"])
        self.assertEqual(status["files"][0]["state"], "missing")

    def test_zip_is_delivered_without_extracting(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("../not-extracted.txt", "payload")
        self.content = buffer.getvalue()
        spec = {
            **self.spec,
            "filename": "report.zip",
            "size": len(self.content),
            "sha256": hashlib.sha256(self.content).hexdigest(),
        }
        with patch("infiltrator.agent.desktop.copy_to_desktop", return_value="Desktop/report.zip") as copy:
            received = []

            def capture(path, filename, job_id):
                received.append(path.read_bytes())
                return "Desktop/report.zip"

            copy.side_effect = capture
            result = deliver_zip(self.executor, {"id": "zip1", "archive": spec, "expires": time.time() + 60})
            self.assertEqual(result["status"], "ok")
            self.assertEqual(received, [self.content])
            self.assertFalse(copy.call_args.args[0].exists())
        self.assertFalse((self.root / "not-extracted.txt").exists())

    def test_corrupt_zip_never_reaches_desktop(self):
        spec = {**self.spec, "filename": "report.zip"}
        with patch("infiltrator.agent.desktop.copy_to_desktop") as copy:
            with self.assertRaises(ValueError):
                deliver_zip(self.executor, {"id": "zip2", "archive": spec, "expires": time.time() + 60})
            copy.assert_not_called()
        self.assertEqual(list((self.root / "downloads").iterdir()), [])

    def test_interrupted_sync_then_catalog_change_recovers(self):
        second = {**self.spec, "id": "b" * 16, "filename": "other.bat"}
        first = self.executor.ensure_file

        def download(spec):
            if spec["id"] == second["id"]:
                raise OSError("network interrupted")
            return first(spec)

        files = [self.spec, second]
        with patch.object(self.executor, "ensure_file", side_effect=download):
            with self.assertRaises(OSError):
                self.executor.sync_catalog({"files": files, "revision": revision(files), "expires": time.time() + 60})
        self.assertTrue(self.executor.file_path(self.spec).exists())
        self.executor.sync_catalog({"files": [second], "revision": revision([second]), "expires": time.time() + 60})
        self.assertTrue(self.executor.catalog_status["ready"])
        self.assertFalse(self.executor.file_path(self.spec).exists())
        self.assertEqual(len(list((self.root / "quarantine").rglob("test.bat"))), 1)

    @unittest.skipUnless(os.name == "nt", "Windows desktop API")
    def test_desktop_copy_does_not_overwrite_existing_file(self):
        import win32ts

        desktop = self.root / "desktop"
        desktop.mkdir()
        source = self.root / "archive.zip"
        source.write_bytes(b"new archive")
        target = desktop / "report-job1.zip"
        target.write_bytes(b"existing archive")
        with (
            patch("win32ts.WTSEnumerateSessions", return_value=[{"State": win32ts.WTSActive, "SessionId": 1}]),
            patch("win32ts.WTSQueryUserToken", return_value=123),
            patch("win32com.shell.shell.SHGetFolderPath", return_value=str(desktop)),
            patch("win32security.ImpersonateLoggedOnUser"),
            patch("win32security.RevertToSelf") as revert,
            patch("win32api.CloseHandle") as close,
        ):
            with self.assertRaises(FileExistsError):
                copy_to_desktop(source, "report.zip", "job1")
            revert.assert_called_once()
            close.assert_called_once_with(123)
        self.assertEqual(target.read_bytes(), b"existing archive")
        self.assertEqual(list(desktop.iterdir()), [target])

    @unittest.skipUnless(os.name == "nt", "Windows desktop API")
    def test_desktop_copy_requires_one_active_session(self):
        import win32ts

        source = self.root / "archive.zip"
        source.write_bytes(b"archive")
        for sessions in (
            [],
            [{"State": win32ts.WTSActive, "SessionId": 1}, {"State": win32ts.WTSActive, "SessionId": 2}],
        ):
            with (
                patch("win32ts.WTSEnumerateSessions", return_value=sessions),
                patch("win32ts.WTSQueryUserToken") as token,
            ):
                with self.assertRaises(ValueError):
                    copy_to_desktop(source, "report.zip", "job1")
                token.assert_not_called()
