import io
import tempfile
import tomllib
import unittest
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

import infiltrator
import infiltrator.server
from infiltrator.agent.updater import unpack_release
from infiltrator.server.api import create_api
from infiltrator.server.service import Service


class HardeningTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def archive(self, name="infiltrator-agent.exe", data=b"agent"):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as bundle:
            bundle.writestr(name, data)
        buffer.seek(0)
        return buffer

    def test_versions_are_aligned(self):
        project = Path(__file__).resolve().parents[1]
        with (project / "pyproject.toml").open("rb") as stream:
            metadata = tomllib.load(stream)
        self.assertEqual(metadata["project"]["version"], infiltrator.__version__)
        self.assertEqual(infiltrator.server.__version__, infiltrator.__version__)

    def test_safe_release_still_extracts(self):
        destination = self.root / "release"
        unpack_release(self.archive(), destination, "infiltrator-agent.exe")
        self.assertEqual((destination / "infiltrator-agent.exe").read_bytes(), b"agent")

    def test_compression_bomb_is_rejected_before_extraction(self):
        destination = self.root / "release"
        with self.assertRaisesRegex(ValueError, "сжатия"):
            unpack_release(self.archive(data=b"\0" * (2 * 1024 * 1024)), destination, "infiltrator-agent.exe")
        self.assertFalse(destination.exists())

    def test_release_upload_enforces_service_level_size_limit(self):
        service = Service(self.root / "server", [100])
        service.set_admin(100, 100, "987654", "super")
        with self.assertRaisesRegex(ValueError, "20 МБ"):
            service.upload_release(100, "0.3.0", b"")

    def test_api_adds_security_headers(self):
        service = Service(self.root / "server", [100])
        with TestClient(create_api(service)) as client:
            response = client.get("/health")
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(response.headers["x-content-type-options"], "nosniff")
        self.assertEqual(response.headers["x-frame-options"], "DENY")

    def test_server_patch_uses_configured_health_address(self):
        project = Path(__file__).resolve().parents[1]
        script = (project / "deploy/server-patch.py").read_text(encoding="utf-8")
        self.assertIn("INFILTRATOR_BIND", script)
        self.assertIn("INFILTRATOR_PORT", script)
        self.assertNotIn('urlopen("http://127.0.0.1:8080/health"', script)

    def test_registration_rate_limit_is_enforced(self):
        service = Service(self.root / "server", [100])
        with TestClient(create_api(service)) as client:
            for _ in range(10):
                response = client.post("/v1/register", json={"code": "x" * 16, "name": "PC", "install_id": "x"})
                self.assertEqual(response.status_code, 403)
            response = client.post("/v1/register", json={"code": "x" * 16, "name": "PC", "install_id": "x"})
        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.headers["retry-after"], "60")


if __name__ == "__main__":
    unittest.main()
