"""Offline checks for the former UpLv Docker deployment's normal pool."""

import json
import os
from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parent


class SatelliteDockerTests(unittest.TestCase):
    def test_image_only_copies_existing_normal_worker_files(self):
        dockerfile = (ROOT / "Dockerfile.uplv").read_text(encoding="utf-8")
        self.assertIn('CMD ["python", "-B", "service-litesel.py"]', dockerfile)
        self.assertIn("pip install --no-cache-dir -r requirements.txt", dockerfile)
        self.assertNotIn("WORKER_MODE=uplv", dockerfile)
        for line in dockerfile.splitlines():
            if line.startswith("COPY "):
                for source in line.split()[1:-1]:
                    self.assertTrue((ROOT / source).is_file(), source)
                    self.assertFalse(source.startswith(("uplv_", "buff_like")), source)

    def test_entrypoint_forces_normal_even_with_old_environment(self):
        code = (
            "import json, runpy; runpy.run_path('service-litesel.py'); "
            "import satellite_worker as w; w.tcp_ui.load_verified_tcp_module(); "
            "print(json.dumps([w.SERVICE_TYPE, w.CLAIM_ENDPOINT]))"
        )
        result = subprocess.run(
            [sys.executable, "-B", "-c", code],
            cwd=ROOT,
            env={**os.environ, "WORKER_MODE": "uplv", "SATELLITE_SERVICE_TYPE": "vvip"},
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(json.loads(result.stdout), ["normal", "/api/claim"])

    def test_existing_render_blueprint_uses_normal_docker_image(self):
        blueprint = (ROOT / "render_uplv.yaml").read_text(encoding="utf-8")
        self.assertIn("runtime: docker", blueprint)
        self.assertIn("dockerfilePath: ./Dockerfile.uplv", blueprint)
        self.assertIn("healthCheckPath: /healthz", blueprint)
        self.assertIn("- key: SATELLITE_SERVICE_TYPE\n        value: normal", blueprint)
        self.assertNotIn("key: WORKER_MODE", blueprint)


if __name__ == "__main__":
    unittest.main()
