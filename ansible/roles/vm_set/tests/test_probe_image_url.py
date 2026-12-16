import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import yaml


PROBE_TASKS = Path(__file__).resolve().parents[1] / "tasks" / "probe_image_url.yml"


class ImageHandler(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.server.requests.append(("HEAD", self.path))
        status = {"/head-ok": 200, "/get-only": 405, "/missing": 405, "/denied": 403}[self.path]
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        self.server.requests.append(("GET", self.path))
        status = 404 if self.path == "/missing" else 200
        self.send_response(status)
        self.send_header("Content-Type", "application/octet-stream")
        # A header-only probe must not read the deliberately absent large body.
        self.send_header("Content-Length", str(1024 ** 3) if status == 200 else "0")
        self.end_headers()

    def log_message(self, format, *args):
        pass


class TestProbeImageURL(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), ImageHandler)
        cls.server.requests = []
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def run_probe(self, path, accepted, methods):
        url = "http://127.0.0.1:{}{}".format(self.server.server_port, path)
        play = [{
            "hosts": "localhost",
            "connection": "local",
            "gather_facts": False,
            "vars": {
                "ansible_python_interpreter": sys.executable,
                "working_image_urls": [],
            },
            "tasks": [
                {"include_tasks": str(PROBE_TASKS), "loop": [url]},
                {"assert": {"that": "working_image_urls == expected"},
                 "vars": {"expected": [url] if accepted else []}},
            ],
        }]
        with tempfile.TemporaryDirectory() as directory:
            playbook = Path(directory) / "probe.yml"
            playbook.write_text(yaml.safe_dump(play))
            config = Path(directory) / "ansible.cfg"
            config.write_text("[defaults]\n")
            env = dict(os.environ, ANSIBLE_CONFIG=str(config), ANSIBLE_NOCOLOR="1")
            result = subprocess.run(
                [sys.executable, "-m", "ansible.cli.playbook", "-i", "localhost,", str(playbook)],
                capture_output=True, text=True, timeout=45, env=env,
            )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual([method for method, target in self.server.requests if target == path], methods)

    def test_head_success_does_not_get(self):
        """Preserve successful HEAD probes without an extra request."""
        self.run_probe("/head-ok", True, ["HEAD"])

    def test_get_only_image_is_accepted_without_reading_body(self):
        """Accept GET-only artifacts without buffering an image during probing."""
        self.run_probe("/get-only", True, ["HEAD", "GET"])

    def test_get_only_missing_image_is_rejected(self):
        """Do not treat HEAD405 as proof that an image can be downloaded."""
        self.run_probe("/missing", False, ["HEAD", "GET"])

    def test_forbidden_head_does_not_get(self):
        """Do not retry authorization failures as unsupported HEAD requests."""
        self.run_probe("/denied", False, ["HEAD"])


if __name__ == "__main__":
    unittest.main()
