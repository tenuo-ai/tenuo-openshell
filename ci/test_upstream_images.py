"""Registry failures must not masquerade as absent upstream commit tags."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SHA = "a" * 40


class ImagesTest(unittest.TestCase):
    def run_resolver(self, status):
        with tempfile.TemporaryDirectory() as directory:
            curl = Path(directory) / "curl"
            curl.write_text('''#!/usr/bin/env python3
import json, os, sys
url = sys.argv[-1]
if 'api.github.com' in url:
    print(json.dumps([{'sha': 'a' * 40}]))
elif '/token?' in url:
    assert 'ai-openshell/openshell/' in url
    print(json.dumps({'token': 'test-token'}))
else:
    status = os.environ['TEST_STATUS']
    print('HTTP/2 ' + status)
    if status == '200':
        print('docker-content-digest: sha256:' + 'b' * 64)
''')
            curl.chmod(0o755)
            return subprocess.run(["bash", str(ROOT / "scripts/openshell-upstream.sh"), "resolve", "main"],
                                  env={**os.environ, "PATH": directory + os.pathsep + os.environ["PATH"],
                                       "TEST_STATUS": status}, capture_output=True, text=True)

    def test_published_images_are_pinned(self):
        result = self.run_resolver("200")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"OPENSHELL_COMMIT={SHA}", result.stdout)
        self.assertIn(f"ghcr.io/ai-openshell/openshell/supervisor:{SHA}@sha256:", result.stdout)

    def test_absent_tag(self):
        result = self.run_resolver("404")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("none of the last", result.stderr)

    def test_registry_errors_stop_resolution(self):
        for status in ["401", "403", "429", "500"]:
            with self.subTest(status=status):
                result = self.run_resolver(status)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("registry access failed", result.stderr)
                self.assertNotIn("none of the last", result.stderr)


if __name__ == "__main__":
    unittest.main()
