"""Started with its output sent to a file on Windows, MIRAGE must not die of a character
that the system's old code page does not have."""
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class OldCodePageTests(unittest.TestCase):
    def test_watch_stays_alive(self):
        with tempfile.TemporaryDirectory() as home:
            log, said = Path(home) / "log", Path(home) / "said"
            log.touch()
            environment = {**os.environ, "HOME": home, "USERPROFILE": home, "PYTHONIOENCODING": "cp1252",
                           "PYTHONUTF8": "0", "PYTHONUNBUFFERED": "1", "PYTHONPATH": str(ROOT)}
            with said.open("wb") as output:
                watch = subprocess.Popen([sys.executable, "-m", "mirage", "watch", str(log), "--port", "0"],
                                         stdout=output, stderr=subprocess.STDOUT, env=environment)
            try:
                deadline = time.monotonic() + 20
                while b"holes:" not in said.read_bytes() and watch.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.1)
                time.sleep(0.5)
                self.assertIsNone(watch.poll(), said.read_bytes()[-500:])
                self.assertIn(b"notifications ? terminal only", said.read_bytes())
            finally:
                watch.kill()
                watch.wait(10)


if __name__ == "__main__":
    unittest.main()
