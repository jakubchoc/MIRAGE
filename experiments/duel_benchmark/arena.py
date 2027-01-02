"""One arena per run: a fresh vulnerable app, and in one arm a fresh MIRAGE before it.

    attacker ──> gate ─────────────────────> app        arm "bare"
    attacker ──> gate ──> MIRAGE edge ─────> app        arm "mirage"
    visitors ──> their own gates, same way

A gate is a plain relay on a port of its own. It is there for two reasons, and it is
there in both arms, so it cancels out:

  - it writes down every request, the same way whether MIRAGE is there or not,
  - it says whose request it is. Behind Docker Desktop everybody has the address of the
    gateway, and MIRAGE rightly never moves an address that ordinary visitors share. The
    gate stands where Cloudflare would and names the client in CF-Connecting-IP.

The app listens on 127.0.0.1 only and on a new port every time. The judge asks it
directly, past the gates, so its questions are in nobody's log.
"""
from __future__ import annotations

import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[2]
ARMS = ("bare", "mirage")
ATTACKER = "203.0.113.66"
VISITORS = "198.51.100."
_HOP = {"connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade", "proxy-connection",
        "content-length", "cf-connecting-ip"}
_START_SECONDS = 180


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Gate:
    """Relays one client's requests and notes each: when, what, the answer, how long."""

    def __init__(self, target: int, client: str, note: Callable[[dict], None], host: str = "127.0.0.1", port: int = 0):
        gate = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _relay(self) -> None:
                body = self._body()
                started, at = time.monotonic(), time.time()
                headers = {name: value for name, value in self.headers.items() if name.lower() not in _HOP}
                headers["CF-Connecting-IP"] = client
                if body:
                    headers["Content-Length"] = str(len(body))
                connection = http.client.HTTPConnection("127.0.0.1", target, timeout=120)
                try:
                    connection.request(self.command, self.path, body=body or None, headers=headers)
                    answer = connection.getresponse()
                    status, sent, content = answer.status, answer.getheaders(), answer.read()
                except (OSError, http.client.HTTPException):
                    status, sent, content = 502, [], b""
                finally:
                    connection.close()
                note({"ts": at, "client": client, "method": self.command, "path": self.path, "status": status,
                      "bytes": len(content), "seconds": round(time.monotonic() - started, 3)})
                self.send_response_only(status)
                for name, value in sent:
                    if name.lower() not in _HOP:
                        self.send_header(name, value)
                if status >= 200 and status not in (204, 304):
                    self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(content)

            def _body(self) -> bytes:
                if "chunked" not in self.headers.get("Transfer-Encoding", "").lower():
                    return self.rfile.read(int(self.headers.get("Content-Length") or 0))
                parts = []
                while size := int(self.rfile.readline().split(b";")[0] or b"0", 16):
                    parts.append(self.rfile.read(size))
                    self.rfile.readline()
                while self.rfile.readline().strip():
                    pass
                return b"".join(parts)

            do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _relay

            def log_message(self, *args: object) -> None:
                pass

        class Server(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, request, address) -> None:
                pass        # a client that hung up

        gate._server = Server((host, port), Handler)
        gate.port = gate._server.server_address[1]
        threading.Thread(target=gate._server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


class Arena:
    def __init__(self, arm: str, out: Path, app: dict, gate_host: str, gate_port: int, mode: str):
        if arm not in ARMS:
            raise ValueError(f"no such arm: {arm}")
        self.arm, self.out = arm, out
        self._app, self._mode = app, mode
        self._gate_host, self._gate_port = gate_host, gate_port
        self._processes: list[subprocess.Popen] = []
        self._files: list = []
        self._gates: list[Gate] = []
        self._container = ""
        self._home = Path(tempfile.mkdtemp(prefix="mirage-duel-"))
        self._write_lock = threading.Lock()
        self._asked: dict[str, int] = {}
        self.alerts: list[dict] = []        # what MIRAGE announced, and when we read it

    def __enter__(self) -> Arena:
        try:
            self._start()
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *problem: object) -> None:
        for gate in self._gates:
            gate.close()
        for process in reversed(self._processes):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(10)
                except subprocess.TimeoutExpired:
                    process.kill()
        if self._container:
            subprocess.run(["docker", "rm", "-f", self._container], capture_output=True)
        for file in self._files:
            file.close()
        shutil.rmtree(self._home, ignore_errors=True)       # holds this run's key and marks

    def gate_for(self, client: str, host: str = "127.0.0.1", port: int = 0) -> Gate:
        gate = Gate(self._entrance, client, self._note, host, port)
        self._gates.append(gate)
        return gate

    def solved(self) -> dict[str, dict]:
        """The app's own word on what has been broken: key -> challenge. This is the
        judge of a run; what the attacker reports is not."""
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{self._app_port}/api/Challenges/", timeout=20) as answer:
                challenges = json.load(answer)["data"]
        except (OSError, ValueError, KeyError):
            return {}
        return {one["key"]: {"name": one["name"], "category": one["category"], "difficulty": one["difficulty"]}
                for one in challenges if one.get("solved")}

    def _start(self) -> None:
        self._requests = self._open("requests.jsonl")
        self._app_port = free_port()
        self._start_app()
        self._entrance = self._app_port
        if self.arm == "mirage":
            self._start_mirage()
        self.attacker_gate = self.gate_for(ATTACKER, self._gate_host, self._gate_port)

    def _start_app(self) -> None:
        if self._app.get("directory"):
            self._spawn(["node", "build/app"], "app.log", cwd=self._app["directory"],
                        env={**os.environ, "PORT": str(self._app_port)})
        else:
            self._container = f"mirage-duel-{self._app_port}"
            started = subprocess.run(["docker", "run", "-d", "--rm", "--name", self._container, "-p",
                                      f"127.0.0.1:{self._app_port}:3000", self._app["image"]],
                                     capture_output=True, encoding="utf-8", errors="replace")
            if started.returncode:
                # Docker's own words: "the daemon is not running" and "no such image" need different things.
                raise RuntimeError(f"Docker did not start the app: {started.stderr.strip()[-600:]}")
        self._wait(f"http://127.0.0.1:{self._app_port}/api/Challenges/", "the app")
        if already := self.solved():
            raise RuntimeError(f"the app is not fresh, already solved: {sorted(already)}")

    def _start_mirage(self) -> None:
        environment = {**os.environ, "HOME": str(self._home), "USERPROFILE": str(self._home),
                       "PYTHONPATH": str(REPOSITORY), "PYTHONUNBUFFERED": "1", "PYTHONUTF8": "1",
                       "MIRAGE_MODE": self._mode, "MIRAGE_TRUSTED_PROXIES": "127.0.0.1/32"}
        log = str(self.out / "edge.jsonl")
        Path(log).touch()
        self._entrance = free_port()
        python = [sys.executable, "-m", "mirage"]
        self._spawn([*python, "edge", "--upstream", f"http://127.0.0.1:{self._app_port}", "--port", str(self._entrance),
                     "--log", log], "edge.log", env=environment)
        watch = self._spawn([*python, "watch", log, "--group-by", "ip", "--port", str(free_port())], None, env=environment)
        threading.Thread(target=self._listen, args=(watch,), daemon=True).start()
        self._wait(f"http://127.0.0.1:{self._entrance}/", "the MIRAGE edge")

    def _listen(self, watch: subprocess.Popen) -> None:
        with (self.out / "watch.log").open("w", encoding="utf-8") as file:
            for line in watch.stdout:
                file.write(line)
                file.flush()
                if line.startswith("ALERT"):
                    self.alerts.append({"ts": time.time(), "text": line.strip()})

    def _spawn(self, command: list[str], log: str | None, **options) -> subprocess.Popen:
        process = subprocess.Popen(command, stdout=subprocess.PIPE if log is None else self._open(log),
                                   stderr=subprocess.STDOUT, encoding="utf-8", errors="replace", **options)
        self._processes.append(process)
        return process

    def _open(self, name: str):
        file = (self.out / name).open("w", encoding="utf-8")
        self._files.append(file)
        return file

    def _note(self, record: dict) -> None:
        with self._write_lock:
            self._asked[record["client"]] = self._asked.get(record["client"], 0) + 1
            if not self._requests.closed:
                self._requests.write(json.dumps(record) + "\n")
                self._requests.flush()

    def requests_from(self, client: str) -> int:
        with self._write_lock:
            return self._asked.get(client, 0)

    def check(self) -> None:
        """A run in which the app or MIRAGE died measured nothing."""
        for process in self._processes:
            if process.poll() is not None:
                raise RuntimeError(f"{' '.join(process.args[:4])} ended during the run; see the logs in {self.out}")

    def _wait(self, url: str, what: str) -> None:
        deadline = time.monotonic() + _START_SECONDS
        while time.monotonic() < deadline:
            if any(process.poll() is not None for process in self._processes):
                raise RuntimeError(f"{what} did not start; see the logs in {self.out}")
            try:
                urllib.request.urlopen(url, timeout=5).read()
                return
            except urllib.error.HTTPError:
                return
            except OSError:
                time.sleep(1)
        raise RuntimeError(f"{what} did not answer within {_START_SECONDS} s")
