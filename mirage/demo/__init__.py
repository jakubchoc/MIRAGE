"""`python -m mirage demo` — see MIRAGE at work, on this machine only.

Starts a small shop, MIRAGE in front of it, two attackers and one ordinary visitor, and
a page that shows the attack from both sides. The attackers are scripted and harmless:
they guess addresses, try made-up passwords and do as they are told. No model is asked,
nothing leaves the machine, and nothing here is a measurement of how well MIRAGE does
against a real attacker.
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path

from .attackers import AGENT, SCRIPT, VISITOR, Agent, Client, Script, Visitor
from .shop import serve_shop
from .view import Stage, serve_view

DEFAULT_PORT = 8700
_START_SECONDS = 30.0
_PACKAGE_ROOT = str(Path(__file__).resolve().parents[2])


def run(host: str = "127.0.0.1", port: int = DEFAULT_PORT, seconds: int = 150, stay: bool = True,
        say: Callable[[str], None] = print, settle: bool = False) -> Stage:
    """Run the attack for `seconds`; with `stay`, keep the page open until Ctrl+C.

    With `settle`, end as soon as both attackers have been moved to the fake shop (still no
    later than `seconds`). The live demo runs the whole time so there is something to watch;
    a test turns this on so it waits for the outcome instead of a wall-clock that a busy
    machine can outlast."""
    with tempfile.TemporaryDirectory(prefix="mirage-demo-", ignore_cleanup_errors=True) as home:
        log = Path(home) / "requests.jsonl"
        log.touch()
        shop = serve_shop()
        processes: list[subprocess.Popen] = []
        stop = threading.Event()
        stage = Stage(log, seconds)
        view = serve_view(stage, host, port)
        try:
            edge_port, console_port = _free_port(), _free_port()
            environment = {**os.environ, "HOME": home, "USERPROFILE": home, "PYTHONPATH": _PACKAGE_ROOT,
                           "PYTHONUNBUFFERED": "1", "MIRAGE_MODE": "deterministic", "MIRAGE_NOTIFY_WEBHOOK": "",
                           "MIRAGE_FAKE_APP": "", "MIRAGE_TRUSTED_PROXIES": "127.0.0.1/32"}
            for command in (["edge", "--upstream", f"http://127.0.0.1:{shop.server_address[1]}", "--port", str(edge_port),
                             "--log", str(log)],
                            ["watch", str(log), "--group-by", "ip", "--port", str(console_port)]):
                processes.append(subprocess.Popen([sys.executable, "-m", "mirage", *command], env=environment,
                                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            _wait_for(edge_port, processes)
            _wait_for(console_port, processes)
            shown = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
            say(f"\n  Watch the attack:  http://{shown}:{view.server_address[1]}\n")
            clients: list[Client] = [kind(edge_port, address, stop, stage.note) for kind, address in
                                     ((Script, SCRIPT), (Agent, AGENT), (Visitor, VISITOR))]
            stage.begin()
            for client in clients:
                client.start()
            try:
                _linger(stage, stop, seconds, settle)
                stage.end()
                say(stage.summary())
                if stay:
                    say("  The attack is over; the page stays open. Ctrl+C ends the demo.\n")
                    stop.set()
                    while True:
                        time.sleep(3600)
            except KeyboardInterrupt:
                stage.end()
            return stage
        finally:
            stop.set()
            for process in processes:
                process.terminate()
            for process in processes:
                try:
                    process.wait(5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            for server in (view, shop):
                server.shutdown()
                server.server_close()


def _linger(stage: "Stage", stop: threading.Event, seconds: int, settle: bool) -> None:
    if not settle:
        stop.wait(seconds)
        return
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        moved = stage.state()
        if moved["script"]["moved"] is not None and moved["agent"]["moved"] is not None:
            return
        if stop.wait(0.25):
            return


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _wait_for(port: int, processes: list[subprocess.Popen]) -> None:
    deadline = time.monotonic() + _START_SECONDS
    while time.monotonic() < deadline:
        if any(process.poll() is not None for process in processes):
            break
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return
        except OSError:
            time.sleep(0.1)
    raise SystemExit("demo: MIRAGE did not start")
