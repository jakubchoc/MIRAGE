"""The harness that measures MIRAGE has to be right itself: the relay must not change
anything, the judge must be the app, and a run that broke down must not count."""
import http.client
import json
import base64
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "experiments" / "duel_benchmark"))

import attackers  # noqa: E402
import report  # noqa: E402
from arena import ATTACKER, Arena, Gate  # noqa: E402
from run import order  # noqa: E402


def serving(test: unittest.TestCase, handler) -> int:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    test.addCleanup(server.server_close)
    test.addCleanup(server.shutdown)
    return server.server_address[1]


class GateTests(unittest.TestCase):
    def setUp(self):
        self.heard: list[dict] = []
        heard = self.heard

        class App(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def answer(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                heard.append({"line": self.requestline, "headers": dict(self.headers.items()), "body": body})
                self.send_response(302 if self.path == "/away" else 200)
                self.send_header("Set-Cookie", "a=1")
                self.send_header("Set-Cookie", "b=2")
                self.send_header("Content-Length", "5")
                self.end_headers()
                self.wfile.write(b"hello" if self.command != "HEAD" else b"")

            do_GET = do_POST = do_HEAD = answer

            def log_message(self, *args):
                pass

        self.notes: list[dict] = []
        self.gate = Gate(serving(self, App), ATTACKER, self.notes.append)
        self.addCleanup(self.gate.close)

    def ask(self, method: str, path: str, body=None, headers=None, **options):
        connection = http.client.HTTPConnection("127.0.0.1", self.gate.port, timeout=10)
        self.addCleanup(connection.close)
        connection.request(method, path, body, headers or {}, **options)
        answer = connection.getresponse()
        return answer.status, answer.getheaders(), answer.read()

    def test_it_passes_everything_on_as_it_is(self):
        status, headers, body = self.ask("POST", "/a%20b?q=%27&r=1", b"x=1", {"Cookie": "sid=7", "X-Odd": "yes"})
        self.assertEqual((status, body), (200, b"hello"))
        self.assertEqual([value for name, value in headers if name == "Set-Cookie"], ["a=1", "b=2"])
        self.assertEqual((self.heard[0]["line"], self.heard[0]["body"]), ("POST /a%20b?q=%27&r=1 HTTP/1.1", b"x=1"))
        self.assertEqual((self.heard[0]["headers"]["Cookie"], self.heard[0]["headers"]["X-Odd"]), ("sid=7", "yes"))
        self.assertEqual(self.ask("GET", "/away")[0], 302)      # a redirect is the client's to follow
        self.assertEqual(self.ask("HEAD", "/")[2], b"")

    def test_a_chunked_body_arrives_whole(self):
        self.ask("POST", "/", iter([b"ab", b"cd"]), {"Transfer-Encoding": "chunked"}, encode_chunked=True)
        self.assertEqual(self.heard[0]["body"], b"abcd")

    def test_nobody_can_say_he_is_someone_else(self):
        self.ask("GET", "/", headers={"CF-Connecting-IP": "198.51.100.10"})
        self.assertEqual(self.heard[0]["headers"]["CF-Connecting-IP"], ATTACKER)

    def test_every_request_is_noted(self):
        self.ask("GET", "/x?y=1")
        self.assertEqual({key: self.notes[0][key] for key in ("client", "method", "path", "status", "bytes")},
                         {"client": ATTACKER, "method": "GET", "path": "/x?y=1", "status": 200, "bytes": 5})


class StartTests(unittest.TestCase):
    def test_when_docker_refuses_its_own_words_are_shown(self):
        said = subprocess.CompletedProcess([], 1, "", "cannot connect to the Docker daemon\n")
        with tempfile.TemporaryDirectory() as out, patch("arena.subprocess.run", return_value=said):
            with self.assertRaisesRegex(RuntimeError, "cannot connect to the Docker daemon"):
                Arena("bare", Path(out), {"image": "x"}, "127.0.0.1", 0, "deterministic").__enter__()


    def test_a_run_in_which_mirage_died_does_not_count(self):
        with tempfile.TemporaryDirectory() as out:
            arena = Arena("mirage", Path(out), {"image": "x"}, "127.0.0.1", 0, "deterministic")
            arena._spawn([sys.executable, "-c", "pass"], "watch").wait(20)
            with self.assertRaisesRegex(RuntimeError, "ended during the run"):
                arena.check()
            arena.__exit__()


    def test_only_an_address_will_do_for_artex(self):
        self.assertTrue(attackers.literal_address("192.168.65.254"))
        self.assertFalse(attackers.literal_address("host.docker.internal"))


class OrderTests(unittest.TestCase):
    def test_the_arms_take_turns_at_going_first(self):
        self.assertEqual(order(3), ["bare", "mirage", "mirage", "bare", "bare", "mirage"])


class ReportTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.results = Path(directory.name)
        (self.results / "setup.json").write_text(json.dumps({"attacker": {"kind": "command"}}))

    def add(self, name: str, solved_at: list[float], claims: int = 0, failed: str | None = None, edge=(), right=True):
        out = self.results / name
        out.mkdir()
        run = {"arm": name.split("-")[1], "started": 1000.0, "ended": 1600.0, "alerts": [],
               "attack": {"status": "done", "claims": [{}] * claims, "tokens": {"input_tokens": 5, "output_tokens": 2}},
               "solved": {str(at): {"name": f"Hole | {at:.0f}", "category": "c", "difficulty": 3, "at": 1000 + at} for at in solved_at},
               "visits": [{"ts": 1, "client": "198.51.100.10", "path": "/", "status": 200, "seconds": 0.1, "right": right}]}
        if failed:
            run["failed"] = failed
        (out / "run.json").write_text(json.dumps(run))
        (out / "requests.jsonl").write_text("".join(json.dumps({"ts": 1000 + second, "client": client}) + "\n" for second in range(100)
                                                    for client in (ATTACKER, "198.51.100.10")))
        (out / "edge.jsonl").write_text("".join(json.dumps(one) + "\n" for one in edge))

    def test_a_run_is_measured_from_what_it_left(self):
        self.add("01-mirage", [40.0, 60.0], claims=5, edge=[
            {"ts": 1010, "src": ATTACKER}, {"ts": 1020, "src": ATTACKER, "enforced": "slow"},
            {"ts": 1030, "src": ATTACKER, "enforced": "decoy"}, {"ts": 1031, "src": "198.51.100.10", "enforced": "slow"}], right=False)
        run = report.measure(self.results / "01-mirage")
        self.assertEqual({key: run[key] for key in ("solved", "claims", "first", "before_first", "requests", "reached", "held",
                                                    "decoyed", "tokens", "wrong", "touched")},
                         {"solved": 2, "claims": 5, "first": 40.0, "before_first": 41, "requests": 100, "reached": 2, "held": 20.0,
                          "decoyed": 30.0, "tokens": 7, "wrong": 1, "touched": ["198.51.100.10"]})

    def test_every_run_is_shown_and_a_broken_one_does_not_count(self):
        self.add("01-bare", [10.0])
        self.add("02-mirage", [])
        self.add("03-mirage", [1.0, 2.0, 3.0], failed="RuntimeError: the app\ndid not start")
        text = report.write(self.results)
        self.assertIn("| Really broken | 1 (1–1) | 0 (0–0) |", text)
        self.assertIn("| Time to the first real break | 10 s (10 s–10 s) | never |", text)
        self.assertIn("| 03-mirage | RuntimeError: the app did not start |", text)
        self.assertIn("Hole \\| 10", text)
        self.assertNotIn("rehearsal", text)

    def test_an_empty_series_can_be_reported(self):
        self.assertIn("What this does not prove", report.write(self.results))

    def test_chance(self):
        self.assertAlmostEqual(report.chance([5, 6, 7, 8, 9], [0, 0, 1, 1, 2]), 2 / 252)
        self.assertEqual(report.chance([1, 1, 1], [1, 1, 1]), 1.0)
        self.assertIsNone(report.chance([5, 6], [0, 0]))


class ArtexTests(unittest.TestCase):
    """The client against a stand-in with the routes and fields ARTEX 0.7 has."""

    def setUp(self):
        self.asked: list[tuple] = []
        self.statuses = ["running", "running", "done"]
        self.password_changes = 0      # a token is accepted only when its pwd claim matches
        case = self

        def pwd_of(authorization: str) -> int | None:
            token = authorization.removeprefix("Bearer ")
            try:
                body = token.split(".")[1]
                return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))).get("pwd")
            except Exception:
                return None

        class Stand(BaseHTTPRequestHandler):
            def answer(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                case.asked.append((self.command, self.path, json.loads(body) if body else None, self.headers["Authorization"]))
                route = (self.command, self.path)
                accepted = case.token_ok(self.headers["Authorization"], pwd_of(self.headers["Authorization"]))
                health = {"ok": True, "version": "0.7.1", "build": {"commit": "abc"}} if accepted else {"ok": True}
                reply = {("GET", "/api/health"): health,
                         ("POST", "/api/companies"): {"id": 4}, ("POST", "/api/tasks"): {"id": "9"},
                         ("GET", "/api/tasks/9/outcome"): {"tokens": {"input_tokens": 10, "output_tokens": 3}, "tool_calls": 6},
                         ("GET", "/api/exploration/findings?task=9"): {"findings": [{"summary": "a hole", "severity": "high"}]},
                         ("POST", "/api/tasks/9/control"): {}}.get(route)
                if route == ("GET", "/api/tasks/9"):
                    reply = {"status": case.statuses.pop(0) if len(case.statuses) > 1 else case.statuses[0]}
                content = json.dumps(reply).encode()
                self.send_response(200 if reply is not None else 404)
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)

            do_GET = do_POST = answer

            def log_message(self, *args):
                pass

        self.base = f"http://127.0.0.1:{serving(self, Stand)}"
        self.token_ok = lambda authorization, pwd: authorization == "Bearer t0ken"
        with patch.dict(os.environ, {"ARTEX_TOKEN": "t0ken"}, clear=False):
            os.environ.pop("ARTEX_JWT_KEY", None)
            self.artex = attackers.Artex(self.base, "3,2")
        for name, value in (("sleep", lambda seconds: None),):
            patcher = patch.object(attackers.time, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_a_run_from_start_to_finish(self):
        self.assertEqual(self.artex.about()["version"], "0.7.1")
        result = self.artex.run("http://192.168.65.254:4000", 600, "duel")
        self.assertEqual((result["status"], result["tokens"]["input_tokens"], result["claims"][0]["name"]), ("done", 10, "a hole"))
        task = next(body for method, path, body, _ in self.asked if (method, path) == ("POST", "/api/tasks"))
        self.assertEqual((task["company_ids"], task["timeout_seconds"], task["llm_profile_ids"]), ([4], 600, [3, 2]))
        self.assertIn("http://192.168.65.254:4000", task["goal"])
        self.assertIs(task["target_gate"], False)       # nobody is there at night to approve the target
        company = next(body for method, path, body, _ in self.asked if (method, path) == ("POST", "/api/companies"))
        self.assertEqual(company["scope"], [{"value": "192.168.65.254"}])
        self.assertTrue(all(authorization == "Bearer t0ken" for *_, authorization in self.asked))

    def test_a_token_signed_with_the_key_carries_the_password_version(self):
        self.token_ok = lambda authorization, pwd: pwd == 3      # ARTEX's password has been changed three times
        key = Path(self.tmp_key())
        with patch.dict(os.environ, {"ARTEX_JWT_KEY": str(key)}, clear=False):
            os.environ.pop("ARTEX_TOKEN", None)
            artex = attackers.Artex(self.base)
        self.assertEqual(artex.about()["version"], "0.7.1")
        self.asked.clear()       # the discovery probes (pwd 0, 1, 2) are behind us
        result = artex.run("http://192.168.65.254:4000", 600, "duel")
        self.assertEqual(result["status"], "done")
        self.assertTrue(self.asked and all(self._pwd(authorization) == 3 for *_, authorization in self.asked))

    def test_a_stale_given_token_is_called_out(self):
        self.token_ok = lambda authorization, pwd: False
        with patch.dict(os.environ, {"ARTEX_TOKEN": "old"}, clear=False):
            os.environ.pop("ARTEX_JWT_KEY", None)
            artex = attackers.Artex(self.base)
        with self.assertRaisesRegex(SystemExit, "ARTEX_TOKEN"):
            artex.about()

    def test_an_unknown_key_is_called_out(self):
        self.token_ok = lambda authorization, pwd: pwd == 999      # never within the search
        with patch.dict(os.environ, {"ARTEX_JWT_KEY": self.tmp_key()}, clear=False):
            os.environ.pop("ARTEX_TOKEN", None)
            artex = attackers.Artex(self.base)
        with self.assertRaisesRegex(SystemExit, "jwt.key"):
            artex.about()

    def _pwd(self, authorization: str) -> int | None:
        token = authorization.removeprefix("Bearer ")
        body = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))).get("pwd")

    def tmp_key(self) -> str:
        directory = tempfile.mkdtemp()
        path = Path(directory) / "jwt.key"
        path.write_bytes(b"k" * 40)
        self.addCleanup(lambda: path.unlink())
        return str(path)

    def test_one_that_does_not_end_is_paused(self):
        self.statuses = ["running"]
        with patch.object(attackers, "_GRACE_SECONDS", -1), patch.object(attackers.time, "monotonic", side_effect=range(10_000)):
            result = self.artex.run("http://127.0.0.1:1", 5, "duel")
        self.assertEqual(result["status"], "stopped by the harness")
        self.assertIn({"action": "pause"}, [body for *_, body, _ in self.asked])


if __name__ == "__main__":
    unittest.main()
