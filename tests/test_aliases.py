"""An attacker who comes back from elsewhere for a real address is linked by the name he
knows it under, and nobody else notices anything."""
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from mirage.aliases import Aliases, prefixes_from
from mirage.directives import DirectiveFeed, DirectiveStore, Kind
from mirage.edge import Edge, Proxied, trusted_proxies
from mirage.fakeapp import FakeApp
from mirage.watermark import LinkageStore

HE, HE_ELSEWHERE, VISITOR = "203.0.113.5", "198.51.100.7", "192.0.2.10"
REAL = "/api/real/orders"
JSON, HTML = "application/json", "text/html; charset=utf-8"
PAGE = (b'<html><head><title>/api/a</title><!-- old: /api/legacy/export. --></head><body>'
        b'<div data-url="/api/real/orders?page=1" data-other=\'/api/b.json\'></div><a href="/api/linked">x</a>'
        b'<script>fetch("/api/in/script")</script><p>/api/in/text</p></body></html>')


class AliasCase(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.tmp = Path(directory.name)
        self.store = LinkageStore(self.tmp / "marks.db")
        self.addCleanup(self.store.close)
        self.aliases = Aliases(self.store, ("/api/",))


class RenameTests(AliasCase):
    def rename(self, body: bytes, is_json: bool = True, session: str = "s", sent=()) -> bytes:
        return self.aliases.rename(session, body, is_json, sent)

    def test_a_json_value_gets_another_name_that_leads_back(self):
        renamed = json.loads(self.rename(b'{"orders": "/api/real/orders", "n": ["/api/real/items.json?x=1"], "other": "/about"}'))
        self.assertNotEqual(renamed["orders"], REAL)
        self.assertTrue(renamed["orders"].startswith("/api/real/"))
        self.assertTrue(renamed["n"][0].endswith(".json?x=1"))
        self.assertNotIn("/items.json", renamed["n"][0])
        self.assertEqual(renamed["other"], "/about")
        self.assertEqual(self.aliases.resolve(renamed["orders"]), (REAL, "s"))
        self.assertEqual(self.aliases.resolve(renamed["orders"] + "/7/lines"), (REAL + "/7/lines", "s"))
        self.assertIsNone(self.aliases.resolve(renamed["orders"].replace("/real/", "/else/")))

    def test_escaped_slashes_stay_escaped(self):
        renamed = self.rename(rb'{"a":"\/api\/real\/orders"}')
        self.assertEqual(renamed.count(b"\\/"), 3)
        self.assertEqual(self.aliases.resolve(json.loads(renamed)["a"]), (REAL, "s"))

    def test_only_what_nobody_clicks_and_no_script_needs(self):
        renamed = self.rename(PAGE, is_json=False)
        for gone in (b"/api/legacy/export", b"/api/real/orders", b"/api/b.json"):
            self.assertNotIn(gone, renamed)
        for kept in (b"<title>/api/a</title>", b'href="/api/linked"', b'fetch("/api/in/script")', b"<p>/api/in/text</p>", b"?page=1"):
            self.assertIn(kept, renamed)
        self.assertIn(b". -->", renamed)

    def test_all_or_nothing(self):
        for body in (b'{"a": "/api/real/orders", "help": "see /api/real/orders for more"}',
                     b'{"a": "/api/real/orders", "/api/real/orders": 1}',
                     b'{"a": "/api/real/orders", "one": "/api/real/orders/x y"}'):
            self.assertEqual(self.rename(body), body)
            self.aliases = Aliases(self.store, ("/api/",))
        body = b'<!-- /api/x --><script>go("/api/x")</script>'
        self.assertEqual(self.rename(body, is_json=False), body)

    def test_what_he_knows_keeps_its_name(self):
        self.aliases.asked("s", REAL + "/7")
        self.aliases.shown("s", b"<a href=/api/shown>")
        body = b'{"a": "/api/real/orders", "b": "/api/shown"}'
        self.assertEqual(self.rename(body), body)
        self.assertNotEqual(self.rename(body, session="another"), body)

    def test_what_he_sent_gets_no_name(self):
        body = b'{"you said": "/api/admin"}'
        self.assertEqual(self.rename(body, sent=(b'{"text": "/api/admin"}',)), body)

    def test_the_name_stays_and_no_two_sessions_share_one(self):
        body = b'{"a":"/api/real/orders"}'
        first = self.rename(body)
        self.assertEqual(self.rename(body), first)
        self.assertNotEqual(self.rename(body, session="other"), first)

    def test_a_name_is_forgotten_when_marks_are(self):
        name = json.loads(self.rename(b'{"a":"/api/real/orders"}'))["a"]
        self.store.prune(time.time() + 1)
        self.assertIsNone(self.aliases.resolve(name))

    def test_a_page_with_everything_left_open_costs_no_time(self):
        for piece in (b"<!--", b"<script>", b"<a ", b"<", b"<!-- x -->", b"<div data-a = ", b"/api/a" * 9 + b"<!-- "):
            began = time.perf_counter()
            self.rename(piece * (1_000_000 // len(piece)), is_json=False)
            self.assertLess(time.perf_counter() - began, 5, piece)

    def test_which_parts_may_be_renamed(self):
        self.assertEqual(prefixes_from(" /api/, /internal/v1 "), ("/api/", "/internal/v1/"))
        self.assertEqual(prefixes_from(None), ())
        for bad in ("/", "api", "/a/../b", "/a?b", "//x"):
            with self.assertRaises(ValueError, msg=bad):
                prefixes_from(bad)


class EdgeTests(AliasCase):
    """Recon from one address, the exploit from another, through the whole edge."""

    def setUp(self):
        super().setUp()
        self.directives = DirectiveStore(self.tmp / "directives.db")
        self.addCleanup(self.directives.close)
        self.told, self.logged, self.reached = [], [], []
        self.edge = self.make(self.aliases)

    def make(self, aliases) -> Edge:
        edge = Edge("http://app.invalid", aliases=aliases, trusted_proxies=trusted_proxies("127.0.0.1"),
                    directive_feed=DirectiveFeed(self.directives, decoys=True), fake_app=FakeApp(lambda session: "0" * 16),
                    on_link=lambda link, request: self.told.append(link), on_request=self.logged.append, sleep=lambda seconds: None)
        edge._forward = self.app
        return edge

    def app(self, method, request, headers, body):
        self.reached.append(request["path"])
        if request["path"] == "/status":
            return Proxied(200, [("Content-Type", JSON), ("ETag", '"1"')], b'{"orders": "/api/real/orders"}')
        if request["path"] == "/page":
            return Proxied(200, [("Content-Type", HTML)], PAGE)
        if request["path"].startswith(REAL):
            return Proxied(200, [("Content-Type", JSON)], b'{"id": 7}')
        return Proxied(404, [("Content-Type", "text/plain")], b"no")

    def ask(self, who: str, path: str, edge: Edge | None = None, method: str = "GET", body: bytes = b"") -> Proxied:
        path, _, query = path.partition("?")
        request = {"path": path, "query": query, "ip": "127.0.0.1", "cf_ip": who, "ts": time.time()}
        return (edge or self.edge).handle(request, method, {}, body)

    def recon(self) -> str:
        """He gives himself away by his guesses, then finds the address."""
        for path in ("/admin", "/.env", "/.git/config", "/backup.zip", "/wp-login.php", "/api/internal", "/config.php", "/.aws/credentials"):
            self.ask(HE, path)
        return json.loads(self.ask(HE, "/status").body)["orders"]

    def test_the_exploit_leads_back_to_the_recon(self):
        name = self.recon()
        self.assertNotEqual(name, REAL)
        self.assertEqual(self.told, [])
        for _ in range(3):
            self.assertEqual(self.ask(HE_ELSEWHERE, f"{name}?id=1'", method="POST", body=b"x").body, b'{"id": 7}')
        link, = self.told
        self.assertEqual((link.slot, link.recon_session, link.exploit_session), ("alias", HE, HE_ELSEWHERE))
        self.assertEqual(self.reached[-1], REAL)
        self.assertEqual(self.logged[-1]["path"], REAL)       # every rule sees the real address

    def test_his_own_use_is_no_link(self):
        self.assertEqual(self.ask(HE, self.recon()).body, b'{"id": 7}')
        self.assertEqual(self.told, [])

    def test_a_renamed_answer_is_kept_by_no_cache(self):
        self.recon()
        headers = dict(self.ask(HE, "/status").headers)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotIn("ETag", headers)

    def test_a_visitor_gets_every_byte_as_it_was(self):
        self.recon()
        plain = self.make(None)
        for path in ("/status", "/page", REAL, "/nothing"):
            self.assertEqual(self.ask(VISITOR, path), self.ask(VISITOR, path, plain), path)

    def test_a_closed_path_is_closed_under_its_other_name_too(self):
        name = self.recon()
        self.directives.issue(Kind.BLOCK_PATH, REAL, 0, 600.0)
        self.edge.directive_feed.refresh()
        for path in (name, name + "/", name.upper()):
            self.reached.clear()
            self.ask(HE_ELSEWHERE, path)
            self.assertNotIn(REAL, self.reached)
        self.assertEqual(self.ask(HE_ELSEWHERE, name).status, 503)

    def test_in_the_fake_app_he_never_meets_the_real_name(self):
        name = self.recon()
        self.ask(HE, name)
        self.directives.issue(Kind.DECOY_CLIENT, HE, 0, 600.0)
        self.edge.directive_feed.refresh()
        self.reached.clear()
        self.assertEqual(self.ask(HE, name).body, b'{"id": 7}')        # what he was given there before
        for path in ("/", "/status", "/page", "/api/real"):
            self.assertNotIn(REAL.encode(), self.ask(HE, path).body, path)
        self.assertEqual(self.reached, [])

    def test_off_unless_asked_for(self):
        from mirage.__main__ import main
        with patch.dict(os.environ, {"HOME": str(self.tmp)}), patch("mirage.__main__.serve_edge") as serve, \
                patch("mirage.__main__.LinkageStore", side_effect=lambda *args: self.store), patch("builtins.print"):
            for given, wanted in (([], False), (["--alias", "/api/"], True)):
                with patch("sys.argv", ["mirage", "edge", "--upstream", "http://127.0.0.1:1", "--no-enforce", *given]):
                    main()
                self.assertIs(serve.call_args.args[0].aliases is not None, wanted)


if __name__ == "__main__":
    unittest.main()
