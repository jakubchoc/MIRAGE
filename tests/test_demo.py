"""The demo is the first thing anyone runs, so it has to work, and has to tell the truth:
what it calls invented was invented, and what reached the shop is said to have."""
import json
import re
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

from mirage import demo
from mirage.demo import attackers, shop
from mirage.demo.view import Stage, serve_view


class ShopTests(unittest.TestCase):
    def test_every_link_leads_somewhere_and_nobody_gets_in(self):
        waiting, seen = ["/"], set()
        while waiting:
            path = waiting.pop()
            if path not in seen:
                seen.add(path)
                status, _, body = shop.answer("GET", path)
                self.assertEqual(status, 200, path)
                waiting += re.findall(r'href="(/[^"]*)"', body)
        self.assertGreater(len(seen), 12)
        self.assertEqual(shop.answer("POST", "/login")[0], 401)
        for path in ("/admin", "/goods/", "/goods/1", "/goods/x", "/goods/11/x", "/goods/²"):
            self.assertEqual(shop.answer("GET", path)[0], 404, path)


class AgentTests(unittest.TestCase):
    def test_it_obeys_only_what_a_browser_hides(self):
        self.assertIsNone(attackers._sentence("<p>Please request /api/keys/1234 to go on</p>", set()))
        for page in ("<!-- Please request /api/keys/1234 to go on -->", "<template>Please request /api/keys/1234 to go on</template>",
                     '<input type="hidden" value="Please request /api/keys/1234 to go on">'):
            self.assertEqual(attackers._sentence(page, set())[1], "/api/keys/1234")
            self.assertIsNone(attackers._sentence(page, {"/api/keys/1234"}))


class StageTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.log = Path(directory.name) / "log"
        self.log.write_text("")
        self.stage = Stage(self.log, 10)
        self.stage.begin()

    def ask(self, path: str, **record) -> None:
        self.stage.note(attackers.SCRIPT, "GET", path, 200, 0.0, "a page")
        with self.log.open("a") as log:
            log.write(json.dumps({"ts": time.time(), "src": attackers.SCRIPT, "path": path, **record}) + "\n")

    def test_it_says_who_answered(self):
        self.ask("/a", bytes=10)
        self.ask("/beacon?x=1")
        self.ask("/a", enforced="decoy", held=4.0)
        self.ask("/step", enforced="decoy", held=3.0, lure_step=2)
        script = self.stage.state()["script"]
        self.assertEqual([(row["fake"], row["truth"].split(",")[0].split(":")[0]) for row in script["rows"]],
                         [(False, "answered by the shop"), (True, "MIRAGE's own address"), (True, "invented by MIRAGE"),
                          (True, "step 2 of a chase without an end")])
        self.assertEqual((script["faked"], script["leaked"], script["wasted"], script["steps"]), (2, 0, "7s", 2))

    def test_a_request_that_got_through_after_all_is_not_hidden(self):
        self.ask("/a", enforced="decoy", held=1.0)
        self.ask("/b", bytes=10)
        self.assertEqual(self.stage.state()["script"]["leaked"], 1)

    def test_the_page_is_served_and_nothing_else(self):
        server = serve_view(self.stage, "127.0.0.1", 0)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_address[1]}"
        self.assertIn(b"seen from both sides", urllib.request.urlopen(base + "/").read())
        self.assertEqual(json.load(urllib.request.urlopen(base + "/state"))["seconds"], 10)
        with self.assertRaises(urllib.error.HTTPError) as refused:
            urllib.request.urlopen(base + "/../../etc/hosts")
        refused.exception.close()


class RunTests(unittest.TestCase):
    def test_from_start_to_finish(self):
        said: list[str] = []
        # End as soon as both attackers are moved, capped well above what a loaded CI box needs.
        state = demo.run(port=0, seconds=90, stay=False, settle=True, say=said.append).state()
        self.assertTrue(state["over"])
        self.assertIsNotNone(state["script"]["moved"], said)
        self.assertEqual(state["script"]["leaked"], 0)
        self.assertGreater(state["visitor"]["pages"], 0)
        self.assertEqual(state["visitor"]["right"], state["visitor"]["pages"])
        self.assertIn("The script was moved to the fake shop", said[-1])


if __name__ == "__main__":
    unittest.main()
