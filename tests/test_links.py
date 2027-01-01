"""Something only one client was given comes back from another address: the log says so,
the console shows it at both, one alert is raised, and nobody is treated differently."""
import json
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from mirage.__main__ import _announce_links, _request_logger
from mirage.agentbait import AgentBait
from mirage.agentlure import AgentLure
from mirage.aliases import Aliases
from mirage.attribution import attackers
from mirage.dashboard import render
from mirage.directives import normalize_client
from mirage.edge import Edge, Proxied, trusted_proxies
from mirage.engine import Engine
from mirage.incident import Incident
from mirage.links import MarkNote, Shared, involving, links, mark_note_of
from mirage.phrases import Phrasebook
from mirage.watermark import LinkageStore, Watermarker
from tests.test_actuator import ATTACKER, NOW, OFFICE, _hostile
from tests.test_watermark import app_model

HE, ELSEWHERE = "203.0.113.5", "198.51.100.7"


class EdgeNoteTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.log = Path(directory.name) / "log"
        self.store = LinkageStore(Path(directory.name) / "marks.db")
        self.addCleanup(self.store.close)
        self.marks, self.lure = Watermarker(app_model(), self.store), AgentLure(self.store)
        self.bait = AgentBait(self.store, Phrasebook(Path(directory.name) / "phrases.json"))
        self.told = []
        self.edge = Edge("http://app.invalid", watermarker=self.marks, agentlure=self.lure, agentbait=self.bait,
                         aliases=Aliases(self.store, ("/api/",)), trusted_proxies=trusted_proxies("127.0.0.1"),
                         on_link=lambda link, request: self.told.append(link), on_request=_request_logger(str(self.log)))
        self.edge._forward = lambda *args: Proxied(200, [("Content-Type", "text/plain")], b"ok")

    def ask(self, who: str, path: str = "/", **more) -> dict:
        path, _, query = path.partition("?")
        peer = {"ip": "127.0.0.1", "cf_ip": who} if "cookie" not in more else {"ip": who, "cf_ip": ""}
        self.edge.handle({"path": path, "query": query, "ts": time.time(), **peer, **more}, "GET", {}, b"")
        return json.loads(self.log.read_text().splitlines()[-1])

    def test_everything_we_hand_out_leads_back_to_whom_it_was_given(self):
        password = self.marks.plant(HE, "fake_config")
        name = json.loads(self.edge.aliases.rename(HE, b'{"a":"/api/orders"}', True))["a"]
        cases = {"fake_config": {"path": "/login", "body": f"password={password}"}, "alias": {"path": name},
                 "agent_beacon": {"path": self.bait.line_for(HE)[1]}, "agent_lure": {"path": self.lure.invite(HE)[1]}}
        for kind, request in cases.items():
            path = request.pop("path")
            self.assertEqual(mark_note_of(self.ask(ELSEWHERE, path, **request)), MarkNote(kind, HE), kind)
            self.assertIsNone(mark_note_of(self.ask(HE, path, **request)), kind)

    def test_every_use_is_in_the_log_but_said_aloud_once(self):
        password = self.marks.plant(HE, "fake_config")
        for _ in range(3):
            self.assertIn("mark", self.ask(ELSEWHERE, "/login", body=password))
        self.assertEqual(len(self.told), 1)
        self.assertNotIn(password, self.log.read_text())

    def test_a_session_known_by_its_cookie_is_named_by_address_never_by_the_cookie(self):
        self.ask(HE, cookie="sid=secret1")
        password = self.marks.plant("sid=secret1", "fake_config")
        self.assertEqual(mark_note_of(self.ask(ELSEWHERE, cookie="sid=2", body=password)), MarkNote("fake_config", HE))
        self.assertIsNone(mark_note_of(self.ask(HE, cookie="sid=3", body=password)))     # the same address, not another
        self.assertNotIn("secret1", self.log.read_text())

    def test_a_cookie_cannot_pass_for_someone_elses_address(self):
        victim = "192.0.2.77"
        self.edge.trusted_proxies = trusted_proxies("none")
        name = "cookie " + victim
        self.ask(HE, cookie=victim)
        password = self.marks.plant(name, "fake_config")
        self.assertEqual(mark_note_of(self.ask(ELSEWHERE, body=password, cookie="")), MarkNote("fake_config", HE))


class NoteTests(unittest.TestCase):
    def test_an_odd_note_is_none(self):
        good = {"src": ELSEWHERE, "mark": "alias", "mark_given_to": HE}
        self.assertEqual(mark_note_of(good), MarkNote("alias", HE))
        for odd in ({"mark": 1}, {"mark_given_to": None}, {"mark_given_to": "<b>"}, {"mark_given_to": ELSEWHERE}):
            self.assertIsNone(mark_note_of({**good, **odd}), odd)

    def test_it_is_read_from_the_log(self):
        records = [{"path": "/x", "ts": NOW + index, "src": ELSEWHERE, "mark": "alias", "mark_given_to": HE} for index in range(3)]
        engine = Engine()
        for record in records:
            engine.add(record)
        self.assertEqual(links(engine.incidents()), (Shared(ELSEWHERE, HE, ("alias",), 3, NOW, NOW + 2),))


def carrying(incident: Incident, owner: str, kind: str = "fake_config") -> Incident:
    requests = [replace(request, carried=MarkNote(kind, owner)) for request in incident.detection.requests]
    return replace(incident, detection=replace(incident.detection, requests=requests))


class ConsoleTests(unittest.TestCase):
    def setUp(self):
        self.owner = _hostile()
        user = _hostile(OFFICE)
        self.user = carrying(replace(user, detection=replace(user.detection, actor="actor 02")), ATTACKER)

    def test_both_sides_show_the_other(self):
        page = render([self.owner, self.user])
        self.assertIn(f"used what {ATTACKER} was given", page)
        self.assertIn(f"what he was given came back from {OFFICE}", page)
        self.assertEqual(page.count("<li>" + f"{OFFICE} came with the password from an invented settings file shown to {ATTACKER}"), 2)
        self.assertNotIn('class="same"', render([self.owner]))

    def test_an_unflagged_visitor_shows_it_too(self):
        verdict = replace(self.user.detection.verdict, is_attacker=False)
        calm = replace(self.user, detection=replace(self.user.detection, verdict=verdict), response=None)
        self.assertIn(f"used what {ATTACKER} was given", render([calm]))

    def test_a_strange_kind_is_not_repeated(self):
        page = render([carrying(self.user, ATTACKER, "<script>x")])
        self.assertNotIn("<script>x", page)
        self.assertIn("a value planted for", page)

    def test_one_alert_per_pair(self):
        told, seen = [], set()
        notifier = type("N", (), {"tell": lambda self, message, kind, **fields: told.append((message, kind, fields))})()
        for incidents in ([self.owner, self.user], [self.user], [self.owner], [self.user]):
            _announce_links(incidents, notifier, seen)
        self.assertEqual([kind for _, kind, _ in told], ["mark_reused"] * 2)       # again once it was gone from view
        self.assertEqual(told[0][2], {"address": OFFICE, "given_to": ATTACKER})

    def test_nobody_is_joined_to_an_attacker_by_it(self):
        with patch("mirage.attribution.distance", return_value=99.0):
            self.assertEqual({frozenset({ATTACKER}), frozenset({normalize_client(OFFICE)})}, set(attackers([self.owner, self.user])))

    def test_who_is_involved(self):
        link, = links([self.user])
        self.assertEqual((involving(ATTACKER, [link]), involving(OFFICE, [link]), involving("192.0.2.1", [link]), involving(None, [link])),
                         ((link,), (link,), (), ()))


if __name__ == "__main__":
    unittest.main()
