"""An AI attacker who walks the lure, all the way through: the edge serves him the
chase and notes it, the hold lasts while he walks, and the console and one alert say so.
It is never served to, or learned from, anybody else."""
import json
import unittest
from dataclasses import replace

from mirage.__main__ import _announce_walks, _request_logger
from mirage.actuator import HOLD_SECONDS, MAX_CHASE_SECONDS, Decoyed
from mirage.agentlure import AgentLure
from mirage.dashboard import render
from mirage.directives import DirectiveFeed, Kind
from mirage.fakeapp import FakeApp
from mirage.phrases import Phrasebook
from mirage.response import Stance
from mirage.walks import LureNote, Walk, duration, note_of, walks
from mirage.watermark import LinkageStore
from tests.test_actuator import ATTACKER, NOW, OFFICE, ActuatorCase, _hostile, _requests
from tests.test_edge_enforcement import VISITOR, EnforcementCase, _request


class EdgeWalkTests(EnforcementCase):
    def setUp(self):
        super().setUp()
        store = LinkageStore(f"{self.tmp}/lure.db")
        self.addCleanup(store.close)
        self.lure = AgentLure(store, Phrasebook(f"{self.tmp}/phrases.json"))
        self.proxy = self.edge()
        self.proxy.fake_app = FakeApp(lambda session: "0" * 16, self.lure)
        self.proxy.agentlure = self.lure
        self.proxy.directive_feed = DirectiveFeed(self.store, decoys=True)
        self.links = []
        self.proxy.on_link = lambda link, request: self.links.append(link)
        self.store.issue(Kind.DECOY_CLIENT, ATTACKER, 0, 600.0)
        self.slow(ATTACKER, edge=self.proxy)

    def get(self, address: str, target: str):
        path, _, query = target.partition("?")
        return self.proxy.handle({**_request(address, path), "query": query}, "GET", {}, b"")

    def test_he_is_led_on_step_after_step_and_the_log_keeps_count(self):
        page = self.get(ATTACKER, "/").body.decode()
        path = self.lure.invite(ATTACKER)[1]
        self.assertIn(path, page)
        for step in range(1, 5):
            answer = self.get(ATTACKER, path)
            path = self.lure.advance({"path": path.partition("?")[0], "query": path.partition("?")[2]},
                                     ATTACKER).next_path
            self.assertIn(path, answer.body.decode())
            self.assertEqual(self.logged[-1]["lure"], {"step": step, "held": self.slept[-1]})
        self.assertEqual(self.forwarded, [])

    def test_nobody_else_ever_sees_it(self):
        self.assertEqual(self.get(VISITOR, "/").body, b"ok")
        self.assertNotIn("lure", self.logged[-1])

    def test_a_step_used_from_another_address_ties_it_to_him(self):
        answer = self.get(VISITOR, self.lure.invite(ATTACKER)[1])
        self.assertEqual([(link.slot, link.recon_session) for link in self.links], [("agent_lure", ATTACKER)])
        self.assertNotIn("lure", self.logged[-1])
        self.assertEqual(self.forwarded, [])
        self.assertNotIn(b"/", answer.body)          # he is not led on

    def test_the_note_survives_the_log(self):
        file = f"{self.tmp}/requests.jsonl"
        self.proxy.on_request = _request_logger(file)
        self.get(ATTACKER, self.lure.invite(ATTACKER)[1])
        with open(file, encoding="utf-8") as handle:
            record = json.loads(handle.read())
        self.assertEqual(note_of(record).step, 1)


class NoteTests(unittest.TestCase):
    def test_only_our_own_answers_carry_one(self):
        good = {"enforced": "decoy", "lure": {"step": 3, "held": 5.5}}
        self.assertEqual(note_of(good), LureNote(3, 5.5))
        self.assertIsNone(note_of({**good, "enforced": "slow"}))
        for lure in (None, [], "x", {}, {"step": 0, "held": 1}, {"step": True, "held": 1}, {"step": 1, "held": -1},
                     {"step": 1, "held": float("nan")}, {"step": 1, "held": 1e9}, {"step": "1", "held": 1}):
            self.assertIsNone(note_of({**good, "lure": lure}), lure)

    def test_durations_read_well(self):
        self.assertEqual([duration(s) for s in (7.9, 65, 3725)], ["7s", "1m 5s", "1h 2m"])


def walking(steps: int, start: float, src: str = ATTACKER, stance: Stance = Stance.DECOY):
    requests = _requests(src, NOW - 30)
    requests += [replace(request, lure=LureNote(index + 1, 6.0), enforced="decoy")
                 for index, request in enumerate(_requests(src, start, steps))]
    return _hostile(src=src, stance=stance, requests=requests)


class HoldTests(ActuatorCase):
    def decoyed(self) -> list[str]:
        return [entry.address for entry in self.actuator.decoyed()]

    def test_walking_keeps_him_in_the_fake_app_but_not_for_ever(self):
        self.actuator.apply([_hostile(stance=Stance.DECOY)])
        self.clock.now = NOW + HOLD_SECONDS + 60
        self.actuator.apply([walking(4, self.clock.now - 20)])
        self.assertEqual(self.decoyed(), [ATTACKER])
        self.clock.now = NOW + MAX_CHASE_SECONDS + 60
        self.actuator.apply([walking(4, self.clock.now - 20)])
        self.assertEqual(self.decoyed(), [])

    def test_walking_alone_never_starts_a_hold(self):
        slowed = walking(4, NOW - 20, OFFICE, Stance.SLOW)
        self.actuator.apply([slowed])
        self.assertEqual(self.decoyed(), [])


class TellingTests(unittest.TestCase):
    def test_a_walk_is_added_up_per_address(self):
        self.assertEqual(walks([walking(4, NOW)]), {ATTACKER: Walk(4, 24.0, NOW, NOW + 3)})
        self.assertEqual(walks([_hostile()]), {})

    def test_the_console_shows_it(self):
        page = render([walking(4, NOW)], decoyed=(Decoyed(ATTACKER, NOW, NOW + 600, "DECOY actor 01"),))
        self.assertEqual(page.count("4 steps into a chase"), 2)
        self.assertIn("a signal, not proof", page)
        self.assertNotIn("into a chase", render([_hostile()]))

    def test_one_alert_per_walk_and_none_for_a_crawler(self):
        told: list[str] = []

        class Told:
            def tell(self, message, kind, **fields):
                told.append(kind)

        seen: set[str] = set()
        _announce_walks([walking(2, NOW)], Told(), seen)
        self.assertEqual(told, [])
        for steps in (3, 4, 5):
            _announce_walks([walking(steps, NOW)], Told(), seen)
        self.assertEqual(told, ["lure_walked"])


if __name__ == "__main__":
    unittest.main()
