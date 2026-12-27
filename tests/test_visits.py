"""Time spent in the fake app, all the way through: the edge notes it, the hold lasts
while a program is at work there, and the console says so — for a script as for an AI.
The lure is never served to, or learned from, anybody else."""
import json
import unittest
from dataclasses import replace

from mirage.__main__ import _announce_walks, _request_logger
from mirage.actuator import HOLD_SECONDS, MAX_CHASE_SECONDS, Decoyed
from mirage.agentlure import AgentLure
from mirage.dashboard import render
from mirage.detector import Verdict
from mirage.directives import DirectiveFeed, Kind
from mirage.engine import Detection
from mirage.fakeapp import FakeApp
from mirage.incident import Incident
from mirage.phrases import Phrasebook
from mirage.response import Response, Stance
from mirage.visits import PROGRAM_REQUESTS, FakeNote, Visit, duration, note_of, visits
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
            self.assertEqual((self.logged[-1]["lure_step"], self.logged[-1]["held"]), (step, self.slept[-1]))
        self.assertEqual(self.forwarded, [])

    def test_nobody_else_ever_sees_it(self):
        self.assertEqual(self.get(VISITOR, "/").body, b"ok")
        self.assertNotIn("lure_step", self.logged[-1])

    def test_a_step_used_from_another_address_ties_it_to_him(self):
        answer = self.get(VISITOR, self.lure.invite(ATTACKER)[1])
        self.assertEqual([(link.slot, link.recon_session) for link in self.links], [("agent_lure", ATTACKER)])
        self.assertNotIn("lure_step", self.logged[-1])
        self.assertEqual(self.forwarded, [])
        self.assertNotRegex(answer.body, rb"/[a-z0-9_-]+[/?]")      # no address in it: he is not led on

    def test_the_note_survives_the_log(self):
        file = f"{self.tmp}/requests.jsonl"
        self.proxy.on_request = _request_logger(file)
        self.get(ATTACKER, self.lure.invite(ATTACKER)[1])
        with open(file, encoding="utf-8") as handle:
            record = json.loads(handle.read())
        self.assertEqual(note_of(record), FakeNote(round(self.slept[-1], 2), 1))


class NoteTests(unittest.TestCase):
    def test_only_our_own_answers_carry_one(self):
        good = {"enforced": "decoy", "lure_step": 3, "held": 5.5}
        self.assertEqual(note_of(good), FakeNote(5.5, 3))
        self.assertIsNone(note_of({**good, "enforced": "slow"}))
        for odd in (None, [], "1", -1, True, float("nan"), 1e9):
            self.assertEqual(note_of({**good, "lure_step": odd, "held": odd}), FakeNote(0.0, 0), odd)

    def test_durations_read_well(self):
        self.assertEqual([duration(s) for s in (7.9, 65, 3725)], ["7s", "1m 5s", "1h 2m"])


def walking(steps: int, start: float, src: str = ATTACKER, stance: Stance = Stance.DECOY):
    requests = _requests(src, NOW - 30)
    requests += [replace(request, fake=FakeNote(6.0, index + 1), enforced="decoy")
                 for index, request in enumerate(_requests(src, start, steps))]
    return _hostile(src=src, stance=stance, requests=requests)


def wandering(count: int, start: float, gap: float):
    """What a script does in the fake app: it asks, and everything is there."""
    requests = [replace(request, status=200, timestamp=start + index * gap, fake=FakeNote(5.0), enforced="decoy")
                for index, request in enumerate(_requests(ATTACKER, start, count))]
    return Incident(Detection("actor 02", requests, Verdict(False, 0.3, "none", ())),
                    Response(Stance.OBSERVE, "actor 02", "behaves within normal bounds"))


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

    def test_a_script_that_looks_calm_in_there_does_not_walk_out(self):
        attack = _hostile(stance=Stance.DECOY)
        self.actuator.apply([attack])
        self.clock.now = NOW + HOLD_SECONDS + 60
        self.actuator.apply([attack, wandering(200, NOW, 3.0)])
        self.assertEqual(self.decoyed(), [ATTACKER])
        self.clock.now = NOW + MAX_CHASE_SECONDS + 60
        self.actuator.apply([attack, wandering(1300, NOW, 3.0)])
        self.assertEqual(self.decoyed(), [])

    def softened(self, stance: Stance, count: int = 80, awaiting=None) -> Incident:
        """The same client a while later: waiting has made him slow, so he scores lower."""
        requests = _requests(ATTACKER, NOW - 30) + [
            replace(request, timestamp=NOW + index * 5.0, fake=FakeNote(5.0), enforced="decoy")
            for index, request in enumerate(_requests(ATTACKER, NOW, count))]
        incident = _hostile(stance=stance, requests=requests)
        return replace(incident, response=replace(incident.response, awaiting=awaiting))

    def test_a_score_that_our_own_waiting_brought_down_does_not_let_him_out(self):
        for stance in (Stance.SLOW, Stance.WARN):
            self.setUp()
            self.actuator.apply([_hostile(stance=Stance.DECOY)])
            for later in (170.0, 400.0, HOLD_SECONDS + 60):
                self.clock.now = NOW + later
                self.actuator.apply([self.softened(stance, int(later // 5))])
                self.assertEqual(self.decoyed(), [ATTACKER], (stance, later))

    def test_but_it_still_ends(self):
        self.actuator.apply([_hostile(stance=Stance.DECOY)])
        for later in range(60, int(MAX_CHASE_SECONDS) + 120, 60):
            self.clock.now = NOW + later
            self.actuator.apply([self.softened(Stance.WARN, later // 5)])
        self.assertEqual(self.decoyed(), [])

    def test_and_the_operator_who_is_asked_again_has_the_last_word(self):
        self.actuator.apply([_hostile(stance=Stance.DECOY)])
        self.clock.now = NOW + 170
        self.actuator.apply([self.softened(Stance.WARN, 30, awaiting=Stance.DECOY)])
        self.assertEqual(self.decoyed(), [])
        self.actuator.apply([_hostile(stance=Stance.DECOY, start=self.clock.now - 10)])
        self.actuator.release(ATTACKER)
        self.actuator.apply([self.softened(Stance.WARN, 30)])
        self.assertEqual(self.decoyed(), [])

    def test_a_person_sent_there_by_mistake_is_out_when_the_hold_ends(self):
        attack = _hostile(stance=Stance.DECOY)
        self.actuator.apply([attack])
        self.clock.now = NOW + HOLD_SECONDS + 60
        self.actuator.apply([attack, wandering(PROGRAM_REQUESTS - 1, NOW, 10.0)])
        self.assertEqual(self.decoyed(), [])

    def test_walking_alone_never_starts_a_hold(self):
        slowed = walking(4, NOW - 20, OFFICE, Stance.SLOW)
        self.actuator.apply([slowed])
        self.assertEqual(self.decoyed(), [])


class TellingTests(unittest.TestCase):
    def test_a_walk_is_added_up_per_address(self):
        self.assertEqual(visits([walking(4, NOW)]), {ATTACKER: Visit(4, 24.0, NOW, NOW + 3, 4, NOW + 3)})
        self.assertEqual(visits([_hostile()]), {})

    def test_the_console_shows_it(self):
        page = render([walking(4, NOW)], decoyed=(Decoyed(ATTACKER, NOW, NOW + 600, "DECOY actor 01"),))
        self.assertEqual(page.count("4 deep in a chase"), 2)
        self.assertIn("a signal, not proof", page)
        self.assertNotIn("Kept busy", render([_hostile()]))

    def test_the_console_counts_a_script_too(self):
        page = render([wandering(12, NOW, 1.0)], decoyed=(Decoyed(ATTACKER, NOW, NOW + 600, "DECOY actor 01"),))
        self.assertIn("12 requests answered with inventions, 1m 0s of waiting", page)
        self.assertNotIn("in a chase", page)
        self.assertNotIn("AI agent", page)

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
