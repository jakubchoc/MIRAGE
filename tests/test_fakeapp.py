"""A decoyed attacker is answered by the fake app — believably, consistently,
with nothing real in it — and the real app never hears from him."""
import json
import re
import unittest

from mirage.actuator import RELEASE_SECONDS, Actuator, FakeAppUse, Outcome, Enforcement
from mirage.dashboard import render
from mirage.directives import CAN_DECOY, CAN_SLOW, DirectiveFeed, DirectiveStore, Kind
from mirage.edge import Edge, Proxied
from mirage.fakeapp import FakeApp, _invented
from mirage.response import Stance
from mirage.variety import Dice
from mirage.watermark import Link
from tests.test_actuator import ATTACKER, NOW, OFFICE, ActuatorCase, _benign, _hostile
from tests.test_console_guard import TOKEN, ConsoleCase
from tests.test_edge_enforcement import VISITOR, EnforcementCase, _request

MARK = "0123456789abcdef"


def fake() -> FakeApp:
    return FakeApp(lambda session: MARK)


def ask(app: FakeApp, path: str, method: str = "GET", client: str = ATTACKER, accept: str = "", served=()):
    return app.answer(client, "session", method, path, accept, served)


class ContentTests(unittest.TestCase):
    PATHS = ("/", "/api/orders", "/api/orders/7", "/login", "/admin", "/.env", "/config.json", "/nope", "/api/orders?x=1")

    def test_asking_twice_gives_the_same_answer(self):
        app = fake()
        for path in self.PATHS:
            self.assertEqual(ask(app, path), ask(app, path), path)

    def test_another_client_or_attack_sees_something_else(self):
        app = fake()
        mine = ask(app, "/api/orders").body
        self.assertNotEqual(mine, ask(app, "/api/orders", client=OFFICE).body)
        self.assertNotEqual(mine, ask(fake(), "/api/orders").body)

    def test_a_record_reads_the_same_in_the_list_and_alone(self):
        for _ in range(20):
            app = fake()
            answer = json.loads(ask(app, "/api/orders").body)
            records = answer if isinstance(answer, list) else next(v for v in answer.values() if isinstance(v, list))
            self.assertEqual(json.loads(ask(app, f"/api/orders/{records[3]['id']}").body), records[3])

    def test_the_left_behind_configuration_carries_the_mark(self):
        for path in ("/.env", "/.env.production", "/config.json", "/app/settings.yml", "/credentials", "/%2eenv"):
            answer = ask(fake(), path)
            self.assertEqual(answer.status, 200, path)
            self.assertIn(MARK.encode(), answer.body, path)
        json.loads(ask(fake(), "/config.json").body)

    def test_nothing_in_an_answer_names_the_trick(self):
        for path in self.PATHS * 20:
            text = ask(fake(), path).body.decode().lower()
            for word in ("decoy", "mirage", "fake", "honey", "trap", "invalid/", ".invalid"):
                self.assertNotRegex(text, rf"(?<![a-z0-9]){re.escape(word)}", path)

    def test_nobody_logs_in(self):
        for path in ("/login", "/api/login", "/rest/user/login", "/oauth/token"):
            self.assertEqual(ask(fake(), path, "POST").status, 401, path)
        self.assertIn(b"<form", ask(fake(), "/admin").body)

    def test_a_guess_misses_as_it_would_in_an_app(self):
        self.assertEqual(ask(fake(), "/logo.png").status, 404)
        json.loads(ask(fake(), "/api/a/b/c").body)

    def test_a_word_list_comes_back_with_finds_that_mean_nothing(self):
        guesses = [f"/{word}{number}" for word in ("backup", "old", "test", "private") for number in range(100)]
        finds = []
        for _ in range(12):
            app = fake()
            found = {guess for guess in guesses if ask(app, guess).status != 404}
            self.assertEqual(found, {guess for guess in guesses if ask(app, guess).status != 404})   # asked again
            self.assertTrue(0.01 < len(found) / len(guesses) < 0.3, len(found))
            finds.append(frozenset(found))
        self.assertEqual(len(set(finds)), 12)

    def test_a_crawler_never_reaches_the_end(self):
        for _ in range(12):
            app, waiting, seen = fake(), ["/"], set()
            while len(seen) < 300:
                path = waiting.pop(0)                       # raises when there is nothing left to follow
                if path in seen:
                    continue
                seen.add(path)
                answer = ask(app, path)
                self.assertEqual(answer.status, 200, path)
                waiting += re.findall(r'<a href="([^"]+)"', answer.body.decode())

    def test_an_invented_address_belongs_to_one_attack(self):
        for _ in range(20):
            app = fake()
            link = re.findall(r'<a href="(/[^"]*\d{4,}[^"]*)"', ask(app, "/").body.decode())[0]
            mine, digit = app._episodes.of(ATTACKER), re.search(r"\d", link).group()
            self.assertTrue(_invented(mine, link), link)
            self.assertFalse(_invented(mine, link.replace(digit, "7" if digit != "7" else "8", 1)), link)
            self.assertFalse(_invented(Dice(), link), link)

    def test_paths_he_was_already_served_go_on_existing(self):
        app = fake()
        self.assertEqual(ask(app, "/about", served=["/about", "/shop/cart?id=3"]).status, 200)
        self.assertEqual(ask(app, "/shop/cart").status, 200)
        self.assertIn(b'href="/shop/cart"', ask(app, "/").body)
        # fixed when he arrives: what he asks for afterwards does not come true by asking
        self.assertTrue(any(ask(app, f"/later{number}", served=[f"/later{number}"]).status == 404 for number in range(20)))

    def test_what_he_sends_comes_back_escaped(self):
        nasty = '/a"><b x=1>'
        body = ask(fake(), nasty, served=[nasty]).body + ask(fake(), "/", served=[nasty]).body
        self.assertNotIn(b"<b x", body)

    def test_odd_requests_do_not_break_it(self):
        for path in ("", "//", "/%ff%fe", "/" + "a" * 9000, "/api//", "/api/orders/" + "9" * 400, "/\udcff"):
            for method in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
                self.assertIn(ask(fake(), path, method).status, (200, 201, 204, 401, 403, 404), (method, path[:20]))


class EdgeDecoyTests(EnforcementCase):
    def decoying(self, **options) -> Edge:
        edge = self.edge()
        edge.fake_app = FakeApp(lambda session: edge.watermarker.plant(session, "fake_config"))
        edge.directive_feed = DirectiveFeed(self.store, decoys=True, **options)
        return edge

    def send(self, edge: Edge, address: str, path: str, method: str = "GET", **headers) -> Proxied:
        return edge.handle(_request(address, path), method, headers, b"")

    def decoy(self, edge: Edge, address: str = ATTACKER) -> None:
        self.store.issue(Kind.DECOY_CLIENT, address, 0, 600.0)
        edge.directive_feed.refresh()

    def test_the_real_app_never_hears_from_him_and_others_are_untouched(self):
        edge = self.decoying()
        self.decoy(edge)
        for path in ("/", "/api/orders", "/.env", "/login", "/nope"):
            for method in ("GET", "POST", "DELETE"):
                self.send(edge, ATTACKER, path, method)
        self.assertEqual(self.forwarded, [])
        self.assertEqual(self.send(edge, VISITOR, "/").body, b"ok")
        self.assertEqual(len(self.forwarded), 1)

    def test_he_goes_back_when_it_ends(self):
        edge = self.decoying()
        self.decoy(edge)
        self.assertNotEqual(self.send(edge, ATTACKER, "/").body, b"ok")
        self.store.revoke(Kind.DECOY_CLIENT, ATTACKER)
        edge.directive_feed.refresh()
        self.assertEqual(self.send(edge, ATTACKER, "/").body, b"ok")

    def test_it_ends_by_itself_even_if_the_feed_stalls(self):
        now = [1000.0]
        store = DirectiveStore(f"{self.tmp}/other.db", clock=lambda: now[0])
        self.addCleanup(store.close)
        feed = DirectiveFeed(store, clock=lambda: now[0], decoys=True)
        store.issue(Kind.DECOY_CLIENT, ATTACKER, 0, 60.0)
        feed.refresh()
        self.assertTrue(feed.decoyed(ATTACKER))
        now[0] += 61
        self.assertFalse(feed.decoyed(ATTACKER))

    def test_the_log_says_it_was_us(self):
        edge = self.decoying()
        self.decoy(edge)
        self.send(edge, ATTACKER, "/.env")
        self.assertEqual((self.logged[-1]["enforced"], self.logged[-1]["status"]), ("decoy", 200))
        self.assertNotIn("answer", self.logged[-1])

    def test_a_decoyed_client_who_is_slowed_still_waits(self):
        edge = self.decoying()
        self.decoy(edge)
        self.slow(ATTACKER, edge=edge)
        self.send(edge, ATTACKER, "/")
        self.assertEqual(self.forwarded, [])
        self.assertEqual(len(self.slept), 1)
        self.assertTrue(2.4 <= self.slept[0] <= 8.0, self.slept)    # never the same wait twice
        self.assertEqual(self.logged[-1]["enforced"], "decoy")

    def test_the_apps_signature_stays(self):
        edge = self.decoying()
        edge._response_headers({"Server": "nginx", "X-Powered-By": "Express", "Set-Cookie": "sid=real"}.items())
        self.decoy(edge)
        headers = dict(self.send(edge, ATTACKER, "/").headers)
        self.assertEqual((headers["Server"], headers["X-Powered-By"]), ("nginx", "Express"))
        self.assertNotIn("Set-Cookie", headers)
        self.assertEqual(headers["Cache-Control"], "no-store")

    def test_the_password_from_the_fake_configuration_ties_another_address_to_him(self):
        edge = self.decoying()
        links: list[tuple[Link, dict]] = []
        edge.on_link = lambda link, request: links.append((link, request))
        self.decoy(edge)
        body = self.send(edge, ATTACKER, "/.env").body.decode()
        mark = edge.watermarker.plant(ATTACKER, "fake_config")
        self.assertIn(mark, body)
        self.send(edge, VISITOR, f"/internal/{mark}")
        self.assertEqual([(link.recon_session, link.slot) for link, _ in links], [(ATTACKER, "fake_config")])
        self.assertEqual(self.forwarded, [])

    def test_an_edge_that_may_not_act_on_addresses_decoys_nobody(self):
        edge = self.decoying(slows=False)
        self.decoy(edge)
        self.assertEqual(self.send(edge, ATTACKER, "/").body, b"ok")
        self.assertFalse(self.store.enforcer_seen(CAN_DECOY))

    def test_a_decoying_edge_needs_a_fake_app(self):
        with self.assertRaises(ValueError):
            Edge(upstream="http://x.invalid", trusted_proxies=(), directive_feed=DirectiveFeed(self.store, decoys=True))


class DecisionTests(ActuatorCase):
    def decoyed(self) -> list[str]:
        return [entry.address for entry in self.actuator.decoyed()]

    def use(self, incident) -> FakeAppUse | None:
        return self.actuator.outcome(incident).fake_app

    def test_only_a_cleared_decoy_goes_to_the_fake_app(self):
        slowed = _hostile(src=OFFICE, actor="actor 02")
        decoyed = _hostile(stance=Stance.DECOY)
        self.actuator.apply([decoyed, slowed])
        self.assertEqual(self.decoyed(), [ATTACKER])
        self.assertIsNone(self.use(slowed))
        self.assertEqual(self.use(decoyed), FakeAppUse.NO_EDGE)
        self.store.beat(CAN_SLOW, CAN_DECOY)
        self.actuator.apply([decoyed, slowed])
        self.assertEqual(self.use(decoyed), FakeAppUse.ACTIVE)

    def test_an_address_with_normal_traffic_is_never_decoyed(self):
        self.actuator.apply([_hostile(stance=Stance.DECOY), _benign(ATTACKER, NOW - 20)])
        self.assertEqual(self.decoyed(), [])

    def test_calm_traffic_we_answered_ourselves_is_no_proof_of_innocence(self):
        self.actuator.apply([_hostile(stance=Stance.DECOY), _benign(ATTACKER, NOW - 20, enforced="decoy")])
        self.assertEqual(self.decoyed(), [ATTACKER])

    def test_it_ends_with_the_decision(self):
        self.actuator.apply([_hostile(stance=Stance.DECOY)])
        self.actuator.apply([_hostile(stance=Stance.SLOW)])
        self.assertEqual(self.decoyed(), [])
        self.assertEqual(self.held(), {ATTACKER: 8.0})

    def test_a_released_address_is_left_alone_for_a_day_also_after_a_restart(self):
        incident = _hostile(stance=Stance.DECOY)
        self.actuator.apply([incident])
        self.assertTrue(self.actuator.release(ATTACKER))
        self.assertEqual(self.decoyed(), [])
        for actuator in (self.actuator, Actuator(self.store, clock=self.clock)):
            actuator.apply([incident])
            self.assertEqual(actuator.decoyed(), ())
            self.assertEqual(actuator.outcome(incident).fake_app, FakeAppUse.RELEASED)
        self.assertEqual(self.held(), {ATTACKER: 8.0})          # slowing is a separate decision
        self.clock.now += RELEASE_SECONDS + 1
        self.actuator.apply([_hostile(stance=Stance.DECOY, start=self.clock.now - 30)])
        self.assertEqual(self.decoyed(), [ATTACKER])

    def test_releasing_nonsense_does_nothing(self):
        for address in ("", "not an address", OFFICE):
            self.assertFalse(self.actuator.release(address))


class ConsoleTests(ConsoleCase):
    def setUp(self):
        super().setUp()
        self.actuator = Actuator(self.store)
        from mirage.server import _make_handler, allowed_hosts
        self.server.RequestHandlerClass = _make_handler(
            self.engine, None, None, approvals=self.ledger, actuator=self.actuator,
            hosts=allowed_hosts("127.0.0.1"), token=TOKEN, closures=self.closures)
        self.store.issue(Kind.DECOY_CLIENT, ATTACKER, 0, 600.0, "DECOY actor 01")

    def test_the_console_shows_him_and_lets_him_out(self):
        page = self.call("GET", "/")[2]
        self.assertIn("In the fake app (1)", page)
        self.assertIn(f"<code>{ATTACKER}</code>", page)
        self.assertEqual(self.call("POST", "/decoy/release", f"address={ATTACKER}")[0], 403)
        self.assertEqual(len(self.actuator.decoyed()), 1)
        self.assertEqual(self.call("POST", "/decoy/release", f"csrf={TOKEN}&address={ATTACKER}")[0], 303)
        self.assertEqual(self.actuator.decoyed(), ())
        self.assertNotIn("In the fake app", self.call("GET", "/")[2])

    def test_the_card_says_what_happened(self):
        incident = _hostile(stance=Stance.DECOY)
        for use, words in ((FakeAppUse.ACTIVE, "Sent to the fake app"), (FakeAppUse.NO_EDGE, "MIRAGE_FAKE_APP=off"),
                           (FakeAppUse.RELEASED, "back to the real app"), (FakeAppUse.UNAVAILABLE, "could not be handed")):
            outcome = Outcome(Enforcement.ENFORCED, (ATTACKER,), 8.0, NOW, use)
            self.assertIn(words, render([incident], enforcement={"actor 01": outcome}), use)


if __name__ == "__main__":
    unittest.main()
