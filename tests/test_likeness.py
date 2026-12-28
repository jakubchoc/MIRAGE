"""For someone who was browsing the real app a moment ago, the fake one must be the same
site. And nobody may get from it what he was not given before."""
import json
import re
import unittest

from mirage.directives import DirectiveFeed, Kind
from mirage.edge import Edge, Proxied
from mirage.fakeapp import FakeApp
from mirage.seen import Given, Seen
from tests.test_edge_enforcement import EnforcementCase, _request

CLIENT = "203.0.113.9"
NAMES = ("Hrnek Modřenka", "Talíř Vlnka", "Konvička Lípa", "Miska Podzim", "Váza Kopretina")
HEAD = '<html lang="cs"><head><title>{0} | Hlína</title><link rel="stylesheet" href="/s.css"></head><body><header><b>Hlína</b>' \
       '<a href="/zbozi">Zboží</a><a href="/o-nas">O nás</a><a href="/prihlaseni">Přihlášení</a></header><main><h1>{0}</h1>'
FOOT = '</main><footer>© 2026 Hlína</footer><script>state={"csrf":"REALSECRET"}</script></body></html>'


def html_page(title: str, content: str) -> bytes:
    return (HEAD.format(title) + content + FOOT).encode()


def cards() -> str:
    return "".join(f'<div class="card"><h2><a href="/zbozi/{12 + 7 * index}">{name}</a></h2><p class="note">Točeno ručně, kus {name[0]}.</p>'
                   f'<p class="price">{190 + 85 * index} Kč</p></div>' for index, name in enumerate(NAMES))


def given(path: str, body: bytes, kind: str = "text/html; charset=utf-8", status: int = 200, method: str = "GET",
          query: str = "") -> Given:
    return Given(path, query, method, status, (("Content-Type", kind), ("Server", "nginx"), ("X-Own", "1")), body)


LISTING = given("/zbozi", html_page("Zboží", cards()))
ITEM = given("/zbozi/19", html_page("Talíř Vlnka", '<div class="big"></div><p class="note">Točeno ručně, kus T.</p><p class="price">275 Kč</p>'))
STYLE = given("/s.css", b"body{color:red}", "text/css")
MISS = given("/neni-tu", html_page("Nenalezeno", "<p>Adresu /neni-tu neznáme.</p>"), status=404)
RECORDS = given("/api/zbozi", json.dumps({"polozky": [{"id": 12 + 7 * index, "nazev": name, "cena": 190 + 85 * index}
                                                      for index, name in enumerate(NAMES)]}).encode(), "application/json")
SITE = (LISTING, ITEM, STYLE, MISS, RECORDS)


class SiteTests(unittest.TestCase):
    def setUp(self):
        self.app = FakeApp(lambda session: "0123456789abcdef")

    def ask(self, path: str, method: str = "GET", query: str = "", site=SITE, **options):
        return self.app.answer(CLIENT, "s", method, path, options.pop("accept", "text/html"), (), query, site, **options)

    def test_what_he_has_seen_stays_byte_for_byte(self):
        for one in (LISTING, ITEM, STYLE, RECORDS):
            answer = self.ask(one.path)
            self.assertEqual((answer.status, answer.body), (200, one.body), one.path)
            self.assertIn(("X-Own", "1"), answer.headers)

    def test_a_page_he_has_not_seen_has_the_same_frame(self):
        for path in ("/zbozi/26", "/o-nas", "/prihlaseni"):
            answer = self.ask(path)
            text = answer.body.decode()
            self.assertEqual(answer.status, 200, path)
            self.assertIn('<link rel="stylesheet" href="/s.css">', text)
            self.assertIn(re.search(r"<header>.*?</header>", LISTING.body.decode()).group(), text)
            self.assertIn("<footer>© 2026 Hlína</footer>", text)

    def test_its_title_is_the_text_of_the_link_that_led_there(self):
        text = self.ask("/zbozi/26").body.decode()
        self.assertIn("<title>Konvička Lípa | Hlína</title>", text)
        self.assertIn("<h1>Konvička Lípa</h1>", text)

    def test_what_a_list_said_about_an_item_stays_true_on_its_page(self):
        self.assertIn("360 Kč", self.ask("/zbozi/26").body.decode())
        for _ in range(30):
            self.setUp()
            listing = self.ask("/zbozi", query="strana=2").body.decode()
            for link, name, price in re.findall(r'<a href="([^"]+)">([^<]+)</a></h2>.*?<p class="price">([^<]+)</p>', listing):
                item = self.ask(link).body.decode()
                self.assertIn(f"<h1>{name}</h1>", item)
                if "note" in item:
                    self.assertIn(f'<p class="price">{price}</p>', item, link)

    def test_nothing_that_ran_or_was_secret_is_carried_over(self):
        for path in ("/zbozi/26", "/zbozi/9999", "/o-nas", "/prihlaseni"):
            answer = self.ask(path)
            if answer.status == 200:        # a 404 is the one he got, his own token in it
                self.assertNotIn("<script", answer.body.decode())
                self.assertNotIn("REALSECRET", answer.body.decode())

    def test_a_sign_in_has_a_form_in_the_language_of_the_site_and_never_works(self):
        text = self.ask("/prihlaseni").body.decode()
        self.assertIn('type="password"', text)
        self.assertIn("Heslo", text)
        answer = self.ask("/prihlaseni", "POST")
        self.assertEqual(answer.status, 401)
        self.assertIn("<header>", answer.body.decode())

    def test_a_missing_page_is_missing_the_way_this_app_says_it(self):
        misses = [answer for number in range(40) if (answer := self.ask(f"/tajne<{number}>")).status == 404]
        self.assertGreater(len(misses), 20)
        self.assertIn("Adresu /tajne&lt;", misses[0].body.decode())
        self.assertNotIn("/neni-tu", misses[0].body.decode())

    def test_records_have_the_shape_and_the_facts_he_knows(self):
        self.assertEqual(json.loads(self.ask("/api/zbozi/26").body), {"id": 26, "nazev": "Konvička Lípa", "cena": 360})
        other = json.loads(self.ask("/api/zbozi/777").body)
        self.assertEqual((set(other), other["id"]), ({"id", "nazev", "cena"}, 777))
        self.assertIn(other["nazev"], NAMES)
        self.assertEqual(self.ask("/api/zbozi/777").body, self.ask("/api/zbozi/777").body)

    def test_the_site_does_not_end(self):
        waiting, seen = ["/zbozi"], set()
        while len(seen) < 200:
            path = waiting.pop(0)
            if path not in seen:
                seen.add(path)
                waiting += re.findall(r'<a href="(/[^"]+)"', self.ask(path, query="x=1").body.decode())

    def test_an_app_drawn_by_scripts_keeps_its_page(self):
        shell = given("/", b'<html><head><title>App</title></head><body><app-root></app-root><script src="/m.js"></script></body></html>')
        for path in ("/", "/admin", "/anything"):
            self.assertEqual(self.ask(path, site=(shell,)).body, shell.body)

    def test_someone_who_has_only_seen_errors_still_finds_a_site(self):
        refused = given("/x.bak", html_page("Nenalezeno", "<p>Adresu /x.bak neznáme.</p>"), status=404)
        for _ in range(20):
            self.setUp()
            waiting, seen = ["/"], set()
            while len(seen) < 60:
                path = waiting.pop(0)
                if path in seen:
                    continue
                seen.add(path)
                answer = self.ask(path, site=(refused,))
                text = answer.body.decode()
                self.assertEqual(answer.status, 200, path)
                self.assertIn("<header><b>Hlína</b>", text)
                self.assertNotIn("neznáme", text)
                waiting += re.findall(r'<a href="(/[^"]+)"', text)
            self.assertIn('type="password"', self.ask("/prihlaseni", site=(refused,)).body.decode())
            self.assertEqual(self.ask("/s.css", site=(refused,)).status, 200)
            misses = [self.ask(f"/y{number}.bak", site=(refused,)).status for number in range(30)]
            self.assertGreater(misses.count(404), 15)

    def test_a_copy_in_his_browser_stays_good(self):
        self.assertEqual(self.ask("/other.css", has_copy=True).status, 304)

    def test_a_forgotten_configuration_still_waits_for_him(self):
        self.assertIn(b"0123456789abcdef", self.ask("/.env").body)

    def test_odd_pages_do_not_break_it(self):
        odd = (b"", b"<", b"<a href=//x>y</a><h1>", b"<main><h1>a</h1>" + b"<div>" * 3000, b"\xff\xfe<p>x", b"</p></div></html>",
               b"<a href='http://[bad'>x</a><a href=/n/1>one</a>" * 3 + b"<h1>t</h1><p>a b c</p></main>")
        for body in odd:
            for path in ("/x", "/n/2", "/login", "/", "/api/n/%C2%B2", "/n/²", "/api/orders/²"):
                for method in ("GET", "POST", "HEAD"):
                    self.ask(path, method, site=(given("/n/1", body), given("/api/n/1", body, "application/json")))
        deep = b'{"a":' * 500 + b"1" + b"}" * 500
        self.ask("/api/n/2", site=(given("/api/n/1", deep, "application/json"),))


class SeenTests(unittest.TestCase):
    def setUp(self):
        self.now = 0.0
        self.seen = Seen(clock=lambda: self.now, max_total=1000)

    def note(self, client: str, path: str, body: bytes = b"x", kind: str = "text/html", status: int = 200, **request):
        self.seen.note(client, {"path": path, **request}, "GET", status, [("Content-Type", kind), ("Set-Cookie", "sid=1"),
                                                                          ("Cache-Control", "public, max-age=9")], body)

    def paths(self, client: str, **request) -> list[str]:
        return [one.path for one in self.seen.of(client, request)]

    def test_two_people_at_one_address_do_not_get_each_others_pages(self):
        self.note("a", "/account", cookie="sid=her")
        self.note("a", "/public")
        self.note("a", "/s.css", kind="text/css", cookie="sid=her")
        self.assertEqual(self.paths("a", cookie="sid=him"), ["/public", "/s.css"])
        self.assertEqual(self.paths("a"), ["/public", "/s.css"])
        self.assertEqual(self.paths("a", cookie="sid=her"), ["/account", "/public", "/s.css"])
        self.assertEqual(self.paths("b"), [])

    def test_cookies_and_caching_are_not_repeated(self):
        self.note("a", "/")
        self.assertEqual(self.seen.of("a", {})[0].headers, (("Content-Type", "text/html"),))

    def test_it_forgets_after_an_hour_unless_he_is_in_the_fake_app(self):
        self.note("a", "/")
        self.now = 3000
        self.seen.keep("a")
        self.now = 6000
        self.assertEqual(self.paths("a"), ["/"])
        self.now = 9601
        self.assertEqual(self.paths("a"), [])

    def test_a_word_list_does_not_push_out_the_pages(self):
        self.note("a", "/shop")
        for number in range(500):
            self.note("a", f"/{number}", status=404)
        self.assertEqual(self.paths("a"), ["/shop", "/499"])

    def test_memory_is_bounded_and_equal_bodies_are_kept_once(self):
        for number in range(50):
            self.note(f"client {number}", "/", b"s" * 900)
        self.assertEqual(self.paths("client 0"), ["/"])
        for number in range(50):
            self.note(f"client {number}", "/", bytes([number]) * 900)
        self.assertLessEqual(self.seen._total, 1000)
        self.assertEqual(self.paths("client 49"), ["/"])
        self.assertEqual(self.seen._total, sum(len(body) for body, _ in self.seen._bodies.values()))


class EdgeTests(EnforcementCase):
    def decoying(self, headers) -> Edge:
        edge = self.edge()
        edge.fake_app = FakeApp(lambda session: "0" * 16)
        edge.directive_feed = DirectiveFeed(self.store, decoys=True)
        edge._forward = lambda *args: Proxied(200, headers, LISTING.body)
        return edge

    def test_the_page_stays_and_no_cache_may_keep_the_fake(self):
        edge = self.decoying([("Content-Type", "text/html"), ("Cache-Control", "public, max-age=600"), ("Set-Cookie", "sid=1")])
        real = edge.handle(_request(CLIENT, "/zbozi"), "GET", {}, b"")
        self.store.issue(Kind.DECOY_CLIENT, CLIENT, 0, 600.0)
        edge.directive_feed.refresh()
        edge._forward = lambda *args: self.fail("the real app heard from him")
        for path in ("/zbozi", "/zbozi/26", "/s.css", "/nic"):
            answer = edge.handle(_request(CLIENT, path), "GET", {}, b"")
            caching = [value for name, value in answer.headers if name.lower() == "cache-control"]
            self.assertEqual(caching, ["no-store"], path)
            self.assertNotIn("set-cookie", [name.lower() for name, _ in answer.headers])
        self.assertEqual(edge.handle(_request(CLIENT, "/zbozi"), "GET", {}, b"").body, real.body)

    def test_what_the_app_wants_forgotten_is_not_kept(self):
        edge = self.decoying([("Content-Type", "text/html"), ("Cache-Control", "private, no-store")])
        edge.handle(_request(CLIENT, "/zbozi"), "GET", {}, b"")
        self.assertEqual(edge._given.of(CLIENT, {}), ())

    def test_an_edge_that_decoys_nobody_keeps_nothing(self):
        edge = self.decoying([("Content-Type", "text/html")])
        edge.directive_feed = DirectiveFeed(self.store)
        edge.handle(_request(CLIENT, "/zbozi"), "GET", {}, b"")
        self.assertEqual(edge._given.of(CLIENT, {}), ())


if __name__ == "__main__":
    unittest.main()
