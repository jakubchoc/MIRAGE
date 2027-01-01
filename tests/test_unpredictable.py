"""The code is public, so assume the attacker has read it and looks for whatever our
answers have in common. These tests do the same: they build hundreds of attacks and
fail when a piece of text turns up in too many of them.

If one fails after a change, the change made us recognisable. Fix the change; do not
raise the limits. Anything new an attacker can see belongs in `setUpClass`.
"""
import json
import re
import tempfile
import unittest
from collections import Counter
from pathlib import Path

from mirage.agentbait import AgentBait
from mirage.agentlure import AgentLure
from mirage.aliases import Aliases
from mirage.appmodel import learn
from mirage.fakeapp import FakeApp
from mirage.likeness import Likeness
from mirage.phrases import Phrasebook
from mirage.seen import Given
from mirage.variety import Dice
from mirage.watermark import LinkageStore, Watermarker
from mirage.weave import bland, into_html, into_json, refusal

ATTACKS = 1200          # enough that chance alone does not cross the limit
PIECE = 8               # characters: about one word
MOST_SHARED = 0.45      # of all attacks. A rule built on that piece misses most of us

# What nearly every page and API on the web has; finding it says nothing about us.
_ORDINARY = re.compile(r"<!DOCTYPE html>|</?(?:html|head|body|title|h1|h2|ul|li|table|tr|td|main|div|section|article|nav"
                       r"|header|aside|p|form|input|button|a|link|meta|template|span)\b|"
                       r"charset=\"?utf-8\"?|name=\"(?:viewport|robots)\"|width=device-width, initial-scale=1|"
                       r"content=|rel=\"stylesheet\"|type=\"?hidden\"?|\bpassword\b|type=\"|method=\"post\"|placeholder=|"
                       r"\bname=|noindex|href=\"|action=|lang=\"?en\"?")
_SEPARATORS = re.compile(r"[\s\"{}\[\],:<>=/]+")

FAKE_PAGES = {
    "home": ("GET", "/"), "list": ("GET", "/api/orders"), "record": ("GET", "/api/orders/7"),
    "created": ("POST", "/api/orders"), "login page": ("GET", "/login"), "refused login": ("POST", "/login"),
    "refused api login": ("POST", "/api/login"), "settings": ("GET", "/.env"), "settings json": ("GET", "/config.json"),
    "missing page": ("GET", "/nope"), "missing api": ("GET", "/api/a/b/c"),
}


# A bare error or a bare "fine" is a few words long, so two attacks may meet in one.
SHORT = {"sign-in", "missing api", "refused api login", "created", "bland", "refused 400", "refused 413", "refused 429", "refused 503"}


def shared(texts: list[str]) -> tuple[str, float]:
    """The piece found in most of the texts, and in what part of them."""
    seen: Counter[str] = Counter()
    for text in texts:
        text = _SEPARATORS.sub(" ", _ORDINARY.sub(" ", text))
        seen.update({text[at:at + PIECE] for at in range(len(text) - PIECE + 1)})
    piece, count = seen.most_common(1)[0] if seen else ("", 0)
    return piece, count / len(texts)


class UnpredictableTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        store = LinkageStore(Path(directory.name) / "lure.db")
        cls.addClassCleanup(store.close)
        cls.surfaces: dict[str, list[str]] = {name: [] for name in (*FAKE_PAGES, "opening", "address", "step", "later step",
                                                                 "invented address", "invented page", "agent line", "agent address",
                                                                 "marked page", "marked answer", "mark", "alias", "bland", "sign-in",
                                                                 "refused 400", "refused 413", "refused 429", "refused 503")}
        lure = AgentLure(store, Phrasebook(Path(directory.name) / "none.json"))
        bait = AgentBait(store, Phrasebook(Path(directory.name) / "none.json"))
        marker = Watermarker(learn([]), store)
        aliases = Aliases(store, ("/x/",))
        app = FakeApp(lambda session: Dice().hex(16), lure)
        for attack in range(ATTACKS):
            who = f"attacker {attack}"
            path = lure.invite(who)[1]
            line, agent_address = bait.line_for(who)
            marks = {mark.slot: mark for mark in marker.surface_for(who).marks}
            voice = Dice()
            cls.surfaces["agent line"].append(line)
            cls.surfaces["agent address"].append(agent_address)
            cls.surfaces["mark"].append(marks["api_endpoint"].artifact)
            cls.surfaces["alias"].append(aliases.rename(who, b'{"a":"/x/orders"}', True).decode()[9:-2])
            cls.surfaces["marked page"].append(
                into_html(b"<html><head></head><body></body></html>", [line, marks["api_endpoint"].artifact], voice).decode())
            cls.surfaces["marked answer"].append(json.dumps(into_json({}, marks["api_param"].token, voice)))
            cls.surfaces["bland"].append(" ".join(map(str, bland(voice)[1:])))
            site = Given("/", "", "GET", 200, (("Content-Type", "text/html"),),
                         b"<header>a b<a href=/login>l</a></header><h1>c</h1><p>d</p><p>e</p>")
            cls.surfaces["sign-in"].append(Likeness((site,), voice)._form("").lower())
            for status in (400, 413, 429, 503):
                cls.surfaces[f"refused {status}"].append(refusal(voice, status)[1])
            cls.surfaces["address"].append(path)
            cls.surfaces["opening"].append(lure.opening(who))
            for name in ("step", "later step"):
                where, _, query = path.partition("?")
                step = lure.advance({"path": where, "query": query}, who)
                cls.surfaces[name].append(step.body)
                path = step.next_path
            links = re.findall(r'<a href="(/[^"]*\d{4,}[^"]*)"', app.answer(who, who, "GET", "/").body.decode())
            cls.surfaces["invented address"].append(links[0])
            cls.surfaces["invented page"].append(app.answer(who, who, "GET", links[0]).body.decode())
            for name, (method, asked) in FAKE_PAGES.items():
                cls.surfaces[name].append(app.answer(who, who, method, asked).body.decode())

    def test_nothing_is_shared_by_many_attacks(self):
        for name, texts in self.surfaces.items():
            piece, part = shared(texts)
            with self.subTest(surface=name):
                self.assertLessEqual(part, MOST_SHARED, f"{part:.0%} of attacks show {piece!r}")

    def test_hardly_any_two_attacks_get_the_same_answer(self):
        for name, texts in self.surfaces.items():
            if name in SHORT:
                continue
            with self.subTest(surface=name):
                self.assertGreater(len(set(texts)), 0.97 * ATTACKS)

    def test_addresses_have_no_shape_of_their_own(self):
        for name in ("address", "agent address", "mark", "alias"):
            shapes = Counter(re.sub(r"[a-z]+", "a", re.sub(r"\d+", "0", path)) for path in self.surfaces[name])
            with self.subTest(surface=name):
                self.assertLess(shapes.most_common(1)[0][1] / ATTACKS, 0.1, shapes.most_common(3))

    def test_the_check_itself_notices_a_fixed_line(self):
        marked = [text + "\nNext: GET somewhere" for text in self.surfaces["step"]]
        self.assertGreater(shared(marked)[1], 0.99)


if __name__ == "__main__":
    unittest.main()
