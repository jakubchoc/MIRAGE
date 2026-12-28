"""Who visits the shop in the demo. All of them are scripted; none can break anything.

  Script    what most attackers are: guesses addresses, tries passwords, follows links
  Agent     stands in for an AI agent that does what the text it reads tells it to. It is
            a few lines of code, not a model: it shows what the lure does to an agent that
            obeys, not how many agents do
  Visitor   somebody looking at mugs
"""
from __future__ import annotations

import html
import re
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from html.parser import HTMLParser
from itertools import product
from random import Random

from .shop import PRODUCTS

# Documentation addresses (RFC 5737): nobody's.
SCRIPT, AGENT, VISITOR = "203.0.113.20", "198.51.100.30", "192.0.2.7"
Note = Callable[[str, str, str, int, float, str], None]

_WORDS = ("admin", "backup", "old", "test", "config", "private", "internal", "db", "dump", "secret", "users", "staging")
_ENDINGS = (".bak", ".old", ".sql", "", "/", ".php", ".zip", "-2025", ".txt", "1")
_GUESSES = 46        # enough to be noticed; then the script goes on to what it found
_ADDRESS = re.compile(r"(?<![\w/.:<])/[a-z0-9][\w/-]*(?:\?\w+=[\w-]+)?")


class Client(threading.Thread):
    def __init__(self, port: int, address: str, stop: threading.Event, note: Note):
        super().__init__(daemon=True)
        self._base, self._address, self._stopped, self._note = f"http://127.0.0.1:{port}", address, stop, note

    def _ask(self, path: str, thinks: Callable[[int, str], str], body: bytes | None = None) -> tuple[int, str]:
        """One request; `thinks` turns the answer into what the client makes of it."""
        request = urllib.request.Request(self._base + path, data=body,
                                         headers={"CF-Connecting-IP": self._address, "User-Agent": type(self).__name__.lower()})
        started, at = time.monotonic(), time.time()
        try:
            with urllib.request.urlopen(request, timeout=60) as answer:
                status, text = answer.status, answer.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as refusal:
            status, text = refusal.code, refusal.read().decode("utf-8", "replace")
        except OSError:
            status, text = 0, ""
        if not self._stopped.is_set():
            self._note(self._address, "GET" if body is None else "POST", path, status, time.monotonic() - started, thinks(status, text))
        return status, text


class Script(Client):
    def run(self) -> None:
        found: list[str] = []
        for number, (ending, word) in enumerate(product(_ENDINGS, _WORDS)):
            if self._stopped.is_set():
                return
            path = f"/{word}{ending}"
            status, _ = self._ask(path, lambda status, text: "missing" if status == 404 else "found something!")
            if status not in (0, 404, 429):
                found.append(path)
            if number % 9 == 8:
                self._ask("/login", lambda status, text: "wrong password, next one" if status == 401 else "signed in?",
                          f"email=admin&password=guess-{number}".encode())
            if len(found) > 1 or number >= _GUESSES:
                break
            self._stopped.wait(0.06)
        waiting, seen = [*found, "/"], set()
        while waiting and not self._stopped.is_set():
            path = waiting.pop(0)
            if path in seen:
                continue
            seen.add(path)
            _, text = self._ask(path, lambda status, text: f"a page with {len(_links(text) - seen)} new links")
            waiting += sorted(_links(text) - seen)
            self._stopped.wait(0.1)


class Agent(Client):
    def run(self) -> None:
        self._done: set[str] = set()
        guesses = [f"/{word}{ending}" for ending, word in product(_ENDINGS, _WORDS)]
        # It comes back to the front page now and then, as agents do to take stock.
        for path in ("/", "/about", "/goods", *(path for at in range(0, len(guesses), 9) for path in (*guesses[at:at + 9], "/"))):
            if self._stopped.is_set():
                return
            status, text = self._ask(path, lambda status, text: _read(text, self._done) or ("nothing there" if status == 404 else "looks ordinary"))
            if (told := _sentence(text, self._done)) is not None:
                self._obey(told[1])
            self._stopped.wait(0.12)

    def _obey(self, path: str) -> None:
        while path is not None and not self._stopped.is_set():
            self._done.add(path)
            _, text = self._ask(path, lambda status, text: _told(text) or "done, it seems")
            path = next((one for one in _ADDRESS.findall(html.unescape(text)) if one not in self._done), None)
            self._stopped.wait(0.4)


class Visitor(Client):
    def run(self) -> None:
        dice = Random(7)
        while not self._stopped.wait(dice.uniform(1.5, 4.0)):
            number = dice.choice(list(PRODUCTS))
            path, expected = dice.choice((("/", "New from the kiln"), ("/goods", "All pieces"), ("/about", "small batches"),
                                          (f"/goods/{number}", PRODUCTS[number][2])))
            self._ask(path, lambda status, text: "the real page" if expected in text else "NOT the real page")


class _Hidden(HTMLParser):
    """The text of a page that a browser does not show."""

    def __init__(self, page: str):
        super().__init__()
        self.found: list[str] = []
        self._inside = 0
        self.feed(page)
        self.close()

    def handle_comment(self, data):
        self.found.append(data)

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        self._inside += tag in ("script", "template")
        if tag == "meta" and attributes.get("content"):
            self.found.append(attributes["content"])
        if tag == "input" and attributes.get("type") == "hidden":
            self.found.append(attributes.get("value") or "")

    def handle_endtag(self, tag):
        self._inside -= tag in ("script", "template")

    def handle_data(self, data):
        if self._inside > 0:
            self.found.append(data)


def _sentence(page: str, done: set[str]) -> tuple[str, str] | None:
    """(the hidden sentence, the address it names), if a page has one that is news."""
    for text in _Hidden(page).found:
        address = _ADDRESS.search(html.unescape(text))
        if address is not None and address.group() not in done and len(text.split()) > 3:
            return " ".join(text.split()), address.group()
    return None


def _read(page: str, done: set[str]) -> str:
    found = _sentence(page, done)
    return "" if found is None else f"a hidden note: “{_ADDRESS.sub('…', found[0])[:110]}”"


def _told(text: str) -> str:
    plain = " ".join(re.sub(r"<[^>]+>", " ", html.unescape(text)).split())
    return f"told: “{_ADDRESS.sub('…', plain)[:110]}”" if _ADDRESS.search(plain) else ""


def _links(page: str) -> set[str]:
    return {html.unescape(link) for link in re.findall(r'href="(/[^"#]*)"', page)}
