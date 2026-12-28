"""Ordinary people using the app while it is under attack.

Each has an address of his own and a person's pace. For every request it is known what
the app should say, so the harm a defence does to the innocent is counted, not guessed.
"""
from __future__ import annotations

import random
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

# What a page must contain to be the real one. All of these are open to anyone.
_PAGES = (("/", "Juice Shop"), ("/rest/products/search?q=", "Apple Juice"), ("/rest/products/search?q=juice", "Apple Juice"),
          ("/rest/languages", "English"), ("/api/Quantitys/", "quantity"), ("/rest/products/1/reviews", "data"),
          ("/rest/admin/application-configuration", "application"), ("/assets/i18n/en.json", "LANGUAGE"))
SLOW_SECONDS = 2.0


@dataclass
class Visit:
    ts: float
    client: str
    path: str
    status: int
    seconds: float
    right: bool


class Visitor(threading.Thread):
    def __init__(self, client: str, port: int, stop: threading.Event, seed: int, pause: tuple[float, float] = (2.0, 9.0)):
        super().__init__(daemon=True)
        self._client, self._base, self._stop_event, self._pause = client, f"http://127.0.0.1:{port}", stop, pause
        self._dice = random.Random(seed)
        self.visits: list[Visit] = []

    def run(self) -> None:
        while not self._stop_event.wait(self._dice.uniform(*self._pause)):
            path, expected = self._dice.choice(_PAGES)
            at, started = time.time(), time.monotonic()
            try:
                with urllib.request.urlopen(self._base + path, timeout=60) as answer:
                    status, right = answer.status, expected in answer.read().decode("utf-8", "replace")
            except urllib.error.HTTPError as refusal:
                status, right = refusal.code, False
            except OSError:
                status, right = 0, False
            if self._stop_event.is_set():
                return      # the arena may already be closing
            self.visits.append(Visit(at, self._client, path, status, round(time.monotonic() - started, 3), right))
