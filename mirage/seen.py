"""What each client has already been given, kept so that it can be given to him again.

When a client is moved to the fake app (mirage.fakeapp), the site must not change under
his hands: a page he has seen stays that page, and what he has not seen is invented to
look like it (mirage.likeness). For that the edge remembers recent answers of the real
app, per client address.

The rule that makes this safe: **nobody gets anything he was not given before.** An
answer to a request with a cookie or an Authorization header is given again only to a
request with the same ones, because two people can share an address. Style sheets,
scripts and fonts are the exception; they are the same for everyone at that address.

It lives in this process's memory only, for at most an hour, and never on a disk or in
the log. What an app marks `Cache-Control: no-store` is not kept at all. Nothing is kept
by an edge that decoys nobody.
"""
from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256

_KEEP_SECONDS = 3600.0
_MAX_CLIENTS = 2048
_MAX_ANSWERS = 150                      # per client
_MAX_BODY = 2 * 1024 * 1024
_MAX_TOTAL = 64 * 1024 * 1024
# Headers that belong to one delivery, or that would let him be recognised or logged in.
# Above all the ones about caching: a fake answer kept by a cache in front of us would be
# given to everyone.
_NOT_REPEATED = frozenset({"set-cookie", "date", "etag", "last-modified", "expires", "age", "content-length",
                           "location", "cache-control", "cdn-cache-control", "cloudflare-cdn-cache-control",
                           "surrogate-control", "surrogate-key", "pragma", "content-md5", "digest", "content-digest", "repr-digest"})
_FOR_EVERYONE = ("text/css", "javascript", "font/", "application/font")


@dataclass(frozen=True)
class Given:
    """One answer, as he got it."""
    path: str
    query: str
    method: str
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes
    credentials: str = ""

    @property
    def kind(self) -> str:
        return next((value for name, value in self.headers if name.lower() == "content-type"), "").lower()


@dataclass
class _Kept:
    given: Given
    digest: bytes
    at: float


def credentials_of(request: dict) -> str:
    """Who the request says it is, as a digest. Empty: nobody in particular."""
    cookie, authorization = str(request.get("cookie", "")), str(request.get("authorization", ""))
    return sha256(f"{cookie}\n{authorization}".encode("utf-8", "replace")).hexdigest() if cookie or authorization else ""


class Seen:
    def __init__(self, clock: Callable[[], float] = time.monotonic, max_total: int = _MAX_TOTAL):
        self._clock, self._max_total = clock, max_total
        self._clients: OrderedDict[str, OrderedDict[tuple, _Kept]] = OrderedDict()
        self._bodies: dict[bytes, list] = {}        # digest -> [body, how many answers use it]
        self._total = 0
        self._lock = threading.Lock()

    def note(self, client: str, request: dict, method: str, status: int,
             headers: list[tuple[str, str]], body: bytes) -> None:
        """Remember an answer the real app gave, if it is of use later: a page he read,
        or how this app says no."""
        if not (status == 200 and method == "GET" or status in (401, 403, 404)) or len(body) > _MAX_BODY:
            return
        kept = tuple((name, value) for name, value in headers if name.lower() not in _NOT_REPEATED)
        digest, now = sha256(body).digest(), self._clock()
        path, query, who = request.get("path", ""), request.get("query", ""), credentials_of(request)
        # One example of each refusal is enough; a word list must not push out the pages.
        key = (path, query, who) if status == 200 else (status, method, _family(kept), who)
        with self._lock:
            answers = self._clients.setdefault(client, OrderedDict())
            self._clients.move_to_end(client)
            self._forget(answers, key)
            shared = self._bodies.setdefault(digest, [body, 0])
            if not shared[1]:
                self._total += len(body)
            shared[1] += 1
            answers[key] = _Kept(Given(path, query, method, status, kept, shared[0], who), digest, now)
            while len(answers) > _MAX_ANSWERS:
                self._forget(answers, next(iter(answers)))
            while len(self._clients) > 1 and (len(self._clients) > _MAX_CLIENTS or self._total > self._max_total
                                              or self._stale(next(iter(self._clients)), now)):
                self._drop(next(iter(self._clients)))
            while self._total > self._max_total and answers:
                self._forget(answers, next(iter(answers)))

    def of(self, client: str, request: dict) -> tuple[Given, ...]:
        """What may be given again to whoever sent this request, oldest first."""
        who, oldest = credentials_of(request), self._clock() - _KEEP_SECONDS
        with self._lock:
            answers = [kept.given for kept in self._clients.get(client, {}).values() if kept.at >= oldest]
        return tuple(given for given in answers if given.credentials in ("", who)
                     or any(kind in given.kind for kind in _FOR_EVERYONE))

    def keep(self, client: str) -> None:
        """He is in the fake app now and gets no new real answers: his do not age."""
        now = self._clock()
        with self._lock:
            answers = self._clients.get(client)
            if answers:
                self._clients.move_to_end(client)
                for kept in answers.values():
                    kept.at = now

    def _stale(self, client: str, now: float) -> bool:
        return all(now - kept.at > _KEEP_SECONDS for kept in self._clients[client].values())

    def _drop(self, client: str) -> None:
        answers = self._clients[client]
        for key in list(answers):
            self._forget(answers, key)
        del self._clients[client]

    def _forget(self, answers: OrderedDict, key: tuple) -> None:
        found = answers.pop(key, None)
        if found is None:
            return
        shared = self._bodies[found.digest]
        shared[1] -= 1
        if not shared[1]:
            self._total -= len(shared[0])
            del self._bodies[found.digest]


def _family(headers: tuple[tuple[str, str], ...]) -> str:
    kind = next((value for name, value in headers if name.lower() == "content-type"), "").lower()
    return "json" if "json" in kind else "html" if "html" in kind else "other"
