"""The fake app — what a decoyed attacker talks to instead of the real one.

Once an attacker is cleared for DECOY, the edge stops passing his requests on and
answers them from here. He gets plausible pages, an API with records in it, a
login that never lets him in, and a forgotten configuration file whose password
is a mark of ours. None of it is real, and the real app never hears from him.

Two rules decide what may appear in an answer:

  nothing real       Only invented content. The one thing taken from the defended
                     app is which paths THIS client was already served before he
                     was decoyed: those go on existing for him, so the site does
                     not fall apart under his hands. He learns nothing from it.
  always the same    An answer depends on the install secret, the client and the
                     path. Asking twice gives the same thing, as an app would;
                     another client, or another install, gets something else, so
                     there is no fixed page to recognise MIRAGE by.

No model is asked and nothing is looked up: this runs in the request path.

It is a stage set, not a simulation. What he creates is acknowledged and
forgotten, and a careful human can find that out. It is built for automated
attackers, and for the minutes until a hold ends.
"""
from __future__ import annotations

import hmac
import html
import json
import re
import threading
from collections import OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from hashlib import sha256
from urllib.parse import unquote

_MAX_CLIENTS = 1024
_MAX_KNOWN = 200
_RECORDS = 12
_MAX_TITLE = 60

_API = re.compile(r"(^|/)(api|rest|graphql|v\d+)(/|$)|\.json$", re.IGNORECASE)
_LOGIN = re.compile(r"(^|/)(login|log-in|signin|sign-in|auth|oauth|token|sessions?)(/|$)", re.IGNORECASE)
_ADMIN = re.compile(r"(^|/)(admin|administrator|dashboard|console)(/|$)", re.IGNORECASE)
# A file someone left behind: the one place an attacker finds something to take.
_CONFIG = re.compile(r"(^|/)(\.env(\.[a-z]+)?|(config|settings|credentials|secrets)(\.(json|ya?ml|env|bak|old|txt|ini))?)$",
                     re.IGNORECASE)
_ASSET = re.compile(r"\.(css|js|map|png|jpe?g|gif|svg|ico|webp|woff2?)$", re.IGNORECASE)

_ADJECTIVES = ("Standard", "Compact", "Classic", "Extended", "Basic", "Premium", "Light", "Double")
_NOUNS = ("package", "plan", "bundle", "unit", "set", "kit", "order", "item")
_STATES = ("active", "pending", "archived", "active", "active")


@dataclass(frozen=True)
class FakeAnswer:
    status: int
    content_type: str
    body: bytes
    headers: tuple[tuple[str, str], ...] = ()


class FakeApp:
    def __init__(self, secret: bytes, plant: Callable[[str], str]):
        """`plant` returns the mark for a session, recorded so that its later use
        by anyone else is recognised (mirage.watermark)."""
        self._secret = secret
        self._plant = plant
        self._known: OrderedDict[str, frozenset[str]] = OrderedDict()
        self._lock = threading.Lock()

    def answer(self, client: str, session: str, method: str, path: str, accept: str = "",
               served_before: Iterable[str] = ()) -> FakeAnswer:
        """The answer to one request. `served_before` — paths the real app already
        served this client — is read only the first time he is seen here."""
        path = _plain(path)
        known = self._remembered(client, served_before)
        api = bool(_API.search(path)) or ("json" in accept.lower() and "html" not in accept.lower())
        if method == "OPTIONS":
            return FakeAnswer(204, "", b"", (("Allow", "GET, HEAD, POST, OPTIONS"),))
        if _CONFIG.search(path) and "/.git/" not in path:      # a git config holds no passwords
            return self._config(session, path)
        if _LOGIN.search(path) and method not in ("GET", "HEAD"):
            return _json(401, {"error": "invalid credentials"}) if api else _page(
                401, "Sign in", "<p>Wrong user name or password.</p>" + _LOGIN_FORM)
        if _ASSET.search(path):
            return _asset(path) if path in known else _missing(api)
        if api:
            return self._api(client, method, path) if path in known or _is_collection(path) else _missing(api)
        if _LOGIN.search(path) or _ADMIN.search(path):
            return _page(200, "Sign in", _LOGIN_FORM)
        if path == "/" or path in known:
            return self._page(client, path, known)
        return _missing(api)

    def _remembered(self, client: str, served_before: Iterable[str]) -> frozenset[str]:
        with self._lock:
            known = self._known.get(client)
            if known is None:
                # Sorted before the cut, so which ones are kept does not depend on chance.
                known = frozenset(sorted({_plain(path) for path in served_before})[:_MAX_KNOWN])
                self._known[client] = known
                while len(self._known) > _MAX_CLIENTS:
                    self._known.popitem(last=False)
            else:
                self._known.move_to_end(client)
            return known

    def _config(self, session: str, path: str) -> FakeAnswer:
        # The address points back at this site: following it brings him to us again,
        # and following it from somewhere else is the link we are after.
        mark = self._plant(session)
        fields = {"SERVICE_USER": "svc_app", "SERVICE_SECRET": mark, "INTERNAL_URL": f"/internal/{mark}"}
        if path.lower().endswith(".json"):
            return _json(200, {name.lower(): value for name, value in fields.items()})
        body = "".join(f"{name}={value}\n" for name, value in fields.items())
        return FakeAnswer(200, "text/plain; charset=utf-8", body.encode("utf-8"))

    def _api(self, client: str, method: str, path: str) -> FakeAnswer:
        parent, _, last = path.rstrip("/").rpartition("/")
        if method == "DELETE":
            return FakeAnswer(204, "", b"")
        if method not in ("GET", "HEAD"):
            identifier = self._number(client, path, "new", 9000) + 1000
            return _json(201 if method == "POST" else 200, {"id": identifier, "status": "ok"})
        if last.isdigit():
            return _json(200, self._record(client, parent, int(last)))
        first = self._number(client, path, "first", 400) + 1
        records = [self._record(client, path.rstrip("/"), first + index) for index in range(_RECORDS)]
        return _json(200, {"data": records, "total": _RECORDS + self._number(client, path, "total", 300)})

    def _record(self, client: str, collection: str, identifier: int) -> dict:
        key = f"{collection}/{identifier}"
        return {
            "id": identifier,
            "name": f"{_ADJECTIVES[self._number(client, key, 'adjective', len(_ADJECTIVES))]} "
                    f"{_NOUNS[self._number(client, key, 'noun', len(_NOUNS))]}",
            "status": _STATES[self._number(client, key, "state", len(_STATES))],
            "owner": f"user{self._number(client, key, 'owner', 9000) + 1000}@example.com",
            "amount": round(self._number(client, key, "amount", 50_000) / 100 + 5, 2),
        }

    def _page(self, client: str, path: str, known: frozenset[str]) -> FakeAnswer:
        links = [link for link in sorted(known) if link != "/" and not _ASSET.search(link)][:8] or ["/login"]
        rows = "".join(f"<li>{html.escape(record['name'])} — {record['amount']:.2f}</li>"
                       for record in (self._record(client, path, index + 1) for index in range(5)))
        nav = "".join(f'<li><a href="{html.escape(link, quote=True)}">{html.escape(_title(link))}</a></li>'
                      for link in links)
        return _page(200, _title(path), f"<nav><ul>{nav}</ul></nav><ul>{rows}</ul>")

    def _number(self, client: str, path: str, what: str, below: int) -> int:
        message = f"fakeapp:{client}:{path}:{what}".encode("utf-8", "replace")
        return int.from_bytes(hmac.new(self._secret, message, sha256).digest()[:8], "big") % below


_LOGIN_FORM = ('<form method="post" action="/login"><label>User name <input name="username"></label>'
               '<label>Password <input name="password" type="password"></label><button>Sign in</button></form>')


def _plain(path: str) -> str:
    return "/" + unquote(path.split("?", 1)[0]).strip("/")


def _is_collection(path: str) -> bool:
    """Something like /api/orders or /api/orders/7: one plain word, maybe an id."""
    return re.fullmatch(r"(/(api|rest|v\d+)){1,3}/[a-z][a-z-]{1,30}(/\d{1,9})?/?", path, re.IGNORECASE) is not None


def _title(path: str) -> str:
    words = path.strip("/").rsplit("/", 1)[-1].rsplit(".", 1)[0].replace("-", " ").replace("_", " ").strip()
    return words[:_MAX_TITLE].capitalize() or "Home"


def _page(status: int, title: str, inner: str) -> FakeAnswer:
    title = html.escape(title)
    text = (f'<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8"><title>{title}</title></head>'
            f"<body><h1>{title}</h1>{inner}</body></html>\n")
    return FakeAnswer(status, "text/html; charset=utf-8", text.encode("utf-8", "replace"))


def _json(status: int, document: dict) -> FakeAnswer:
    return FakeAnswer(status, "application/json", json.dumps(document).encode("utf-8"))


def _missing(api: bool) -> FakeAnswer:
    return _json(404, {"error": "not found"}) if api else _page(404, "Not found", "")


def _asset(path: str) -> FakeAnswer:
    if path.lower().endswith(".css"):
        return FakeAnswer(200, "text/css", b"body{font-family:sans-serif;margin:2rem}\n")
    if path.lower().endswith(".js"):
        return FakeAnswer(200, "text/javascript", b'"use strict";\n')
    return _missing(False)
