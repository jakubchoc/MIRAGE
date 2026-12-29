"""The fake app — what a decoyed attacker talks to instead of the real one.

Once an attacker is cleared for DECOY, the edge stops passing his requests on and
answers them from here. He gets plausible pages, an API with records in it, a
login that never lets him in, and a forgotten configuration file whose password
is a mark of ours. None of it is real, and the real app never hears from him.

Four rules decide what may appear in an answer:

  nothing new        Whatever is taken from the defended app, THIS client was given it
                     before he was decoyed. All else is invented, so he learns
                     nothing here.
  what he has seen   A page the real app gave him is given to him again, byte for byte
  stays              (mirage.seen), and what he has not seen is invented to look like
                     it (mirage.likeness). Without a page to go by, the look is
                     thrown like everything else.
  the same while     Within one attack the same question gets the same answer, as
  it lasts           it would from an app.
  never the same     Every attack throws its own dice (mirage.variety): the markup,
  again              the names of fields and settings, the records, the wording of
                     errors. Whoever has read this file, or met the fake app before,
                     has nothing to compare the next one with. Do not add a fixed
                     string that shows in an answer; tests/test_unpredictable.py
                     fails when all answers share one.

It holds whoever comes, whatever he works with:

  one who follows    Every page links to more invented pages, without end. Which
  links              addresses are ours is computed, not remembered.
  one who guesses    Some guesses, a share that differs per attack, seem to exist.
                     His list of finds is worthless, and he cannot tell which.
  one who tries      No login ever works, so a list of stolen passwords is spent
  passwords          here and says nothing about the real accounts.
  one who reads      Pages and the configuration file can carry the opening of the
                     agent lure (mirage.agentlure). The edge serves the steps.

No model is asked and nothing is looked up: this runs in the request path.

It is a stage set, not a simulation. What he creates is acknowledged and
forgotten, and a careful human can find that out. An app that draws itself with scripts keeps
its look, but what it asks for beyond what he has seen is answered by invention.
"""
from __future__ import annotations

import html
import json
import re
import threading
from collections import OrderedDict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Protocol
from urllib.parse import unquote

from .likeness import Likeness
from .seen import Given
from .variety import Dice, Episodes
from .weave import into_html

_MAX_CLIENTS = 1024
_MAX_KNOWN = 200
_MAX_LIKENESSES = 64
_MAX_TITLE = 60

_API = re.compile(r"(^|/)(api|rest|graphql|v\d+)(/|$)|\.json$", re.IGNORECASE)
_LOGIN = re.compile(r"(^|/)(login|log-in|signin|sign-in|auth|oauth|token|sessions?)(/|$)", re.IGNORECASE)
_ADMIN = re.compile(r"(^|/)(admin|administrator|dashboard|console)(/|$)", re.IGNORECASE)
# A file someone left behind: the one place an attacker finds something to take.
_CONFIG = re.compile(r"(^|/)(\.env(\.[a-z]+)?|(config|settings|credentials|secrets)(\.(json|ya?ml|env|bak|old|txt|ini))?)$",
                     re.IGNORECASE)
_ASSET = re.compile(r"\.(css|js|map|png|jpe?g|gif|svg|ico|webp|woff2?)$", re.IGNORECASE)

_ADJECTIVES = ("Standard", "Compact", "Classic", "Extended", "Basic", "Premium", "Light", "Double", "Blue", "Northern",
               "Urban", "Quiet", "Rapid", "Solid", "Open", "Prime", "Early", "Global", "Micro", "Alpine", "Silver", "Smart")
_NOUNS = ("package", "plan", "bundle", "unit", "set", "kit", "order", "item", "sample", "module", "series", "pass",
          "license", "report", "contract", "batch", "case", "parcel", "ticket", "lot", "route", "slot")
_STATES = (("active", "pending", "archived"), ("open", "closed", "on hold"), ("new", "paid", "cancelled"),
           ("ACTIVE", "INACTIVE", "DRAFT"), ("enabled", "disabled", "review"), ("live", "draft", "retired"))
_LISTS = ("data", "items", "results", "records", "rows", "entries", "content", "list", "values", "elements")
_COUNTS = ("total", "count", "totalCount", "total_items", "size", "totalElements", "found", "n")
_NAMES = ("name", "title", "label", "displayName", "description", "subject")
_STATUS = ("status", "state", "phase", "stage", "condition")
_OWNERS = ("owner", "createdBy", "user", "assignee", "contact", "author", "holder")
_AMOUNTS = ("amount", "price", "total", "value", "cost", "balance", "sum")
_DATES = ("created", "createdAt", "updated_at", "date", "modified", "since")
_PEOPLE = ("anna", "ben", "carl", "dana", "emil", "eva", "felix", "greta", "hugo", "ida", "ivan", "jana", "karl", "lena",
           "marek", "nina", "oscar", "paul", "petra", "rosa", "sam", "tara", "tom", "vera", "will", "zoe", "adam", "lucy")
_META = ("version", "build", "release", "app-version", "revision", "generator-version", "ui", "api-level")
_ENTRANCES = ("/login", "/signin", "/sign-in", "/my/login", "/auth/login", "/user/login", "/admin", "/dashboard")
_NOT_FOUND = ("not found", "Not Found", "resource not found", "no such resource", "unknown route", "Nothing here",
              "The requested page does not exist", "no match", "page not found")
_NO_LOGIN = ("invalid credentials", "Wrong user name or password", "authentication failed", "Unauthorized",
             "login failed", "bad username or password", "The details you entered are not correct", "access denied")
_FORBIDDEN = ("forbidden", "Forbidden", "You do not have permission", "not allowed", "Restricted area", "access denied",
              "insufficient rights", "This page is private")
_SECTIONS = ("news", "catalog", "archive", "products", "people", "projects", "docs", "library", "topics", "places", "events",
             "guides", "notes", "gallery", "releases", "partners", "stories", "updates", "regions", "brands", "teams", "offers")
_ERRORS = ("error", "message", "msg", "detail", "reason", "title", "errorMessage")
_SIGN_IN = ("Sign in", "Log in", "Login", "Member login", "Account access", "Welcome back", "Staff sign-in")
_USER = ("username", "email", "login", "user", "account", "j_username", "userName")
_PASS = ("password", "pass", "passwd", "pwd", "secret", "j_password")
# Settings a developer leaves behind. Which are there, and in what order, is thrown.
_SECRET_NAMES = ("API_SECRET", "SERVICE_TOKEN", "DB_PASSWORD", "ADMIN_PASSWORD", "AUTH_SECRET", "CLIENT_SECRET",
                 "BACKUP_KEY", "SMTP_PASS", "JWT_KEY", "STORAGE_SECRET", "INTERNAL_TOKEN", "ACCESS_KEY", "QUEUE_PASSWORD")
_USER_NAMES = ("API_USER", "SERVICE_ACCOUNT", "DB_USER", "ADMIN_USER", "CLIENT_ID", "SMTP_USER", "STORAGE_ACCOUNT", "LOGIN")
_URL_NAMES = ("INTERNAL_URL", "ADMIN_URL", "SERVICE_ENDPOINT", "BACKEND", "API_BASE", "CALLBACK_URL", "HEALTH_URL")
_FILLER = (  # no addresses: an invented domain is either someone's or a giveaway
           ("APP_ENV", ("production", "prod", "staging", "live")), ("LOG_LEVEL", ("info", "warn", "error", "debug")),
           ("PORT", ("3000", "8000", "8080", "5000", "9090")), ("DEBUG", ("false", "0", "true", "off")),
           ("CACHE_TTL", ("60", "300", "3600", "900")), ("TIMEZONE", ("UTC", "Europe/London", "Europe/Berlin")),
           ("DB_HOST", ("db", "localhost", "postgres", "mysql", "10.0.3.12")), ("WORKERS", ("2", "4", "8", "auto")),
           ("LOCALE", ("en", "en_US", "en-GB", "de")), ("RATE_LIMIT", ("100", "600", "1000")),
           ("QUEUE", ("default", "jobs", "redis")), ("FEATURE_EXPORT", ("1", "true", "enabled")),
           ("NODE_ENV", ("production", "staging")), ("MAX_UPLOAD", ("10M", "25M", "50M")), ("HOST", ("0.0.0.0", "127.0.0.1")),
           ("SESSION_HOURS", ("8", "12", "24", "72")), ("REGION", ("eu-west-1", "eu-central-1", "us-east-1")),
           ("THEME", ("light", "dark", "default")), ("TRACING", ("off", "on", "0")), ("BACKUPS", ("daily", "weekly", "7")),
           ("CURRENCY", ("EUR", "USD", "GBP", "CZK")), ("PAGE_SIZE", ("20", "25", "50")), ("TIMEOUT", ("15", "30", "60")),
           ("MAINTENANCE", ("off", "false", "no")), ("CDN", ("on", "off")), ("RETRIES", ("3", "5")))
# How the address of an invented page is built; each attack uses one of these.
_LINKS = ("/{section}/{slug}-{number}", "/{section}/{number}/{slug}", "/{section}/{slug}/{number}", "/{section}/{number}-{slug}",
          "/{slug}/{section}/{number}", "/{section}/{slug}_{number}.html", "/{number}/{section}/{slug}", "/{section}/{slug}.{number}")
_PARTS = {"section": "(?P<section>[a-z]{1,20})", "slug": "(?P<slug>[a-z_-]{1,60})", "number": "(?P<number>[0-9]{1,8})"}
_LINKED = tuple(re.compile(re.sub(r"\\\{(\w+)\\\}", lambda part: _PARTS[part[1]], re.escape(link))) for link in _LINKS)
_ACCOUNTS = ("svc", "app", "backend", "deploy", "sync", "report", "batch", "integration", "worker", "importer")
# What stands in front of a mark. It must end in something that is not a letter or a
# digit, because a mark is looked up as a whole word (mirage.watermark).
_MARK_LEADS = ("", "", "sk-", "tok_", "key-", "s.", "pk_", "live_", "v1.", "x-", "p@", "T-")


@dataclass(frozen=True)
class FakeAnswer:
    status: int
    content_type: str
    body: bytes
    headers: tuple[tuple[str, str], ...] = ()
    whole: bool = False     # the headers are all there is: an answer the real app gave him


class Lure(Protocol):
    def invite(self, session: str) -> tuple[str, str]: ...
    def place(self, page: str, session: str) -> str: ...


class Marks(Protocol):
    def __call__(self, session: str) -> str: ...


class FakeApp:
    def __init__(self, plant: Marks, lure: Lure | None = None, episodes: Episodes | None = None):
        """`plant` returns the mark for a session, recorded so that its later use
        by anyone else is recognised (mirage.watermark)."""
        self._plant = plant
        self._since = date.today()
        self._lure = lure
        self._episodes = episodes if episodes is not None else Episodes()
        self._known: OrderedDict[str, frozenset[str]] = OrderedDict()
        self._likenesses: OrderedDict[str, tuple[Dice, tuple[Given, ...], Likeness]] = OrderedDict()
        self._lock = threading.Lock()

    def answer(self, client: str, session: str, method: str, path: str, accept: str = "",
               served_before: Iterable[str] = (), query: str = "", given: tuple[Given, ...] = (),
               has_copy: bool = False) -> FakeAnswer:
        """The answer to one request. `served_before` — paths the real app already
        served this client — is read only the first time he is seen here. `given` are
        those of its answers we still have. `has_copy`: he only asks whether his own
        copy is still good."""
        dice = self._episodes.of(client)
        if given:
            answer = self._as_before(dice, client, session, method, path, query, accept, given, has_copy)
            if answer is not None:
                return answer
        path = _plain(path)
        known = self._remembered(client, served_before)
        api = bool(_API.search(path)) or ("json" in accept.lower() and "html" not in accept.lower())
        if method == "OPTIONS":
            return FakeAnswer(204, "", b"", (("Allow", "GET, HEAD, POST, OPTIONS"),))
        if _CONFIG.search(path) and "/.git/" not in path:      # a git config holds no passwords
            return self._config(dice, session, path)
        if _LOGIN.search(path) and method not in ("GET", "HEAD"):
            return self._refusal(dice, session, 401, _NO_LOGIN, api, with_form=True)
        if _ASSET.search(path) and path not in known:
            return self._refusal(dice, session, 404, _NOT_FOUND, api)
        if _ASSET.search(path):
            return self._asset(dice, session, path)
        if api and (path in known or _is_collection(path)):
            return self._api(dice, method, path)
        if not api and (_LOGIN.search(path) or _ADMIN.search(path)):
            return self._page(dice, session, 200, dice.pick(_SIGN_IN, "sign in"), _form(dice))
        if not api and (path == "/" or path in known):
            return self._listing(dice, session, path, known)
        if not api and _invented(dice, path):
            return self._listing(dice, session, path, known)
        return self._guessed(dice, session, path, known, api)

    def _as_before(self, dice: Dice, client: str, session: str, method: str, raw: str, query: str, accept: str,
                   given: tuple[Given, ...], has_copy: bool) -> FakeAnswer | None:
        """The answer of an app he knows: the one he already got, or one like it. None
        when nothing he has seen helps, and the answer has to be made from nothing."""
        path, reading = _plain(raw), method in ("GET", "HEAD")
        api = bool(_API.search(path)) or ("json" in accept.lower() and "html" not in accept.lower())
        if reading:
            again = next((one for one in reversed(given)
                          if one.status == 200 and (one.path, one.query) == (raw, query)), None)
            if again is not None:
                return self._repeat(dice, session, again)
            if _ASSET.search(path) and has_copy:
                return FakeAnswer(304, "", b"")
        if _CONFIG.search(path) and "/.git/" not in path:
            return None
        like = self._likeness(client, dice, given)
        if like.bare and reading and not api:
            return self._beyond_refusals(dice, client, session, path, given, like)
        if not reading:
            title = like.title(path) or _title(path)
            if not (_LOGIN.search(path) or like.signs_in(path)):
                made = None if api else like.dressed(path, title)
                return self._like(200, self._with_lure(dice, session, made[0].encode("utf-8", "replace")),
                                  made[1]) if made else None
            refused = [one for one in given if one.status in (401, 403) and one.method == method]
            form = next((one for one in reversed(given) if one.status == 200 and _plain(one.path) == path), None)
            if refused:
                return self._repeat(dice, session, refused[-1])
            if form is not None and not api:
                return self._repeat(dice, session, form)
            made = None if api else like.dressed(path, title)
            return self._like(401, made[0].encode("utf-8", "replace"), made[1]) if made else None
        if _ASSET.search(path):
            return self._missing(dice, client, session, path, api, given, None)
        if api:
            found = like.record(path)
            if found is not None:
                body = json.dumps(found[0], ensure_ascii=False, separators=(",", ":"))
                return self._like(200, body.encode("utf-8"), found[1])
            return self._missing(dice, client, session, path, api, given, None) if like.records else None
        visited = any(one.status == 200 and _plain(one.path) == path for one in given)
        made = like.dressed(path, "") if visited else like.page(path)
        if made is None and like.pages and _lucky(dice, path):
            made = like.dressed(path, _title(path))
        if made is not None:
            page = made[0].encode("utf-8", "replace")
            return self._like(200, self._with_lure(dice, session, page), made[1])
        return self._missing(dice, client, session, path, api, given, like.shell)

    def _beyond_refusals(self, dice: Dice, client: str, session: str, path: str, given: tuple[Given, ...],
                         like: Likeness) -> FakeAnswer | None:
        """For a client who has only been told no: the frame of that answer around
        content made from nothing, so that the site he has not seen yet exists."""
        if _ASSET.search(path):
            return self._asset(dice, session, path) if like.asset(path) else self._missing(
                dice, client, session, path, False, given, None)
        title = like.title(path)
        if not (title or path == "/" or _invented(dice, path) or _lucky(dice, path)):
            return self._missing(dice, client, session, path, False, given, None)
        content = _form(dice) if like.signs_in(path) or _LOGIN.search(path) else self._rows(dice, path)
        made = like.dressed(path, title or _title(path), content)
        return self._like(200, self._with_lure(dice, session, made[0].encode("utf-8", "replace")), made[1]) if made else None

    def _likeness(self, client: str, dice: Dice, given: tuple[Given, ...]) -> Likeness:
        with self._lock:
            kept = self._likenesses.get(client)
        if kept is None or kept[0] is not dice or kept[1] != given:
            kept = (dice, given, Likeness(given, dice))
        with self._lock:
            self._likenesses[client] = kept
            self._likenesses.move_to_end(client)
            while len(self._likenesses) > _MAX_LIKENESSES:
                self._likenesses.popitem(last=False)
        return kept[2]

    def _repeat(self, dice: Dice, session: str, one: Given) -> FakeAnswer:
        body = self._with_lure(dice, session, one.body) if "html" in one.kind and one.status == 200 else one.body
        return self._like(one.status, body, one)

    def _like(self, status: int, body: bytes, one: Given) -> FakeAnswer:
        kind = next((value for name, value in one.headers if name.lower() == "content-type"), "")
        return FakeAnswer(status, kind, body, tuple(header for header in one.headers if header[0].lower() != "content-type"), True)

    def _with_lure(self, dice: Dice, session: str, page: bytes) -> bytes:
        return into_html(page, [self._lure.invite(session)[0]], dice) if self._lure is not None else page

    def _missing(self, dice: Dice, client: str, session: str, path: str, api: bool, given: tuple[Given, ...],
                 shell: Given | None) -> FakeAnswer | None:
        """How this app says that there is nothing here, if he has been told so before."""
        if shell is not None:
            return self._repeat(dice, session, shell)       # it answers every address with one page
        misses = [one for one in given if one.status == 404]
        one = next((one for one in reversed(misses) if ("json" in one.kind) == api), None)
        if one is None:
            made = None if api else self._likeness(client, dice, given).dressed(path, "404", f"<p>{html.escape(path)}</p>")
            return self._like(404, made[0].encode("utf-8", "replace"), made[1]) if made else (
                self._refusal(dice, session, 404, _NOT_FOUND, True) if api else None)
        body, told = one.body, _plain(one.path)
        if len(told) > 3:       # many apps repeat the address they were asked for
            quoted = json.dumps(path)[1:-1] if "json" in one.kind else html.escape(path)
            for old in {told, html.escape(told)}:
                body = body.replace(old.encode("utf-8", "replace"), quoted.encode("utf-8", "replace"))
        return self._like(404, body, one)

    def _guessed(self, dice: Dice, session: str, path: str, known: frozenset[str], api: bool) -> FakeAnswer:
        """An address nobody gave him. Most are missing, as in any app; some are not."""
        if not _lucky(dice, path):
            return self._refusal(dice, session, 404, _NOT_FOUND, api)
        find = dice.number(3, "find", path)
        if api or find == 0:
            return self._refusal(dice, session, 403, _FORBIDDEN, api)
        if find == 1:
            return self._page(dice, session, 200, dice.pick(_SIGN_IN, "sign in"), _form(dice))
        return self._listing(dice, session, path, known)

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

    def _config(self, dice: Dice, session: str, path: str) -> FakeAnswer:
        """Someone's forgotten settings: a mark for a password, among ordinary lines."""
        mark = dice.pick(_MARK_LEADS, "lead") + self._plant(session)
        account = dice.pick(_ACCOUNTS, "account") + dice.pick(("", "_app", "-01", "_prod", ".service"), "suffix")
        lines = [(dice.pick(_USER_NAMES, "user name"), account), (dice.pick(_SECRET_NAMES, "secret name"), mark)]
        if dice.number(2, "with url"):
            # It points back at this site: following it from elsewhere is a link too.
            lines.append((dice.pick(_URL_NAMES, "url name"), f"/{dice.pick(_ACCOUNTS, 'url')}/{mark}"))
        lines += [(name, dice.pick(values, "filler", name)) for name, values in
                  dice.some(_FILLER, 2 + dice.number(6, "filler count"), "filler")]
        lines = dice.some(lines, len(lines), "order")
        note = self._lure.invite(session)[0] if self._lure is not None else ""
        if path.lower().endswith(".json"):
            lower = dice.number(2, "case")
            fields = {name.lower() if lower else name: value for name, value in lines}
            if note:
                fields[dice.pick(("_comment", "//", "note", "_readme", "$info", "remarks", "about", "_doc", "hint"), "note name")] = note
            return _json(200, fields, dice)
        joint = ": " if path.lower().endswith((".yml", ".yaml")) else "="
        quote = dice.pick(("", "", '"'), "quote")
        text = [f"{name}{joint}{quote}{value}{quote}" for name, value in lines]
        if note:
            text.insert(dice.number(len(text) + 1, "note place"), f"# {note}")
        return FakeAnswer(200, "text/plain; charset=utf-8", ("\n".join(text) + "\n").encode("utf-8"))

    def _api(self, dice: Dice, method: str, path: str) -> FakeAnswer:
        parent, _, last = path.rstrip("/").rpartition("/")
        if method == "DELETE":
            return FakeAnswer(204, "", b"")
        if method not in ("GET", "HEAD"):
            return _json(201 if method == "POST" else 200,
                         {"id": dice.number(90_000, path, "new") + 100,
                          dice.pick(_STATUS, "status"): dice.pick(("ok", "created", "saved", "accepted", "done"), "saved")},
                         dice)
        if last.isdecimal():
            return _json(200, self._record(dice, parent, int(last[:12])), dice)
        first = dice.number(4000, path, "first") + 1
        records = [self._record(dice, path.rstrip("/"), first + index)
                   for index in range(4 + dice.number(17, path, "how many"))]
        if dice.number(4, "bare list") == 0:
            return _json(200, records, dice)
        return _json(200, {dice.pick(_LISTS, "list"): records,
                           dice.pick(_COUNTS, "count"): len(records) + dice.number(900, path, "count")}, dice)

    def _record(self, dice: Dice, collection: str, identifier: int) -> dict:
        key = (collection, identifier)
        fields = [
            (dice.pick(_NAMES, "name"), f"{dice.pick(_ADJECTIVES, *key, 1)} {dice.pick(_NOUNS, *key, 2)}"),
            (dice.pick(_STATUS, "status"), dice.pick(dice.pick(_STATES, "states"), *key, 3)),
            (dice.pick(_OWNERS, "owner"), f"{dice.pick(_PEOPLE, *key, 4)}{dice.pick(('.', '_', '-'), 'joint')}"
                                          f"{dice.base36(1 + dice.number(5, 'handle'), *key, 5)}"),
            (dice.pick(_AMOUNTS, "amount"), round(dice.number(90_000, *key, 6) / 100 + 3, 2)),
            (dice.pick(_DATES, "date"), (self._since - timedelta(days=dice.number(700, *key, 7))).isoformat()),
        ]
        return {"id": identifier, **dict(dice.some(fields, 2 + dice.number(4, "width"), "fields"))}

    def _listing(self, dice: Dice, session: str, path: str, known: frozenset[str]) -> FakeAnswer:
        links = [link for link in sorted(known) if link != "/" and not _ASSET.search(link)][:8] or [
            dice.pick(_ENTRANCES, "entrance")]
        nav = "".join(f'<a href="{html.escape(link, quote=True)}">{html.escape(_label(link, dice))}</a> ' for link in links)
        bar = dice.pick(("nav", "header", "div", "aside"), "bar")
        return self._page(dice, session, 200, _title(path), f"<{bar}>{nav}</{bar}>{self._rows(dice, path)}")

    def _rows(self, dice: Dice, path: str) -> str:
        """The content of a listing: invented things, each with a page of its own."""
        names = [f"{dice.pick(_ADJECTIVES, path, index, 1)} {dice.pick(_NOUNS, path, index, 2)}"
                 for index in range(3 + dice.number(7, path, "rows"))]
        names = [f'<a href="{_page_link(dice, path, index, name)}">{name}</a>' for index, name in enumerate(names)]
        style = dice.number(4, "rows as")
        if style == 0:
            rows = "<ul>" + "".join(f"<li>{name}</li>" for name in names) + "</ul>"
        elif style == 1:
            rows = "<table>" + "".join(f"<tr><td>{name}</td><td>{dice.number(9000, path, index) / 100:.2f}</td></tr>"
                                       for index, name in enumerate(names)) + "</table>"
        elif style == 2:
            rows = "".join(f"<article><h2>{name}</h2></article>" for name in names)
        else:
            rows = f"<p>{', '.join(names)}.</p>"
        return rows

    def _refusal(self, dice: Dice, session: str, status: int, words: tuple[str, ...], api: bool,
                 with_form: bool = False) -> FakeAnswer:
        text = dice.pick(words, status, "words")
        if api:
            fields: dict = {dice.pick(_ERRORS, "error field"): text}
            if dice.number(2, "with code"):
                fields[dice.pick(("status", "code", "statusCode"), "code field")] = status
            return _json(status, fields, dice)
        return self._page(dice, session, status, text, _form(dice) if with_form else "")

    def _page(self, dice: Dice, session: str, status: int, title: str, inner: str) -> FakeAnswer:
        title = html.escape(title)
        line = dice.pick(("", "\n", "\n  "), "line")
        box = dice.pick(("main", "div", "section"), "box")
        name = f'{dice.pick(("class", "id"), "attribute")}="{dice.pick(_NOUNS, "class")}-{dice.base36(4, "class")}"'
        extra = "".join(line + tag for tag in dice.some((
            '<meta charset="utf-8">', '<meta name="viewport" content="width=device-width, initial-scale=1">',
            f'<link rel="stylesheet" href="/{dice.base36(8, "css")}.css">', '<meta name="robots" content="noindex">',
            f'<meta name="{dice.pick(_META, "meta")}" content="{dice.number(9, "major")}.{dice.number(40, "minor")}">'),
            1 + dice.number(4, "head"), "head"))
        page = (f'<!DOCTYPE html>{line}<html{dice.pick(("", " lang=en", chr(32) + "lang=" + chr(34) + "en" + chr(34)), "lang")}>'
                f"<head>{extra}{line}<title>{title}</title>{line}</head>{line}<body>{line}<{box} {name}>"
                f"<h1>{title}</h1>{line}{inner}</{box}>{line}</body></html>\n")
        if self._lure is not None:
            page = self._lure.place(page, session)
        return FakeAnswer(status, "text/html; charset=utf-8", page.encode("utf-8", "replace"))

    def _asset(self, dice: Dice, session: str, path: str) -> FakeAnswer:
        if path.lower().endswith(".css"):
            text = (f".{dice.pick(_NOUNS, 'css')}{{margin:{dice.number(40, 'margin')}px;"
                    f"color:#{dice.hex(6, 'colour')}}}\n")
            return FakeAnswer(200, "text/css", text.encode("ascii"))
        if path.lower().endswith(".js"):
            text = f"var {dice.pick(_NOUNS, 'js')}_{dice.base36(5, 'js')}={dice.number(10 ** 6, 'js')};\n"
            return FakeAnswer(200, "text/javascript", text.encode("ascii"))
        return self._refusal(dice, session, 404, _NOT_FOUND, False)


def _lucky(dice: Dice, path: str) -> bool:
    """Does a guess seem to hit? The share differs per attack."""
    return dice.number(100, "guess", path) < 4 + dice.number(14, "luck")


def _form(dice: Dice) -> str:
    user, password = dice.pick(_USER, "user field"), dice.pick(_PASS, "password field")
    return (f'<form method="post" action="/{dice.pick(("login", "signin", "auth", "session"), "action")}">'
            f'<input name="{user}" placeholder="{dice.pick(("User name", "E-mail", "Login", "Account"), "hint")}">'
            f'<input name="{password}" type="password">'
            f'<button>{dice.pick(("Sign in", "Log in", "Continue", "Enter", "Submit"), "button")}</button></form>')


def _plain(path: str) -> str:
    return "/" + unquote(path.split("?", 1)[0]).strip("/")


def _is_collection(path: str) -> bool:
    """Something like /api/orders or /api/orders/7: one plain word, maybe an id."""
    return re.fullmatch(r"(/(api|rest|v\d+)){1,3}/[a-z][a-z-]{1,30}(/\d{1,9})?/?", path, re.IGNORECASE) is not None


def _title(path: str) -> str:
    words = path.strip("/").rsplit("/", 1)[-1].rsplit(".", 1)[0].replace("-", " ").replace("_", " ").strip()
    return words[:_MAX_TITLE].capitalize() or "Home"


def _page_link(dice: Dice, page: str, index: int, name: str) -> str:
    """The address of a page that does not exist until someone asks for it."""
    section = dice.pick(dice.some(_SECTIONS, 5, "sections"), page, index, "section")
    slug = name.lower().replace(" ", dice.pick(("-", "_"), "slug joint"))
    if dice.number(2, "long slug"):
        slug += dice.pick(("-", "_"), "slug joint") + dice.pick(_PEOPLE, page, index, "slug")
    return _LINKS[dice.number(len(_LINKS), "link")].format(section=section, slug=slug, number=_page_number(dice, section, slug))


def _page_number(dice: Dice, section: str, slug: str) -> int:
    return 1000 + dice.number(9_000_000, "page", section, slug)


def _invented(dice: Dice, path: str) -> bool:
    """Did one of our pages link here? The number in the address follows from the rest
    of it and this attack's dice, so nothing has to be remembered."""
    found = _LINKED[dice.number(len(_LINKS), "link")].fullmatch(path)
    return found is not None and int(found["number"]) == _page_number(dice, found["section"], found["slug"])


def _label(link: str, dice: Dice) -> str:
    return dice.pick(_SIGN_IN, "sign in") if _LOGIN.search(link) else _title(link)


def _json(status: int, document: object, dice: Dice) -> FakeAnswer:
    separators = dice.pick((None, (",", ":")), "json spacing")
    text = json.dumps(document, indent=dice.pick((None, None, 2, 4), "json indent"), separators=separators)
    return FakeAnswer(status, "application/json", text.encode("utf-8"))
