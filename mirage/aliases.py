"""Real addresses of the app under a name of their own for each attacker.

A planted address (mirage.watermark) links only an attacker who tries it. One who finds a
real address and comes back for it from elsewhere is not linked. So, for the addresses
the operator allows, a flagged client is shown another name. The edge turns it back into
the real address before anything else happens, so the app keeps working and every rule
sees the real address. A name used by someone else tells whom he has it from.

Design, risks and reasons against it: docs/watermarking.md. What keeps it harmless:

  only what a script or a reader of the source finds   a JSON value, a `data-` attribute,
      a comment. Never a link or a form: a person could pass that address on, and whoever
      got it from him would be taken for him.
  all or nothing     an address that also stands in the answer somewhere we do not
      touch (a script, a text, as part of a longer one) keeps its name everywhere.
  nothing he knows   an address this client asked for or was shown before is left alone.
  nothing he sent    or he could have us make a name for an address of his choice.
"""
from __future__ import annotations

import re
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable

from .paths import canonical
from .variety import Dice
from .watermark import LinkageStore
from .weave import WORDS

ENV_ALIAS_PATHS = "MIRAGE_ALIAS_PATHS"
_PER_ANSWER = 50
_PER_SESSION = 1000
_SESSIONS = 4096

_PATH = rb"(?:\\?/[A-Za-z0-9._~-]+)+"
_IN_JSON = re.compile(rb'(?<=")(' + _PATH + rb')(?=(?:\?[^"\\]*)?"(?!\s*:))')
_IN_DATA = re.compile(rb"""(?<=\s)data-[\w-]+\s*=\s*(?:"(""" + _PATH + rb""")(?=[?"])|'(""" + _PATH + rb""")(?=[?']))""")
_IN_COMMENT = re.compile(rb"(?<![\w.~%:/-])(" + _PATH + rb")(?![\w~%/-])")
# What stands inside these is not markup.
_RAW = (b"script", b"style", b"textarea", b"title", b"xmp", b"noscript", b"iframe")
_TAG_NAME = re.compile(rb"<([a-z][a-z0-9]*)")
_ANY = re.compile(_PATH)
# What is worth looking up, not how a name is recognised: the store does that.
_LONG = re.compile(r"[\w.-]{13,100}")

Spot = tuple[int, int, str]


def prefixes_from(text: str | None) -> tuple[str, ...]:
    """The parts of the app where addresses may be renamed, e.g. "/api/,/internal/"."""
    found = []
    for part in filter(None, (part.strip() for part in (text or "").split(","))):
        prefix = part.rstrip("/") + "/"
        if not re.fullmatch(r"(?:/[A-Za-z0-9._~-]+)+/", prefix) or canonical(prefix.rstrip("/")) != prefix.rstrip("/").lower():
            raise ValueError(f"{ENV_ALIAS_PATHS}: {part!r} is not a plain path like /api/ (the whole site is not allowed)")
        found.append(prefix)
    return tuple(found)


class Aliases:
    def __init__(self, store: LinkageStore, prefixes: Iterable[str], clock: Callable[[], float] = time.time):
        self._store, self._prefixes, self._clock = store, tuple(prefixes), clock
        # For each session: its dice, and what it calls each address (None: by its real name).
        self._sessions: OrderedDict[str, tuple[Dice, OrderedDict[str, str | None]]] = OrderedDict()
        self._lock = threading.Lock()

    def resolve(self, path: str) -> tuple[str, str] | None:
        """The real address behind a name we gave out, and to whom; None for any other."""
        parts = path.split("/")
        for index, part in enumerate(parts):
            if _LONG.fullmatch(part):
                known = self._store.real("/".join(parts[:index + 1]))
                if known is not None:
                    return "/".join((known[0], *parts[index + 1:])), known[1]
        return None

    def asked(self, session: str, path: str) -> None:
        """He asked for this himself, so he knows it."""
        if self._allowed(path):
            with self._lock:
                self._knows(self._names(session)[1], path)

    def shown(self, session: str, body: bytes) -> None:
        """He got this as it is, so he knows every address in it."""
        flat = body.replace(b"\\/", b"/")
        if not any(prefix.encode() in flat for prefix in self._prefixes):
            return
        found = {_plain(match[0]) for match in _ANY.finditer(flat)}
        with self._lock:
            names = self._names(session)[1]
            for path in sorted(filter(self._allowed, found))[:_PER_SESSION]:
                self._knows(names, path)
            self._trim(names)

    def rename(self, session: str, body: bytes, is_json: bool, sent: Iterable[bytes] = ()) -> bytes:
        """The answer with the addresses in it under this session's names."""
        spots = [spot for spot in (_in_json(body) if is_json else _in_html(body)) if self._allowed(spot[2])]
        flat, sent = body.replace(b"\\/", b"/"), tuple(sent)
        with self._lock:
            dice, names = self._names(session)
            fresh, given = {}, {}
            for path in dict.fromkeys(path for _, _, path in spots):
                if path not in names:
                    raw = path.encode()
                    if (len(fresh) < _PER_ANSWER and flat.count(raw) == sum(spot[2] == path for spot in spots)
                            and not any(raw in reading for reading in sent)):
                        fresh[path] = names[path] = _name(dice, path)
                    else:
                        names[path] = None
                if names[path] is not None:
                    given[path] = names[path]
            self._trim(names)
        # Whatever stands in it by its real name he knows now.
        self.shown(session, _ANY.sub(lambda match: given.get(_plain(match[0]), "").encode() or match[0], body))
        if not given:
            return body
        self._store.record_aliases({name: path for path, name in given.items()}, session, self._clock())
        pieces, at = [], 0
        for start, end, path in spots:
            if path in given:
                escaped = b"\\/" in body[start:end]
                name = given[path].encode()
                pieces += (body[at:start], name.replace(b"/", b"\\/") if escaped else name)
                at = end
        return b"".join((*pieces, body[at:]))

    def _knows(self, names: OrderedDict[str, str | None], path: str) -> None:
        """An address, and every one it is built on."""
        while self._allowed(path):
            names.setdefault(path, None)
            path = path.rpartition("/")[0]

    def _allowed(self, path: str) -> bool:
        return any(path.startswith(prefix) and len(path) > len(prefix) for prefix in self._prefixes) and (
            not {".", ".."} & set(path.split("/")))

    def _names(self, session: str) -> tuple[Dice, OrderedDict[str, str | None]]:
        found = self._sessions.setdefault(session, (Dice(), OrderedDict()))
        self._sessions.move_to_end(session)
        while len(self._sessions) > _SESSIONS:
            self._sessions.popitem(last=False)
        return found

    @staticmethod
    def _trim(names: OrderedDict[str, str | None]) -> None:
        while len(names) > _PER_SESSION:
            names.popitem(last=False)


def _name(dice: Dice, path: str) -> str:
    """Another last segment, saying nothing of the real one. What stands before it stays:
    a rule in front of us for a part of the site goes on applying to it."""
    where, _, last = path.rpartition("/")
    ending = re.search(r"\.[A-Za-z0-9]{1,5}$", last)
    kind = dice.number(5, "alias kind")
    if kind < 3:
        name = dice.opaque(kind, "alias", path)
    else:
        words = dice.some(WORDS, 1 + dice.number(3, "alias words"), "alias word", path)
        tail = str(10 ** 18 + dice.number(9 * 10 ** 18, "alias", path)) if kind == 3 else dice.opaque(2, "alias", path)
        name = dice.pick("-_", "alias joint").join((*words, tail))
    return f"{where}/{name}{ending[0] if ending else ''}"


def _in_json(body: bytes) -> list[Spot]:
    return [_spot(match, 1) for match in _IN_JSON.finditer(body)]


def _in_html(body: bytes) -> list[Spot]:
    """Walks the page once; at anything left open it stops, as the rest is not markup."""
    spots, lower, at = [], body.lower(), 0
    while (at := lower.find(b"<", at)) >= 0:
        if lower.startswith(b"<!--", at):
            end = lower.find(b"-->", at + 4)
            if end < 0:
                break
            if not lower.startswith(b"[if", at + 4):
                spots += [_spot(match, 1) for match in _IN_COMMENT.finditer(body, at + 4, end)]
            at = end + 3
            continue
        name = _TAG_NAME.match(lower, at)
        if name is None:
            at += 1
            continue
        end = lower.find(b">", at)
        if end < 0:
            break
        spots += [_spot(match, match.lastindex) for match in _IN_DATA.finditer(body, at, end)]
        at = end
        if name[1] in _RAW:
            at = lower.find(b"</" + name[1], end)
            if at < 0:
                break
            at += 2
    return spots


def _spot(match: re.Match[bytes], group: int) -> Spot:
    # The full stop at the end of a sentence in a comment is not part of the address.
    text = match[group].rstrip(b".")
    return match.start(group), match.start(group) + len(text), _plain(text)


def _plain(path: bytes) -> str:
    return path.replace(b"\\/", b"/").rstrip(b".").decode("ascii")
