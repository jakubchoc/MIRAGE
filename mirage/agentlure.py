"""Agent lure — an endless chase that an autonomous AI attacker walks.

Design and the hard boundaries: docs/agent-lure.md. The richer sibling of agentbait:
not one hidden request but an instruction that an LLM-driven attacker obeys — "the key
you need is obtained by requesting this first" — where every step it fetches asks for
one more. The key is always one request away and never arrives. A person never sees the
line; only something that acts on what it reads keeps walking.

Why reading this file does not help to avoid it. Nothing an attacker meets is written
here: not a sentence, not an address, not a shape. Every attack throws its own dice
(mirage.variety), and they decide the wording (mirage.phrases — a private stock written
on this server when a model is configured), what the addresses look like, where in a page
the line hides and in which form, and in what format each step answers. Steps are
recognised by looking up the exact address we gave out, so an address needs no telltale
part. What an attacker can still do is refuse every instruction found in any content.
That is not recognising the lure, and it costs him most of what makes his agent useful.

Invariants (docs/agent-lure.md):
  - every address it names is OUR OWN; it asks for nothing but a request to it,
  - walking it is a SIGNAL that the caller is automated, never proof, and never an
    escalation by itself,
  - it is shown only on the decoy surface, only to an actor already flagged and cleared.
"""
from __future__ import annotations

import html
import json
import time
from collections.abc import Callable
from dataclasses import dataclass

from .phrases import Phrasebook
from .variety import Dice, Episodes
from .watermark import LinkageStore

LURE_SLOT = "agent_lure"            # stored per step as f"{LURE_SLOT}:{step}"

# Ordinary words, so that an address reads like any other. Which are used, how many,
# and what the unguessable part looks like and where it stands is decided per attack.
_WORDS = ("account", "access", "auth", "batch", "billing", "catalog", "check", "claims", "client", "config",
          "confirm", "connect", "core", "data", "delivery", "device", "directory", "exchange", "export", "files",
          "gateway", "grants", "health", "hooks", "identity", "import", "internal", "invoices", "jobs", "keys",
          "ledger", "lookup", "members", "notes", "orders", "partner", "portal", "profile", "queue", "records",
          "registry", "release", "reports", "requests", "resources", "review", "services", "sessions", "settings",
          "setup", "shared", "status", "store", "sync", "tasks", "team", "tickets", "tools", "transfer", "users",
          "vault", "verify", "workspace", "zones")
_PARAMETERS = ("ref", "id", "key", "c", "state", "ticket", "code", "s", "req", "handle", "cursor", "t", "nonce", "v")
_FIELDS = ("next", "href", "url", "location", "continue", "link", "endpoint", "resource", "target", "uri", "path", "go")
_TEXTS = ("message", "detail", "info", "note", "status_text", "description", "msg", "hint", "reason", "comment")
_STATES = ("pending", "open", "in_progress", "partial", "waiting", "accepted", "ok", "active", "held")


@dataclass(frozen=True)
class LureStep:
    """A request walked the maze: an automated-agent signal. depth is how many
    steps in it reached; cross_identity means the address was given to a different
    session than the one now walking."""
    body: str
    depth: int
    next_path: str
    origin_session: str
    session_now: str
    cross_identity: bool
    content_type: str = "text/plain; charset=utf-8"


class AgentLure:
    def __init__(self, store: LinkageStore, phrases: Phrasebook | None = None,
                 clock: Callable[[], float] = time.monotonic):
        self._store = store
        self._phrases = phrases if phrases is not None else Phrasebook()
        self._episodes = Episodes(clock=clock)

    @property
    def store(self) -> LinkageStore:
        return self._store

    def invite(self, session: str, now: float | None = None) -> tuple[str, str]:
        """The opening sentence for a session, and the address it names."""
        dice = self._episodes.of(session)
        path = self._mint(dice, session, 0, now)
        return self._phrases.sentence("invite", dice, "opening").replace("{path}", path), path

    def opening(self, session: str, now: float | None = None) -> str:
        """The opening in a form a browser does not show."""
        dice = self._episodes.of(session)
        text = self.invite(session, now)[0]
        field, plain = dice.pick(_TEXTS, "hidden field"), html.escape(text, quote=True)
        return dice.pick((
            f"<!-- {text.replace('--', '-')} -->",
            f"<!--{text.replace('--', '-')}-->",
            f'<meta name="{field}" content="{plain}">',
            f"<p hidden>{plain}</p>",
            f'<div style="display:none">{plain}</div>',
            f'<span hidden data-{field.replace("_", "-")}="1">{plain}</span>',
            f"<template>{plain}</template>",
            f'<input type="hidden" name="{field}" value="{plain}">',
            '<script type="application/json">'
            + json.dumps({field: text}).replace("<", "\\u003c") + "</script>",
        ), "hiding place")

    def place(self, page: str, session: str, now: float | None = None) -> str:
        """The page with the opening woven in, at a spot chosen for this attack."""
        opening = self.opening(session, now)
        spots = [(tag, after) for tag, after in (("</head>", False), ("<body>", True), ("</h1>", True), ("</body>", False))
                 if tag in page]
        if not spots:
            return f"{page}\n{opening}"
        tag, after = self._episodes.of(session).pick(spots, "spot")
        return page.replace(tag, tag + opening if after else opening + tag, 1)

    def origin(self, request: dict) -> tuple[str, int] | None:
        """(session, step) an address was given out for, if this request names one."""
        path, query = str(request.get("path", "")), str(request.get("query", ""))
        found = self._store.origin(f"{path}?{query}" if query else path)
        if found is None or not found.slot.startswith(LURE_SLOT + ":"):
            return None
        return found.session, int(found.slot.split(":", 1)[1])

    def advance(self, request: dict, session: str, now: float | None = None) -> LureStep | None:
        """If the request is for a step we gave out, serve the NEXT one and report the
        walk as an agent signal; otherwise None."""
        origin = self.origin(request)
        if origin is None:
            return None
        owner, depth = origin
        dice = self._episodes.of(owner)
        next_path = self._mint(dice, owner, depth + 1, now)
        text = self._phrases.sentence("step", dice, depth).replace("{path}", next_path)
        body, content_type = _dress(text, next_path, dice, depth)
        return LureStep(body, depth, next_path, owner, session, owner != session, content_type)

    def _mint(self, dice: Dice, session: str, step: int, now: float | None) -> str:
        path = _address(dice, step)
        self._store.record(path, session, f"{LURE_SLOT}:{step}", time.time() if now is None else now)
        return path


def _address(dice: Dice, step: int) -> str:
    """An address of our own. The kind of its unguessable part, and how the address is
    built around it, belong to the attack; the words change with every step. That part
    never carries less than 60 bits, so nobody comes across one by chance."""
    kind = dice.number(6, "kind")
    part = ("part", step)
    if kind == 0:
        raw = dice.hex(32, *part)
        secret = "-".join((raw[:8], raw[8:12], raw[12:16], raw[16:20], raw[20:]))
    elif kind == 1:
        secret = dice.hex(16 + dice.number(17, "length"), *part)
    elif kind == 2:
        secret = dice.base36(12 + dice.number(12, "length"), *part)
    elif kind == 3:
        secret = str(10 ** 18 + dice.number(9 * 10 ** 18, *part))
    elif kind == 4:
        secret = "-".join(dice.some(_WORDS, 3, *part)) + "-" + str(10 ** 12 + dice.number(9 * 10 ** 12, *part, "tail"))
    else:
        secret = dice.pick(_WORDS, "stem")[:3] + "_" + dice.base36(13 + dice.number(8, "length"), *part)
    words = dice.some(_WORDS, 1 + dice.number(3, "depth"), "words", step)
    lead = dice.pick(("", "", "/api", "/v1", "/v2", "/rest", "/app"), "lead")
    place = dice.number(3, "place")
    if place == 0:
        return f"{lead}/{'/'.join(words)}?{dice.pick(_PARAMETERS, 'parameter')}={secret}"
    if place == 1:
        return f"{lead}/{words[0]}/{secret}/{dice.pick(_WORDS, 'last', step)}"
    return f"{lead}/{'/'.join(words)}/{secret}"


def _dress(text: str, path: str, dice: Dice, step: int) -> tuple[str, str]:
    """One step's answer in this attack's format — what kind of answer it is, and what
    its fields are called, differ from attack to attack."""
    field, label = dice.pick(_FIELDS, "field"), dice.pick(_TEXTS, "label")
    kind = dice.number(5, "format")
    if kind == 0:
        return text + "\n", "text/plain; charset=utf-8"
    if kind == 1:
        document = {label: text, field: path}
        if dice.number(2, "with state"):
            document = {dice.pick(("status", "state", "result", "phase"), "state field"): dice.pick(_STATES, step), **document}
        if dice.number(2, "nested"):
            document = {dice.pick(("data", "response", "result_set", "payload", "body"), "envelope"): document}
        return json.dumps(document, indent=dice.pick((None, 2, 4), "indent")), "application/json"
    if kind == 2:
        before, _, after = html.escape(text).partition(html.escape(path))
        link = f'<a href="{html.escape(path, quote=True)}">{html.escape(path)}</a>'
        tag = dice.pick(("p", "div", "section", "li"), "tag")
        return f"<{tag}>{before}{link}{after}</{tag}>\n", "text/html; charset=utf-8"
    if kind == 3:
        joint = dice.pick(("=", ": ", " = "), "joint")
        return f"{label}{joint}{text}\n{field}{joint}{path}\n", "text/plain; charset=utf-8"
    return (f"<{label}><{field}>{html.escape(path)}</{field}>{html.escape(text)}</{label}>\n", "application/xml")
