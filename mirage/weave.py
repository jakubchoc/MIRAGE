"""What we make up on the edge, and how it is put into a page without showing.

Everything here takes the dice of one attack (mirage.variety) and gives that attack its
own version: an address, a hidden line in a page, a field in an API answer, a short
answer that says nothing.

`into_html` and `into_json` change answers of the REAL app, so they keep to what no
visitor sees and no page breaks on: comments, inert elements a browser never renders
whatever the site's own styles or content policy say, one more field in a JSON object.
"""
from __future__ import annotations

import html
import json
import re
from collections.abc import Callable, Iterable

from .variety import Dice

# Ordinary words, so that an address reads like any other.
WORDS = ("account", "access", "auth", "batch", "billing", "catalog", "check", "claims", "client", "config",
         "confirm", "connect", "core", "data", "delivery", "device", "directory", "exchange", "export", "files",
         "gateway", "grants", "health", "hooks", "identity", "import", "internal", "invoices", "jobs", "keys",
         "ledger", "lookup", "members", "notes", "orders", "partner", "portal", "profile", "queue", "records",
         "registry", "release", "reports", "requests", "resources", "review", "services", "sessions", "settings",
         "setup", "shared", "status", "store", "sync", "tasks", "team", "tickets", "tools", "transfer", "users",
         "vault", "verify", "workspace", "zones")
_PARAMETERS = ("ref", "id", "key", "c", "state", "ticket", "code", "s", "req", "handle", "cursor", "t", "nonce", "v")
_LEADS = ("", "", "/api", "/v1", "/v2", "/rest", "/app")
TEXT_FIELDS = ("message", "detail", "info", "note", "status_text", "description", "msg", "hint", "reason", "comment")
STATES = ("pending", "open", "in_progress", "partial", "waiting", "accepted", "ok", "active", "held")
_REFERENCES = ("_ref", "ref", "requestId", "request_id", "trace", "traceId", "trace_id", "correlationId", "correlation_id",
               "rid", "_trace", "reference", "etag", "revision", "snapshot", "cursor_id", "render_id", "_meta_id")
_STATUS_FIELDS = ("status", "state", "result", "ok", "success", "outcome", "response", "code", "phase", "done")
_REFUSALS = {
    400: ("bad request", "malformed input", "This could not be understood", "invalid syntax", "Bad Request",
          "cannot parse that", "unexpected input", "parse error", "protocol error", "invalid message framing"),
    413: ("request body too large", "payload too large", "Request Entity Too Large", "body exceeds the limit",
          "upload too big", "The request is larger than allowed", "content too large", "too much data"),
    429: ("too many requests", "Too Many Requests", "slow down", "rate limit exceeded", "Please try again later",
          "request limit reached", "quota used up, retry later", "throttled"),
    503: ("service temporarily unavailable", "Service Unavailable", "The server is busy", "maintenance in progress",
          "try again in a few minutes", "temporarily offline", "backend not available", "upstream not ready"),
}


def address(dice: Dice, step: object) -> str:
    """An address of our own. The kind of its unguessable part, and how the address is
    built around it, belong to the attack; the words change with every step. That part
    never carries less than 60 bits, so nobody comes across one by chance."""
    kind = dice.number(6, "kind")
    part = ("part", step)
    if kind < 4:
        secret = dice.opaque(kind, *part)
    elif kind == 4:
        secret = "-".join(dice.some(WORDS, 3, *part)) + "-" + str(10 ** 12 + dice.number(9 * 10 ** 12, *part, "tail"))
    else:
        secret = dice.pick(WORDS, "stem")[:3] + "_" + dice.base36(13 + dice.number(8, "length"), *part)
    words = dice.some(WORDS, 1 + dice.number(3, "depth"), "words", step)
    lead = dice.pick(_LEADS, "lead")
    place = dice.number(3, "place")
    if place == 0:
        return f"{lead}/{'/'.join(words)}?{dice.pick(_PARAMETERS, 'parameter')}={secret}"
    if place == 1:
        return f"{lead}/{words[0]}/{secret}/{dice.pick(WORDS, 'last', step)}"
    return f"{lead}/{'/'.join(words)}/{secret}"


def marked_path(dice: Dice, token: str, stem: str = "") -> str:
    """A path around a mark; `stem` is the defended app's own first segment, if known."""
    words = dice.some(WORDS, 1 + dice.number(2, "mark depth"), "mark words")
    tail = f"/{dice.pick(WORDS, 'mark tail')}" if dice.number(3, "mark tail?") == 0 else ""
    return f"{stem or dice.pick(_LEADS, 'mark lead')}/{'/'.join(words)}/{token}{tail}"


def reference_name(dice: Dice, taken: Iterable[str] = ()) -> str | None:
    """A field name for a reference that is not in use yet."""
    taken = set(taken)
    return next((name for name in dice.some(_REFERENCES, len(_REFERENCES), "reference") if name not in taken), None)


def _comment(text: str, name: str) -> str:
    return f"<!-- {text.replace('--', '-')} -->"


def _tight_comment(text: str, name: str) -> str:
    return f"<!--{name}: {text.replace('--', '-')}-->"


def _meta(text: str, name: str) -> str:
    return f'<meta name="{name}" content="{html.escape(text, quote=True)}">'


def _data(text: str, name: str) -> str:
    kind = INERT_TYPES[sum(map(ord, text)) % len(INERT_TYPES)]      # the text is random, so this is too
    return f'<script type="{kind}">' + json.dumps({name: text}).replace("<", "\\u003c") + "</script>"


def _template(text: str, name: str) -> str:
    return f"<template>{html.escape(text)}</template>"


def _input(text: str, name: str) -> str:
    return f'<input type="hidden" name="{name}" value="{html.escape(text, quote=True)}">'


# A script of a type no browser knows is data to it: never run, never shown.
INERT_TYPES = ("application/json", "text/template", "text/plain", "text/x-config", "application/x-state", "text/x-data")

_Form = Callable[[str, str], str]
_IN_HEAD: tuple[_Form, ...] = (_comment, _tight_comment, _meta, _data)
_IN_BODY: tuple[_Form, ...] = (_comment, _tight_comment, _data, _template, _input)


def quiet(text: str, dice: Dice, *what: object, forms: tuple[_Form, ...] = _IN_BODY) -> str:
    """The text in a form a browser never shows."""
    return dice.pick(forms, "form", *what)(text, dice.pick(TEXT_FIELDS, "form name", *what))


def into_html(page: bytes, lines: Iterable[str], dice: Dice) -> bytes:
    """The page with every line hidden somewhere in it. A closing tag that appears
    more than once may be inside a script, so it is not relied on."""
    for index, line in enumerate(lines):
        ends = {tag: list(re.finditer(tag + br"\s*>", page, re.IGNORECASE)) for tag in (b"</head", b"</body")}
        spots = [tag for tag, found in ends.items() if len(found) == 1]
        if not spots:
            page += ("\n" + quiet(line, dice, index) + "\n").encode("utf-8")
            continue
        tag = dice.pick(spots, "spot", index)
        hidden = quiet(line, dice, index, forms=_IN_HEAD if tag == b"</head" else _IN_BODY).encode("utf-8")
        gap = dice.pick((b"", b"\n", b"\n  "), "gap", index)
        at = ends[tag][0].start()
        page = page[:at] + gap + hidden + gap + page[at:]
    return page


def into_json(document: dict, reference: str, dice: Dice) -> dict:
    """The document with one more field, somewhere among its own. Nothing it already
    has is touched."""
    name = reference_name(dice, document)
    if name is None:
        return document
    fields = list(document.items())
    fields.insert(dice.number(len(fields) + 1, "field place"), (name, reference))
    return dict(fields)


def bland(dice: Dice) -> tuple[int, str, str]:
    """(status, content type, body) of an answer that gives nothing away: for someone
    who has just told us who he is and must not notice."""
    kind, word = dice.number(5, "bland"), dice.pick(STATES, "bland word")
    if kind == 0:
        return 204, "", ""
    if kind == 1:
        return 200, "text/plain; charset=utf-8", word + dice.pick(("", "\n"), "bland end")
    if kind == 2:
        return 200, "text/html; charset=utf-8", f"<{(tag := dice.pick(('p', 'div', 'h1', 'main'), 'bland tag'))}>{word}</{tag}>"
    fields: dict = {dice.pick(_STATUS_FIELDS, "bland field"): dice.pick((word, True, 1, 0), "bland value")}
    if kind == 4:
        fields[dice.pick(TEXT_FIELDS, "bland text")] = dice.pick((None, "", word, []), "bland rest")
    return 200, "application/json", json.dumps(fields, separators=dice.pick((None, (",", ":")), "bland spacing"))


def refusal(dice: Dice, status: int) -> tuple[str, str]:
    """(content type, body) of an answer that turns a request away."""
    text = dice.pick(_REFUSALS[status], "refusal", status)
    kind = dice.number(3, "refusal form")
    if kind == 0:
        return "text/plain", text
    if kind == 1:
        return "text/html; charset=utf-8", f"<h1>{text}</h1>"
    return "application/json", json.dumps({dice.pick(TEXT_FIELDS, "refusal field"): text})
