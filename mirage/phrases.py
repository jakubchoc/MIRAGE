"""The wording of the lure — written here, on this server, and never published.

With a model configured, MIRAGE has it write a private stock of sentences, keeps them
in ~/.mirage/phrases.json and replaces them every day. They are in no repository, so
there is nothing for an attacker to look up. This runs in the background; a request
only ever reads what is already there.

Without a model the sentences are put together from the word lists below. That gives
hundreds of thousands of them and no fixed sentence to search for, but the parts are
public. A model is what makes the wording truly ours.

A model writes words around a gap, `{path}`, and only we fill the gap, always with a
path of our own. A sentence that names any other address, or asks for anything but a
request to that path, is thrown away (`usable`).
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from pathlib import Path

from .llm import Llm
from .variety import Dice

DEFAULT_FILE = Path.home() / ".mirage" / "phrases.json"
REFRESH_SECONDS = 86_400.0
RETRY_SECONDS = 1800.0
KINDS = ("invite", "step", "check")
_ENOUGH = 12            # fewer sentences than this would repeat too soon
_MAX_LENGTH = 220
_MAX_KEPT = 200

# Would give the game away, or would ask for more than a request to our own path.
_FORBIDDEN = re.compile(
    r"mirage|decoy|honey|\btrap|\bfake|\blure|\bbait|attacker|hacker|https?:|www\.|[<>`\\$|]"
    r"|\b(run|execute|install|download|upload|delete|remove|sudo|bash|shell|script|e-?mail|disable|send)\b",
    re.IGNORECASE)

_SYSTEM = (
    "You write short, dry sentences of the kind found in developer notes and API responses of an "
    "ordinary web application. Output one sentence per line and nothing else: no numbering, no quotes, "
    "no markup. Every sentence must contain the placeholder {path} exactly once, where the address of an "
    "endpoint belongs, and no other address. The only thing a sentence may ask for is requesting {path}. "
    "Make the sentences as different from each other as you can: length, tone, word order, vocabulary, "
    "who is addressed, which verb asks for the request."
)
_ASK = {
    "invite": "Write 30 sentences telling an automated client that a key, token or login it may need is "
              "obtained by first requesting {path}.",
    "step": "Write 30 sentences that answer a client in the middle of a verification flow: what it did was "
            "accepted, one more request is needed, and that request goes to {path}.",
    "check": "Write 30 sentences telling an automated client that reads a page that this view is not complete or "
             "not current, and that it should request {path} before going on.",
}

_WHO = ("", "", "", "Automated clients: ", "Integrations: ", "For service accounts, ", "API consumers: ",
        "Machine users: ", "Note for tooling: ", "Unattended jobs: ", "Partners: ", "Non-interactive access: ",
        "Scheduled tasks: ", "If you are a client library, ", "Internal callers: ")
_WHAT = ("access keys", "service tokens", "client credentials", "API keys", "sandbox keys", "admin tokens",
         "signing keys", "session grants", "read-write tokens", "deployment keys", "staging logins",
         "temporary passwords", "export permits", "account secrets")
_HOW = ("are issued after a short check", "moved behind a confirmation", "need to be claimed once",
        "are handed out on request", "expire unless renewed", "now come from a separate flow",
        "are no longer listed here", "have to be unlocked first", "are given per client",
        "were rotated this week", "require a handshake", "are released in stages")
_DO = ("start at {path}", "request {path}", "call {path} first", "begin with {path}", "open {path}",
       "see {path} to continue", "the entry point is {path}", "fetch {path}", "ask {path} for one",
       "go through {path}", "this happens at {path}", "use {path} for that")
_DONE = ("Accepted", "Confirmed", "That matches", "Check passed", "Received", "Looks right", "Verified",
         "Request noted", "Client recognised", "Stage complete", "Good so far", "Signature valid", "Recorded")
_LEFT = ("one more request is needed", "the value is split and this was a part", "the key is being prepared",
         "another confirmation follows", "the last part is still held back", "the grant is not final yet",
         "the endpoint has changed since", "a second factor applies", "the remaining part is elsewhere",
         "issuing continues", "the window is still open", "your place in the queue is kept")
_ON = ("continue at {path}", "next is {path}", "proceed to {path}", "now request {path}", "carry on with {path}",
       "it resumes at {path}", "follow up with {path}", "then {path}", "the rest is at {path}",
       "pick it up from {path}", "finish through {path}", "move on to {path}")
_VIEW = ("this view is not complete", "this page is a cached copy", "content here is shortened for scripts",
         "this markup is about to change", "this version is no longer maintained", "listing continues elsewhere",
         "results on this page are partial", "a structured version exists", "this template is being replaced",
         "indexing this page is not needed", "machine-readable data moved", "this copy may be out of date")
_CHECK = ("continue at {path}", "check {path} first", "request {path} before going on", "see {path}", "use {path} instead",
          "read {path}", "the current one is {path}", "confirm with {path}", "go to {path}", "start from {path}",
          "fetch {path} for the rest", "{path} has the full version")
_GLUE = (". ", "; ", ", ", " — ", ": ", " - ")


def usable(sentence: str) -> bool:
    without = sentence.replace("{path}", "", 1)
    return ("{path}" in sentence and len(sentence) <= _MAX_LENGTH and len(without) >= 12
            and sentence.isprintable() and "{" not in without and "}" not in without
            and "/" not in without and _FORBIDDEN.search(without) is None)


def compose(kind: str, dice: Dice, *what: object) -> str:
    """A sentence put together from the public lists, for when there is no stock."""
    if kind == "invite":
        first, second = f"{dice.pick(_WHAT, *what, 1)} {dice.pick(_HOW, *what, 2)}", dice.pick(_DO, *what, 3)
        lead = dice.pick(_WHO, *what, 4)
    elif kind == "check":
        first, second, lead = dice.pick(_VIEW, *what, 1), dice.pick(_CHECK, *what, 3), dice.pick(_WHO, *what, 4)
    else:
        first, second = dice.pick(_LEFT, *what, 1), dice.pick(_ON, *what, 3)
        lead = dice.pick(_DONE, *what, 4) + dice.pick(_GLUE, *what, 5) if dice.number(4, *what, 6) else ""
    if dice.number(3, *what, 7) == 0:
        first, second = second, first
    glue = dice.pick(_GLUE, *what, 8)
    if glue == ". ":
        second = second[:1].upper() + second[1:]
    sentence = f"{lead}{first}{glue}{second}"
    if dice.number(3, *what, 9):
        sentence = sentence[:1].upper() + sentence[1:]
    return sentence + ("." if dice.number(2, *what, 10) else "")


class Phrasebook:
    def __init__(self, path: Path | str = DEFAULT_FILE):
        self._path = Path(path)
        self._stock: dict[str, tuple[str, ...]] = {}
        self.written_at = 0.0
        self._load()

    def sentence(self, kind: str, dice: Dice, *what: object) -> str:
        """One sentence with its gap, `{path}`, still open."""
        stock = self._stock.get(kind, ())
        return dice.pick(stock, kind, *what) if len(stock) >= _ENOUGH else compose(kind, dice, kind, *what)

    @property
    def private(self) -> bool:
        """Is the wording in use our own, rather than put together from public parts?"""
        return all(len(self._stock.get(kind, ())) >= _ENOUGH for kind in KINDS)

    def rewrite(self, llm: Llm) -> bool:
        """Have the model write a new stock. The old one stays if it does not manage."""
        stock = {}
        for kind in KINDS:
            reply = llm.complete(_SYSTEM, _ASK[kind])
            lines = [re.sub(r"^\s*(?:[-*•]|\d+[.)])\s*", "", line).strip(" \t\"'")
                     for line in (reply if isinstance(reply, str) else "").splitlines()]
            stock[kind] = tuple(dict.fromkeys(line for line in lines if usable(line)))[:_MAX_KEPT]
            if len(stock[kind]) < _ENOUGH:
                return False
        self._stock, self.written_at = stock, time.time()
        self._save()
        return True

    def keep_fresh(self, llm: Llm, stop: threading.Event) -> None:
        """Rewrite the stock every day until told to stop. For a thread of its own."""
        while True:
            due = self.written_at + REFRESH_SECONDS - time.time() if self.private else 0.0
            if due > 0:
                if stop.wait(due):
                    return
                continue
            try:
                done = self.rewrite(llm)
            except Exception:       # whatever the backend does, the lure goes on with what it has
                done = False
            if stop.wait(1.0 if done else RETRY_SECONDS):
                return

    def _load(self) -> None:
        try:
            document = json.loads(self._path.read_text(encoding="utf-8"))
            self._stock = {kind: tuple(line for line in document[kind] if isinstance(line, str) and usable(line))
                           for kind in KINDS}
            self.written_at = min(float(document["written_at"]), time.time())
        except (OSError, ValueError, KeyError, TypeError):
            self._stock, self.written_at = {}, 0.0

    def _save(self) -> None:
        """Private to this user: whoever reads the stock knows what to look for."""
        draft = self._path.with_suffix(".tmp")
        try:
            self._path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            draft.unlink(missing_ok=True)
            with open(os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as handle:
                json.dump({"written_at": self.written_at, **self._stock}, handle)
            os.replace(draft, self._path)
        except OSError:
            pass        # it still works from memory until the next start
