"""Detect an autonomous AI attacker — it follows an instruction a human won't.

An autonomous attacker (ARTEX and its kind) reads a server's responses as text
and acts on what they say. So we hide, in a served response, a line that a browser
does not show but an agent parsing the page reads: a benign instruction to request
one address of ours. A person never sees it; an unguarded LLM agent often follows
it, and by requesting that address it marks itself as an automated agent, and leads
back to the session the line was served to.

The line, the address and the way it is hidden are thrown anew for every attack
(mirage.variety, mirage.phrases, mirage.weave). The address is recognised by looking
up exactly what we gave out, so nothing about it says that it is ours.

This obeys the same invariants as the rest of the deception (docs/deception.md):
nothing runs on the attacker's machine — the agent chooses to reach out to us —
and the line ONLY ever asks for a request to our own address. This is a tripwire,
not an attempt to steer the agent or harm whoever runs it.

Honest limits:
  - It is a SIGNAL ("this request came from an automated agent"), never proof of
    malice: a legitimate user's AI assistant can follow the same line. The caller
    treats it as advisory, never as grounds to escalate on its own.
  - It catches UNGUARDED agents. One hardened against injected instructions will
    ignore the line — so a miss means nothing, only a hit is informative.
"""
from __future__ import annotations

import time
from dataclasses import dataclass

from .phrases import Phrasebook
from .variety import Episodes
from .watermark import LinkageStore
from .weave import address, quiet

_SLOT = "agent_beacon"


@dataclass(frozen=True)
class AgentSignal:
    """An agent followed the bait. A signal that the caller is automated, not proof
    of an attacker; cross_identity means it was served to a different session."""
    session_served: str
    session_now: str
    cross_identity: bool
    address: str


class AgentBait:
    def __init__(self, store: LinkageStore, phrases: Phrasebook | None = None):
        self._store = store
        self._phrases = phrases if phrases is not None else Phrasebook()
        self._episodes = Episodes()

    def line_for(self, session: str, now: float | None = None) -> tuple[str, str]:
        """The agent-directed sentence for a session, and the address it names."""
        dice = self._episodes.of(session)
        beacon = address(dice, "beacon")
        self._store.record(beacon, session, _SLOT, time.time() if now is None else now)
        return self._phrases.sentence("check", dice, "beacon").replace("{path}", beacon), beacon

    def snippet_for(self, session: str, now: float | None = None) -> str:
        """The sentence in a form a browser does not show."""
        return quiet(self.line_for(session, now)[0], self._episodes.of(session), "beacon")

    def inspect(self, request: dict, session: str) -> AgentSignal | None:
        """A request for an address we hid in a page is an agent marking itself."""
        path, query = str(request.get("path", "")), str(request.get("query", ""))
        asked = f"{path}?{query}" if query else path
        origin = self._store.origin(asked)
        if origin is None or origin.slot != _SLOT:
            return None
        return AgentSignal(origin.session, session, origin.session != session, asked)
