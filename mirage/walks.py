"""How far each decoyed client has walked into the agent lure.

The edge serves the lure (mirage.agentlure) and notes on the log line which step a
request reached and how long that request was held. This module reads those notes
back, per client address, for the console, the alert and the hold.

A walk says that something automated acted on a line no person sees. It is a
signal, not proof, and nothing is escalated on it. How many tokens it cost the
other side is not known here and is not claimed.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .directives import MARK_DECOY, MAX_DELAY_SECONDS, normalize_client

if TYPE_CHECKING:
    from .incident import Incident

_MAX_STEP = 1_000_000


@dataclass(frozen=True)
class LureNote:
    step: int       # which step of the chase this request reached, from 1
    held: float     # seconds the edge held it


@dataclass(frozen=True)
class Walk:
    steps: int      # the deepest step reached
    held: float     # seconds spent waiting for our answers, all steps together
    first: float
    last: float


def note_of(record: dict) -> LureNote | None:
    """The note on a log line, validated: only a line the edge marked as its own
    fake answer can carry one."""
    note = record.get("lure")
    if type(note) is not dict or record.get("enforced") != MARK_DECOY:
        return None
    step, held = note.get("step"), note.get("held")
    if type(step) is not int or not 1 <= step <= _MAX_STEP:
        return None
    if type(held) not in (int, float) or not 0 <= held <= MAX_DELAY_SECONDS:
        return None
    return LureNote(step, float(held))


def walks(incidents: Iterable[Incident]) -> dict[str, Walk]:
    """Client address -> his walk, over every request in view."""
    found: dict[str, Walk] = {}
    for incident in incidents:
        for request in incident.detection.requests:
            address = normalize_client(request.src) if request.lure is not None else None
            if address is None:
                continue
            note, at, known = request.lure, request.timestamp, found.get(address)
            found[address] = Walk(note.step, note.held, at, at) if known is None else Walk(
                max(known.steps, note.step), known.held + note.held,
                min(known.first, at), max(known.last, at))
    return found


def duration(seconds: float) -> str:
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds}s"
    minutes, seconds = divmod(seconds, 60)
    return f"{minutes}m {seconds}s" if minutes < 60 else f"{minutes // 60}h {minutes % 60}m"
