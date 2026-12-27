"""How busy the fake app keeps each decoyed client.

The edge notes on the log line of every answer it made up itself how long the request
was held and, if it was a step of the agent lure (mirage.agentlure), which one. This
module adds those notes up per client address, for the console, the alert and the hold.

Requests and waiting count for everyone: a script, an AI, a person. Steps say one thing
more, that something automated acted on a line no person sees. That is a signal, not
proof, and nothing is escalated on it. What any of it cost the other side beyond the
time is not known here and is not claimed.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .directives import MARK_DECOY, MAX_DELAY_SECONDS, normalize_client

if TYPE_CHECKING:
    from .incident import Incident

_MAX_STEP = 1_000_000
# This many answers within this long is a program at work, not a person who was sent
# here by mistake and is wondering what happened to the site.
PROGRAM_REQUESTS = 60
PROGRAM_SECONDS = 600.0


@dataclass(frozen=True)
class FakeNote:
    held: float     # seconds the edge held the request
    step: int = 0   # which step of the lure it reached, from 1; 0 for anything else


@dataclass(frozen=True)
class Visit:
    requests: int       # answered by the fake app
    held: float         # seconds spent waiting for those answers, all together
    first: float
    last: float
    steps: int = 0      # the deepest step of the lure reached
    # When he last did what only a program does: that pace, or a step of the lure.
    last_automated: float | None = None


def note_of(record: dict) -> FakeNote | None:
    """The note on a log line, validated: only a line the edge marked as its own
    fake answer can carry one. A missing or odd value counts as nothing."""
    if record.get("enforced") != MARK_DECOY:
        return None
    held, step = record.get("held"), record.get("lure_step")
    return FakeNote(float(held) if type(held) in (int, float) and 0 <= held <= MAX_DELAY_SECONDS else 0.0,
                    step if type(step) is int and 1 <= step <= _MAX_STEP else 0)


def visits(incidents: Iterable[Incident]) -> dict[str, Visit]:
    """Client address -> his time in the fake app, over every request in view."""
    notes: dict[str, list[tuple[float, FakeNote]]] = {}
    for incident in incidents:
        for request in incident.detection.requests:
            address = normalize_client(request.src) if request.fake is not None else None
            if address is not None:
                notes.setdefault(address, []).append((request.timestamp, request.fake))
    return {address: _visit(sorted(noted, key=lambda item: item[0])) for address, noted in notes.items()}


def _visit(noted: list[tuple[float, FakeNote]]) -> Visit:
    automated = [at for index, (at, note) in enumerate(noted) if note.step or (
        index + 1 >= PROGRAM_REQUESTS and at - noted[index + 1 - PROGRAM_REQUESTS][0] <= PROGRAM_SECONDS)]
    return Visit(len(noted), sum(note.held for _, note in noted), noted[0][0], noted[-1][0],
                 max(note.step for _, note in noted), automated[-1] if automated else None)


def duration(seconds: float) -> str:
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds}s"
    minutes, seconds = divmod(seconds, 60)
    return f"{minutes}m {seconds}s" if minutes < 60 else f"{minutes // 60}h {minutes % 60}m"
