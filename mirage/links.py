"""Who came with something that only somebody else was given.

What MIRAGE gives a flagged client carries marks: planted addresses, the password in an
invented settings file, real addresses under a name of his own. When one of them is used
from another address, the edge notes on that log line whom it was given to. This module
reads the notes back for the console and the alert.

It is a strong lead, not proof that two addresses are one attacker: he can have passed
it on, or have sent the link to someone who knows nothing. So nobody is slowed, moved
or refused because of it. That rests on what the address itself does.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .directives import normalize_client

if TYPE_CHECKING:
    from .incident import Incident

_WHAT = {
    "alias": "a real address by the name made up only for",
    "fake_config": "the password from an invented settings file shown to",
    "agent_lure": "an address from the chase laid for",
    "agent_beacon": "an address hidden in a page for",
}
_ANYTHING_ELSE = "a value planted for"


@dataclass(frozen=True)
class MarkNote:
    kind: str
    given_to: str   # the client address it was given to


@dataclass(frozen=True)
class Shared:
    """`user` came with something `owner` was given."""
    user: str
    owner: str
    kinds: tuple[str, ...]
    requests: int
    first: float
    last: float

    def what(self) -> str:
        """e.g. "the password from an invented settings file shown to 203.0.113.5"."""
        said = dict.fromkeys(_WHAT.get(kind, _ANYTHING_ELSE) for kind in self.kinds)
        return " and ".join(f"{what} {self.owner}" for what in said)


def fields(note: MarkNote | None) -> dict[str, str]:
    return {"mark": note.kind, "mark_given_to": note.given_to} if note is not None else {}


def mark_note_of(record: dict) -> MarkNote | None:
    """The note on a log line, validated; one that names no address is none."""
    kind, given_to = record.get("mark"), record.get("mark_given_to")
    if type(kind) is not str or type(given_to) is not str:
        return None
    address = normalize_client(given_to)
    if address is None or address == normalize_client(record.get("src", "")):
        return None
    return MarkNote(kind[:40], address)


def links(incidents: Iterable[Incident]) -> tuple[Shared, ...]:
    """Every pair in view, the most recent first."""
    found: dict[tuple[str, str], list[tuple[float, str]]] = {}
    for incident in incidents:
        for request in incident.detection.requests:
            user = normalize_client(request.src) if request.carried is not None else None
            if user is not None:
                found.setdefault((user, request.carried.given_to), []).append((request.timestamp, request.carried.kind))
    shared = [Shared(user, owner, tuple(sorted({kind for _, kind in uses})), len(uses),
                     min(at for at, _ in uses), max(at for at, _ in uses))
              for (user, owner), uses in found.items()]
    return tuple(sorted(shared, key=lambda link: -link.last))


def involving(address: str | None, shared: Iterable[Shared]) -> tuple[Shared, ...]:
    return tuple(link for link in shared if address in (link.user, link.owner)) if address else ()
