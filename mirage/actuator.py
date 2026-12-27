"""The actuator — makes the responder's decision real at the edge.

The responder decides a stance per actor (response.py) and, in supervised mode,
the operator clears it first (approval.py). Until now SLOW was only narrated: the
edge is a separate process and never heard the decision. The actuator closes that
gap. For an actor whose cleared stance is SLOW or above it issues a short-lived
"slow this client" directive (directives.py) for the address the actor came from.

A hold lands on an address, which is coarser than the verdict that earned it, so
the rules are deliberately narrow:

  whose      Only a session that came from exactly one address. A session that
             blends several was judged as a blend; no single address in it is
             proven hostile.
  how long   Until HOLD_SECONDS after that address's last hostile request — an
             expiry anchored to the traffic, not to when this code happened to
             run. Replaying yesterday's log holds nobody, and a hold ends on its
             own once the attack does.
  not if     The address also shows normal traffic that is not simply the
             lead-in to the attack (a NAT, an office proxy, the one-host lab):
             slowing it would slow that traffic too.

Our own hold must not talk us out of — or into — anything. A slowed client looks
slow, which reads as human, so requests the edge itself held or refused carry a
mark, and a session containing any of them is never taken as evidence that the
address is innocent.

A hold is withdrawn at once when its address is still in view but no longer
warrants it (the operator declined, the verdict changed, normal traffic showed
up). An address that has scrolled out of view is simply left to expire.

An actor cleared for DECOY is, by the same rules and for the same time, also sent
to the fake app (mirage.fakeapp): the edge answers him itself and the real app no
longer hears from him. The operator can end that for an address at any time
(`release`), and MIRAGE does not send it back there for a day.

The fake app makes an attacker look calm: a script that wanders through invented pages
finds everything it asks for. So work that only a program does in there, a machine's
pace or a step of the agent lure (mirage.visits), keeps the hold alive too — a hold he
already had, never a new one, and at most until MAX_CHASE_SECONDS after his last hostile
request. A person who was sent there by mistake does neither, and is out when the hold ends.

What was done, and what was not and why, is kept per incident so the console can
say it plainly. Deciding is not enforcing: without an edge reading the directives
nothing is slowed, and the outcome says exactly that.
"""
from __future__ import annotations

import sqlite3
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from enum import Enum
from typing import TYPE_CHECKING

from .directives import CAN_DECOY, CAN_SLOW, HOLD_MARKS, DirectiveStore, Kind, normalize_client
from .response import Stance
from .visits import Visit, visits

if TYPE_CHECKING:
    from .incident import Incident

# How long past its last hostile request an address stays held.
HOLD_SECONDS = 600.0
# Normal-looking requests this shortly before an attack are read as the same
# client warming up, not as someone else behind the address.
LEAD_IN_SECONDS = 120.0
# How long after his last hostile request automated work in the fake app can still keep a client held.
MAX_CHASE_SECONDS = 3600.0
# How long the operator's "back to the real app" stands against a new decision.
RELEASE_SECONDS = 86_400.0


class Enforcement(Enum):
    ENFORCED = "enforced"                # issued, and an edge is enforcing directives
    NO_ENFORCER = "no_enforcer"          # issued, but no edge is enforcing them
    PENDING = "pending"                  # decided; the actuator has not passed yet
    LAPSED = "lapsed"                    # the attack ended longer ago than a hold lasts
    NO_ADDRESS = "no_address"            # the log carries no client address
    MIXED_SOURCES = "mixed_sources"      # the session blends several addresses
    SHARED_ADDRESS = "shared_address"    # the address also carries normal traffic
    AT_CAPACITY = "at_capacity"          # the directive store refused: full
    UNAVAILABLE = "unavailable"          # the directive store could not be written


class FakeAppUse(Enum):
    """Whether an actor cleared for DECOY is being answered by the fake app."""
    ACTIVE = "active"            # issued, and an edge is carrying it out
    NO_EDGE = "no_edge"          # issued, but no running edge decoys clients
    RELEASED = "released"        # the operator sent this address back to the real app
    UNAVAILABLE = "unavailable"  # the directive could not be stored


_ISSUED = (Enforcement.ENFORCED, Enforcement.NO_ENFORCER)


@dataclass(frozen=True)
class Outcome:
    state: Enforcement
    addresses: tuple[str, ...] = ()
    delay_seconds: float = 0.0
    until: float | None = None   # wall clock
    fake_app: FakeAppUse | None = None   # None: not cleared for DECOY, or no hold at all


@dataclass(frozen=True)
class Decoyed:
    """One client the edge is answering from the fake app."""
    address: str
    since: float
    until: float
    reason: str


@dataclass
class _Span:
    """One address's cleared hostile traffic: when it began, when last seen."""
    first: float
    last: float
    delay: float
    reason: str
    decoy: bool = False


class Actuator:
    def __init__(self, store: DirectiveStore, hold_seconds: float = HOLD_SECONDS,
                 lead_in_seconds: float = LEAD_IN_SECONDS,
                 clock: Callable[[], float] = time.time):
        self._store = store
        self._hold = hold_seconds
        self._lead_in = lead_in_seconds
        self._clock = clock
        self._issued: set[str] = set()
        self._sent_to_fake: dict[str, _Span] = {}       # address -> what he was sent there for
        with store.session() as db:
            db.execute("CREATE TABLE IF NOT EXISTS decoy_releases (address TEXT PRIMARY KEY, until REAL NOT NULL)")
        self._outcomes: dict[tuple[str, ...], Outcome] = {}
        self._listening: bool | None = None
        self._lock = threading.Lock()

    def apply(self, incidents: list[Incident]) -> None:
        """One pass over the current incidents. Called out-of-band (the warm
        thread), never from a request or a console render."""
        now = self._clock()
        try:
            listening = self._store.enforcer_seen(CAN_SLOW)
            decoying = self._store.enforcer_seen(CAN_DECOY)
        except sqlite3.Error:
            listening = decoying = False
        spans = _hostile_spans(incidents)
        # As they are now, before time in the fake app stretches them below.
        sent_for = {**self._sent_to_fake, **{address: replace(span) for address, span in spans.items()}}
        inside = visits(incidents)
        for address in self._still_inside(incidents, inside):
            spans.setdefault(address, replace(self._sent_to_fake[address])).decoy = True
        shared = _shared_addresses(incidents, spans, self._lead_in)
        for address, visit in inside.items():
            if visit.last_automated is not None and address in spans and spans[address].decoy:
                span = spans[address]
                span.last = max(span.last, min(visit.last_automated, span.last + MAX_CHASE_SECONDS - self._hold))
        decisions = {address: self._decide(address, span, address in shared, now, listening, decoying)
                     for address, span in spans.items()}

        outcomes: dict[tuple[str, ...], Outcome] = {}
        for incident in incidents:
            if not _calls_for_hold(incident):
                continue
            addresses = _addresses(incident)
            if not addresses:
                outcome = Outcome(Enforcement.NO_ADDRESS)
            elif len(addresses) > 1:
                outcome = Outcome(Enforcement.MIXED_SOURCES, addresses)
            else:
                outcome = decisions[addresses[0]]
            outcomes[incident.detection.sources] = outcome

        held = {address for address, outcome in decisions.items() if outcome.state in _ISSUED}
        in_view = {address for incident in incidents for address in _addresses(incident)}
        for address in (self._issued - held) & in_view:
            try:
                self._store.revoke(Kind.SLOW_CLIENT, address)
            except sqlite3.Error:
                pass  # it still expires on its own
        faked = {address for address, outcome in decisions.items()
                 if outcome.fake_app in (FakeAppUse.ACTIVE, FakeAppUse.NO_EDGE)}
        for address in (self._sent_to_fake.keys() - faked) & in_view:
            try:
                self._store.revoke(Kind.DECOY_CLIENT, address)
            except sqlite3.Error:
                pass
        with self._lock:
            self._sent_to_fake = {address: sent_for[address]
                                  for address in (self._sent_to_fake.keys() - in_view) | faked}
            self._issued = (self._issued - in_view) | held
            self._outcomes = outcomes
            self._listening = listening

    @property
    def edge_enforcing(self) -> bool | None:
        """Was an edge enforcing directives at the last pass? None before the first."""
        with self._lock:
            return self._listening

    def outcome(self, incident: Incident) -> Outcome | None:
        """What the last pass did about this incident, if it called for a hold."""
        with self._lock:
            return self._outcomes.get(incident.detection.sources)

    def decoyed(self) -> tuple[Decoyed, ...]:
        """Everyone being sent to the fake app now, longest there first."""
        return tuple(Decoyed(directive.target, directive.issued_at, directive.expires_at, directive.reason)
                     for directive in self._store.active() if directive.kind is Kind.DECOY_CLIENT)

    def release(self, address: str) -> bool:
        """The operator's word: this client goes back to the real app, now and for a
        day. Slowing him is a separate decision and stays as it is."""
        client = normalize_client(address)
        if client is None:
            return False
        now = self._clock()
        with self._store.session() as db:
            db.execute("DELETE FROM decoy_releases WHERE until <= ?", (now,))
            db.execute("INSERT OR REPLACE INTO decoy_releases (address, until) VALUES (?, ?)",
                       (client, now + RELEASE_SECONDS))
        return self._store.revoke(Kind.DECOY_CLIENT, client, "sent back to the real app by the operator")

    def _send_to_fake_app(self, address: str, seconds: float, reason: str, now: float,
                          decoying: bool) -> FakeAppUse:
        try:
            # Released and issued in this order under two transactions: a release that
            # lands between them is honoured by the check after the directive is stored.
            if self._released(address, now):
                return FakeAppUse.RELEASED
            if self._store.issue(Kind.DECOY_CLIENT, address, 0, seconds, reason) is None:
                return FakeAppUse.UNAVAILABLE
            if self._released(address, now):
                self._store.revoke(Kind.DECOY_CLIENT, address)
                return FakeAppUse.RELEASED
        except (sqlite3.Error, ValueError):
            return FakeAppUse.UNAVAILABLE
        return FakeAppUse.ACTIVE if decoying else FakeAppUse.NO_EDGE

    def _released(self, address: str, now: float) -> bool:
        with self._store.session() as db:
            row = db.execute("SELECT until FROM decoy_releases WHERE address = ?", (address,)).fetchone()
        return row is not None and row[0] > now

    def _still_inside(self, incidents: list[Incident], inside: dict[str, Visit]) -> set[str]:
        """Clients in the fake app whose verdict has softened since. We made them wait
        and answered them ourselves, so what they look like now is our doing and no
        reason to let them out. The decision stands until its time is up, unless the
        operator is being asked about them again."""
        asked = {address for incident in incidents if incident.response is not None and incident.response.awaiting_approval
                 for address in _addresses(incident)}
        return (self._sent_to_fake.keys() & inside.keys()) - asked

    def _decide(self, address: str, span: _Span, shared: bool, now: float,
                listening: bool, decoying: bool) -> Outcome:
        if shared:
            return Outcome(Enforcement.SHARED_ADDRESS, (address,))
        remaining = min(span.last + self._hold - now, self._hold)
        if remaining <= 0:
            return Outcome(Enforcement.LAPSED, (address,))
        try:
            directive = self._store.issue(Kind.SLOW_CLIENT, address, span.delay, remaining, span.reason)
        except (sqlite3.Error, ValueError):
            return Outcome(Enforcement.UNAVAILABLE, (address,), span.delay)
        if directive is None:
            return Outcome(Enforcement.AT_CAPACITY, (address,), span.delay)
        fake_app = self._send_to_fake_app(address, remaining, span.reason, now, decoying) if span.decoy else None
        return Outcome(Enforcement.ENFORCED if listening else Enforcement.NO_ENFORCER,
                       (address,), span.delay, directive.expires_at, fake_app)


def _calls_for_hold(incident: Incident) -> bool:
    response = incident.response
    return response is not None and response.stance >= Stance.SLOW and response.delay_seconds > 0


def _addresses(incident: Incident) -> tuple[str, ...]:
    normalized = {normalize_client(source) for source in incident.detection.sources}
    return tuple(sorted(address for address in normalized if address is not None))


def _hostile_spans(incidents: list[Incident]) -> dict[str, _Span]:
    """Per address, the stretch of traffic a cleared SLOW-or-above rests on —
    single-source sessions only."""
    spans: dict[str, _Span] = {}
    for incident in incidents:
        addresses = _addresses(incident)
        if not _calls_for_hold(incident) or len(addresses) != 1:
            continue
        # Steps in the lure are left out: walking is not hostile, and it has a limit of its own.
        moments = [request.timestamp for request in incident.detection.requests if request.fake is None or not request.fake.step]
        if not moments:
            continue
        reason = f"{incident.response.label} {incident.detection.actor}"
        decoy = incident.response.stance is Stance.DECOY
        span = spans.get(addresses[0])
        if span is None:
            spans[addresses[0]] = _Span(min(moments), max(moments),
                                        incident.response.delay_seconds, reason, decoy)
        else:
            span.first = min(span.first, *moments)
            span.last = max(span.last, *moments)
            span.delay = max(span.delay, incident.response.delay_seconds)
            span.decoy = span.decoy or decoy
    return spans


def _shared_addresses(incidents: list[Incident], spans: dict[str, _Span],
                      lead_in: float) -> set[str]:
    """Addresses that also show normal traffic worth protecting.

    Evidence is a session judged benign that we did not slow: one containing a
    request the edge held or refused was shaped by our own hold. Within it, a
    request counts unless it falls in the short lead-in before the attack began,
    which is most likely the attacker himself arriving — and unless the edge
    turned it away from a closed path: that one is answered at once even for a
    held client, so counting it would let him talk his own hold away by knocking
    on a closed door. His neighbour's ordinary requests still count."""
    shared: set[str] = set()
    for incident in incidents:
        requests = incident.detection.requests
        if incident.detection.verdict.is_attacker or any(
                request.enforced in HOLD_MARKS for request in requests):
            continue
        for request in requests:
            if request.enforced:
                continue
            address = normalize_client(request.src)
            span = spans.get(address) if address is not None else None
            if span is None:
                continue
            if request.timestamp > span.first or request.timestamp < span.first - lead_in:
                shared.add(address)
    return shared
