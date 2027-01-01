"""Knowledge watermarking — link an attacker's exploit back to his recon.

Design and honest prior-art in docs/watermarking.md. The thesis: identify an
attacker by *what he knows*, not how he behaves. Each recon session is served a
functionally identical app whose recon-only surface carries a random mark
unique to that session. When a later request — from a new IP, over Tor, with a
different tool — reuses a mark, we know which recon session it came from, with a
exact match rather than a behavioral guess.

Scope of this v0 (deliberately narrow, see the doc):
  - we mark only the NON-CACHEABLE recon surface — opaque identifiers woven into
    per-session dynamic responses (an internal API path, a reference parameter's
    value, an object id, an error-correlation token), never a cacheable static
    asset, because a CDN that cached one session's copy would mislink everyone,
  - a mark is an opaque random token in a shell of its own: its length and alphabet,
    the path or name around it, all thrown anew for every attack (mirage.variety,
    mirage.weave), so that reading this file tells nobody what to filter out,
  - recognition is by stored lookup, not by the look of the token: minting records
    (token -> origin session); a later request carrying a known token from a
    different session is the link.

Like the keyed decoy (deception.md), behavioral fingerprinting is only the router
that decides who is served a marked surface; the mark, not behavior, is the proof.
Nothing here runs on the attacker's machine — he reveals the link himself by
reusing what he learned.
"""
from __future__ import annotations

import logging
import os
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .appmodel import AppModel
from .variety import Dice, Episodes
from .weave import marked_path, reference_name

DEFAULT_DB = Path.home() / ".mirage" / "watermarks.db"
DEFAULT_RETENTION_DAYS = 90
_RETENTION_INTERVAL = 3600
_LOG = logging.getLogger(__name__)

# Recon-only surface we mark. Each is served inside a per-session dynamic
# response, never a cacheable static asset (see the CDN constraint in the doc).
RECON_SLOTS = ("api_endpoint", "api_param", "object_id", "error_token")

# What a mark could be: one long word, or a uuid. This is not how a mark is told from
# anything else (the store does that), only what is worth looking up.
_CANDIDATE = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-z]{13,64}")
_LOOKUP_BATCH = 500


@dataclass(frozen=True)
class Mark:
    slot: str        # which recon-only surface this mark lives in
    token: str       # the opaque identifier we recognize later
    artifact: str    # the shell the token is served inside
    session: str     # the recon session this mark was minted for


@dataclass(frozen=True)
class WatermarkSet:
    session: str
    marks: tuple[Mark, ...]

    def tokens(self) -> set[str]:
        return {mark.token for mark in self.marks}


@dataclass(frozen=True)
class Origin:
    session: str
    slot: str


@dataclass(frozen=True)
class Link:
    """A mark minted for one recon session, reused by another — knowledge carried
    across identities. The two sessions are the same actor."""
    token: str
    slot: str
    recon_session: str
    exploit_session: str


class Watermarker:
    def __init__(self, app: AppModel, store: LinkageStore):
        self._app = app
        self._store = store
        self._episodes = Episodes()

    def surface_for(self, session: str, now: float | None = None) -> WatermarkSet:
        """Mint the recon-only marked surface for a session and record each mark.

        The same for as long as the session keeps coming: a real internal identifier
        does not appear and vanish.
        """
        now = time.time() if now is None else now
        dice = self._episodes.of(session)
        marks = []
        for slot in RECON_SLOTS:
            token = _token(dice, slot)
            marks.append(Mark(slot, token, _artifact(self._app, dice, slot, token), session))
            self._store.record(token, session, slot, now)
        return WatermarkSet(session, tuple(marks))

    def plant(self, session: str, slot: str) -> str:
        """One more mark for a session, outside the recon surface — the password in
        a decoyed client's fake configuration file. Its use by another session is a
        link like any other."""
        token = _token(self._episodes.of(session), slot)
        self._store.record(token, session, slot, time.time())
        return token

    def inspect(self, request: dict, session: str) -> Link | None:
        """A request carrying a mark minted for a DIFFERENT session is the link."""
        for token, origin in self._store.origins(tokens_in(request)).items():
            if origin.session != session:
                return Link(token, origin.slot, origin.session, session)
        return None


class LinkageStore:
    """Persist (mark -> origin session). SQLite, like the rest of the store —
    one file, no server, true to the simple-install rule."""

    def __init__(self, path: Path | str = DEFAULT_DB):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS marks ("
            " token TEXT PRIMARY KEY,"
            " session TEXT NOT NULL,"
            " slot TEXT NOT NULL,"
            " served_at REAL NOT NULL)"
        )
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS marks_served_at_idx ON marks (served_at)"
        )
        self._db.execute(       # mirage.aliases
            "CREATE TABLE IF NOT EXISTS aliases ("
            " name TEXT PRIMARY KEY,"
            " path TEXT NOT NULL,"
            " session TEXT NOT NULL,"
            " served_at REAL NOT NULL)"
        )
        self._db.commit()

    def prune(self, before: float) -> int:
        """Delete marks and aliases last served strictly before the supplied Unix
        timestamp. Returns how many marks."""
        with self._lock, self._db:
            self._db.execute("DELETE FROM aliases WHERE served_at < ?", (before,))
            cursor = self._db.execute(
                "DELETE FROM marks WHERE served_at < ?", (before,)
            )
            return cursor.rowcount

    def record(self, token: str, session: str, slot: str, now: float) -> None:
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO marks (token, session, slot, served_at) VALUES (?, ?, ?, ?)",
                (token, session, slot, now),
            )
            self._db.commit()

    def origin(self, token: str) -> Origin | None:
        with self._lock:
            row = self._db.execute(
                "SELECT session, slot FROM marks WHERE token = ?", (token,)
            ).fetchone()
        return Origin(row[0], row[1]) if row else None

    def origins(self, tokens: set[str]) -> dict[str, Origin]:
        """Those of the tokens that we gave out, and to whom."""
        wanted, found = list(tokens), {}
        for at in range(0, len(wanted), _LOOKUP_BATCH):
            batch = wanted[at:at + _LOOKUP_BATCH]
            with self._lock:
                rows = self._db.execute(
                    f"SELECT token, session, slot FROM marks WHERE token IN ({','.join('?' * len(batch))})", batch
                ).fetchall()
            found.update((token, Origin(session, slot)) for token, session, slot in rows)
        return found

    def record_aliases(self, names: dict[str, str], session: str, now: float) -> None:
        """Names given to this session for real addresses: {name: address}."""
        with self._lock, self._db:
            self._db.executemany("INSERT OR REPLACE INTO aliases (name, path, session, served_at) VALUES (?, ?, ?, ?)",
                                 [(name, path, session, now) for name, path in names.items()])

    def real(self, name: str) -> tuple[str, str] | None:
        """The address behind a name, and the session it was given to."""
        with self._lock:
            return self._db.execute("SELECT path, session FROM aliases WHERE name = ?", (name,)).fetchone()

    def close(self) -> None:
        with self._lock:
            self._db.close()


def retention_days_from_env() -> int:
    """Read the edge's retention policy; zero preserves marks indefinitely."""
    raw = os.environ.get("MIRAGE_WATERMARK_TTL_DAYS", str(DEFAULT_RETENTION_DAYS))
    try:
        days = int(raw)
        if days < 0:
            raise ValueError
        # Reject values too large for a floating-point Unix timestamp cutoff.
        float(days * 86400)
    except (ValueError, OverflowError):
        raise ValueError(
            "MIRAGE_WATERMARK_TTL_DAYS must be a non-negative integer"
        ) from None
    return days


def _prune_expired(store: LinkageStore, days: int) -> None:
    try:
        store.prune(before=time.time() - days * 86400)
    except sqlite3.Error:
        # A transient database failure must not stop the edge or future cleanup.
        _LOG.exception("Watermark retention cleanup failed")


def _retention_loop(store: LinkageStore, days: int, stop: threading.Event) -> None:
    while not stop.wait(_RETENTION_INTERVAL):
        _prune_expired(store, days)


@contextmanager
def maintain_retention(store: LinkageStore, days: int):
    """Prune on entry and hourly thereafter, stopping the worker on exit."""
    if days == 0:
        yield
        return
    if days < 0:
        raise ValueError("retention days must be non-negative")

    _prune_expired(store, days)
    stop = threading.Event()
    worker = threading.Thread(target=_retention_loop, args=(store, days, stop),
                              name="watermark-retention", daemon=True)
    worker.start()
    try:
        yield
    finally:
        stop.set()
        worker.join()


def _token(dice: Dice, slot: str) -> str:
    return dice.opaque(dice.number(4, "mark kind"), "mark", slot)


def _artifact(app: AppModel, dice: Dice, slot: str, token: str) -> str:
    """The shell around a token. Only the token is recognized later; the shell is what
    makes it look like an internal identifier of this app."""
    if slot == "api_endpoint":
        return marked_path(dice, token, _own_stem(app))
    if slot == "api_param":
        return f"{reference_name(dice)}={token}"
    return token  # an opaque id is native as it is


def _own_stem(app: AppModel) -> str:
    """The app's own API prefix, or nothing if we have not seen one."""
    return next((f"/{segment}" for segment, _ in app.vocabulary
                 if segment in ("api", "internal", "v1", "v2")), "")


def tokens_in(request: dict) -> set[str]:
    """Every string worth looking up, anywhere the attacker might echo a mark back."""
    haystack = " ".join(
        str(request.get(field, ""))
        for field in ("path", "query", "host", "cookie", "authorization", "body")
    )
    return set(_CANDIDATE.findall(haystack.lower()))
