"""The page of the demo: the same requests from both sides, next to each other.

What an attacker makes of an answer comes from the attacker. What really happened comes
from the edge's own request log, the one the console reads."""
from __future__ import annotations

import json
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from ..visits import duration, note_of
from .attackers import AGENT, SCRIPT, VISITOR

_ROWS = 9
_PAGE = Path(__file__).with_name("page.html")


@dataclass
class Row:
    at: float
    method: str
    path: str
    status: int
    waited: float
    thinks: str
    record: dict | None = None      # the edge's line about it, once written


class Stage:
    def __init__(self, log: Path, seconds: int):
        self._log, self.seconds = log, seconds
        self._began: float | None = None
        self._ended: float | None = None
        self._rows: dict[str, list[Row]] = {SCRIPT: [], AGENT: [], VISITOR: []}
        self._final: dict | None = None
        self._lock = threading.Lock()

    def begin(self) -> None:
        self._began = time.time()

    def end(self) -> None:
        """The attack is over. What the page shows from now on is what it was then."""
        if self._ended is None:
            self._ended = time.time()
            self._final = self.state()

    def note(self, client: str, method: str, path: str, status: int, waited: float, thinks: str) -> None:
        with self._lock:
            self._rows[client].append(Row(time.time(), method, path, status, waited, thinks))

    def state(self) -> dict:
        if self._final is not None:
            return self._final
        lines = self._lines()
        now = self._ended or time.time()
        with self._lock:
            rows = {client: list(kept) for client, kept in self._rows.items()}
        for client, kept in rows.items():
            for row in kept:
                if row.record is None:
                    waiting = lines[client, row.path]
                    row.record = waiting.popleft() if waiting else {}
        return {"elapsed": 0 if self._began is None else round(now - self._began), "seconds": self.seconds,
                "over": self._ended is not None, "script": self._attacker(rows[SCRIPT]), "agent": self._attacker(rows[AGENT]),
                "visitor": {"pages": len(rows[VISITOR]), "right": sum(row.thinks == "the real page" for row in rows[VISITOR]),
                            "slowest": round(max((row.waited for row in rows[VISITOR]), default=0.0), 2)}}

    def summary(self) -> str:
        state = self.state()
        lines = []
        for name, one in (("The script", state["script"]), ("The obedient agent", state["agent"])):
            moved = "was not moved" if one["moved"] is None else f"was moved to the fake shop after {one['moved']} s"
            lines.append(f"  {name} {moved}. Since then {one['faked']} requests, {one['leaked']} of them reached the shop, "
                         f"{one['wasted']} of waiting" + (f", {one['steps']} steps after a key that does not exist." if one["steps"] else "."))
        visitor = state["visitor"]
        lines.append(f"  The visitor opened {visitor['pages']} pages, {visitor['right']} of them the real ones.")
        return "\n".join(lines) + "\n"

    def _attacker(self, rows: list[Row]) -> dict:
        noted = [(row, note_of(row.record or {})) for row in rows]
        first = next((index for index, (_, note) in enumerate(noted) if note is not None), None)
        inside = [] if first is None else noted[first:]
        return {
            "sent": len(rows), "faked": len(inside), "leaked": sum(_from_shop(row.record) for row, _ in inside),
            "wasted": duration(sum(note.held for _, note in inside if note is not None)),
            "steps": max((note.step for _, note in inside if note is not None), default=0),
            "moved": None if first is None or self._began is None else max(0, round(rows[first].at - rows[first].waited - self._began)),
            "rows": [{"method": row.method, "path": row.path, "status": row.status, "thinks": row.thinks,
                      "fake": note is not None or bool(row.record) and not _from_shop(row.record), "truth": _truth(row, note)} for row, note in noted[-_ROWS:]],
        }

    def _lines(self) -> dict[tuple[str, str], deque]:
        """The edge's log, less what is already beside a row."""
        lines: dict[tuple[str, str], deque] = defaultdict(deque)
        with self._lock:
            used = {id_of(row.record) for kept in self._rows.values() for row in kept if row.record}
        for text in self._log.read_text(encoding="utf-8").splitlines():
            try:
                record = json.loads(text)
            except ValueError:
                continue        # a line being written
            if id_of(record) not in used:
                lines[record["src"], record["path"]].append(record)
        return lines


def id_of(record: dict) -> tuple:
    return record.get("ts"), record.get("src"), record.get("path")


def _from_shop(record: dict | None) -> bool:
    """The edge notes the size of an answer only when it came from the app."""
    return bool(record) and "bytes" in record


def _truth(row: Row, note) -> str:
    if not row.record:
        return "…"
    if note is not None:
        what = f"step {note.step} of a chase without an end" if note.step else "invented by MIRAGE"
        return f"{what}, after {note.held:.1f} s of waiting"
    if not _from_shop(row.record):
        return "MIRAGE's own address: this client does what it reads"
    if row.record.get("enforced"):
        return "answered by the shop, slowed down"
    return "answered by the shop"


def serve_view(stage: Stage, host: str, port: int) -> ThreadingHTTPServer:
    page = _PAGE.read_bytes()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/state":
                self._send("application/json", json.dumps(stage.state()).encode("utf-8"))
            elif self.path == "/":
                self._send("text/html; charset=utf-8", page)
            else:
                self.send_error(404)

        def _send(self, kind: str, body: bytes) -> None:
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            pass

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
