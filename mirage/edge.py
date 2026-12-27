"""MIRAGE's edge shim — a thin reverse proxy that weaves deception into a real
app's own responses and catches the attacker who reaches back.

In a real deployment MIRAGE sits behind the edge (Cloudflare) in front of the
defended app. This is that seam, runnable locally or behind a `cloudflared`
tunnel. It forwards every request to the upstream app and passes the response
through untouched — except that, for a session it decides to bait, it weaves
per-session marks into the response: the agent beacon a human never sees
(mirage.agentbait) and a watermarked reference to an internal endpoint
(mirage.watermark). Marked responses are served `no-store`, so a shared cache
never holds one session's marks — the central constraint in docs/watermarking.md.

On the way in it inspects every request. A request that followed the beacon, or
reused a mark minted for a *different* session, is the attacker tagging himself:
we record it, stall him, and serve a bland body — never revealing the catch
(silence is power, docs/deception.md §Ethos). Nothing runs on his machine, and
the injection is a fast-path, keyed, deterministic act — the AI brain stays out
of the request path.
"""
from __future__ import annotations

import ipaddress
import json
import os
import random
import re
import socket
import threading
import time
import urllib.error
import urllib.request
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .agentbait import AgentBait, AgentSignal
from .agentlure import AgentLure
from .actions.gateway import validate_id
from .actions.blocks import BlockStore
from .agents.capture import ResponseCapture, ResponseOrigin
from .answers import Answer, observe, said
from .bodies import DEFAULT_MAX_BODY_MB, BadBody, read_body
from .detector import classify
from .directives import MARK_BLOCKED, MARK_DECOY, MARK_REFUSED, MARK_SLOW, DirectiveFeed, normalize_client
from .fakeapp import FakeApp
from .fingerprint import Request
from .paths import canonical, covering, interpretations
from .response import TARPIT_SECONDS
from .seen import Seen
from .variety import Episodes
from .watermark import Link, WatermarkSet, Watermarker
from .weave import bland, into_html, into_json, refusal

DEFAULT_EDGE_HOST = "127.0.0.1"
DEFAULT_EDGE_PORT = 8080

ENV_TRUSTED_PROXIES = "MIRAGE_TRUSTED_PROXIES"
Network = ipaddress.IPv4Network | ipaddress.IPv6Network

_UPSTREAM_TIMEOUT = 15.0

# After refusing a body we have not read, how much of it we still take in, and for
# how long, so that the client gets to read our answer (see _hang_up).
_DRAIN_BYTES = 1024 * 1024
_DRAIN_SECONDS = 1.0

# A client the console decided to slow may hold only this many requests in the
# tarpit at once — the rest are refused outright — and all slowed clients share a
# ceiling, so slowing an attacker can never pile up our own threads.
_SLOWED_IN_FLIGHT_PER_CLIENT = 2
_SLOWED_IN_FLIGHT_TOTAL = 128

# Bound the number of sessions retained by this long-lived edge process.
_MAX_SESSIONS = 10_000

# How many of a session's most recent requests the bait decision looks back over.
_SESSION_HISTORY = 200

# Headers by which an app gives away what it runs on. The fake app repeats the real
# one's, so that they do not vanish the moment a client is decoyed.
_APP_SIGNATURE = ("server", "x-powered-by")

# Headers that must not be copied verbatim between the two connections, plus the
# ones urllib and we recompute ourselves.
_DROP_REQUEST_HEADERS = frozenset(
    {"host", "content-length", "connection", "keep-alive", "proxy-connection",
     "transfer-encoding", "te", "trailer", "upgrade", "proxy-authenticate",
     "proxy-authorization", "accept-encoding"}
)
_DROP_RESPONSE_HEADERS = frozenset(
    {"content-length", "content-encoding", "connection", "keep-alive",
     "proxy-connection", "transfer-encoding", "te", "trailer", "upgrade"}
)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A reverse proxy hands a redirect to the client; it never follows one.

    Following it would swallow whatever came with the redirect (the session
    cookie of a login, most of all) and answer the browser from a URL it never
    asked for — and it would let any redirect the app can be talked into
    emitting make this edge fetch an address of the attacker's choosing."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_UPSTREAM = urllib.request.build_opener(_NoRedirect)


def _open_upstream(request: urllib.request.Request, timeout: float):
    return _UPSTREAM.open(request, timeout=timeout)


@dataclass
class Proxied:
    status: int
    headers: list[tuple[str, str]]
    body: bytes
    delay_seconds: float = 0.0
    origin: ResponseOrigin | None = field(default=None, compare=False, repr=False)


@dataclass
class Edge:
    """Forwards to an upstream app, weaving marks into baited sessions' responses
    and catching the attacker who reuses a mark or follows the beacon.

    By default a session is baited only once its own behaviour is flagged hostile
    by the detector — a benign visitor (and its AI assistant) is never baited,
    the deception router deciding who is worth a mark (docs/deception.md). Pass an
    explicit `should_bait` to override, or `bait_when_hostile=False` to bait every
    session (useful only in a closed lab)."""

    upstream: str
    watermarker: Watermarker | None = None
    agentbait: AgentBait | None = None
    should_bait: Callable[[str], bool] | None = None
    bait_when_hostile: bool = True
    tarpit_seconds: float = TARPIT_SECONDS
    max_body_bytes: int = DEFAULT_MAX_BODY_MB * 1024 * 1024
    on_request: Callable[[dict], None] | None = None
    links: list[Link] = field(default_factory=list)
    agent_signals: list[AgentSignal] = field(default_factory=list)
    _seen: OrderedDict[str, list[Request]] = field(default_factory=OrderedDict)
    _seen_lock: threading.Lock = field(default_factory=threading.Lock, init=False,
                                       repr=False, compare=False)
    capture_resource: str | None = None
    response_capture: ResponseCapture | None = field(init=False, default=None, repr=False)

    block_store: BlockStore | None = field(default=None, repr=False)
    block_routes: tuple[tuple[str, str], ...] = ()
    _block_routes: dict[str, str] = field(init=False, default_factory=dict, repr=False)
    _block_canonical: dict[str, str] = field(init=False, default_factory=dict, repr=False)

    # Who may tell us a client's address through CF-Connecting-IP.
    #   None  never declared: the header is taken at face value, as it always
    #         was — and for exactly that reason this edge will not act against a
    #         client address (anyone could name someone else's);
    #   ()    nobody: clients connect directly, the header is ignored;
    #   nets  only these peers (Cloudflare's ranges, your tunnel, your balancer).
    trusted_proxies: tuple[Network, ...] | None = None

    # Decisions made out-of-band (mirage.directives). None: this edge enforces none.
    # A feed that slows clients needs the declaration above; closing a path does
    # not — a closure is the same for every client.
    directive_feed: DirectiveFeed | None = field(default=None, repr=False)
    # What a decoyed client is answered by. None: this edge decoys nobody.
    fake_app: FakeApp | None = field(default=None, repr=False)
    # The endless chase its pages open (mirage.agentlure). Served to decoyed clients only.
    agentlure: AgentLure | None = field(default=None, repr=False)
    # Told when a mark comes back from another session than the one it was given to.
    on_link: Callable[[Link, dict], None] | None = field(default=None, repr=False)
    # What each client was given by the real app, for the fake one to go on from.
    _given: Seen = field(init=False, default_factory=Seen, repr=False, compare=False)
    # How we answer each client when we answer ourselves (mirage.weave).
    _voices: Episodes = field(init=False, default_factory=Episodes, repr=False, compare=False)
    _signature: tuple[tuple[str, str], ...] = field(init=False, default=(), repr=False)
    sleep: Callable[[float], None] = field(default=time.sleep, repr=False, compare=False)
    timer: Callable[[], float] = field(default=time.monotonic, repr=False, compare=False)
    _slowed: dict[str, int] = field(init=False, default_factory=dict, repr=False)
    _slowed_lock: threading.Lock = field(default_factory=threading.Lock, init=False,
                                         repr=False, compare=False)

    def __post_init__(self) -> None:
        if (self.directive_feed is not None and self.directive_feed.slows
                and self.trusted_proxies is None):
            raise ValueError("declare trusted proxies before enforcing against client addresses")
        if self.directive_feed is not None and self.directive_feed.decoys and self.fake_app is None:
            raise ValueError("an edge that decoys clients needs a fake app")
        if type(self.block_routes) is not tuple or len(self.block_routes) > 1024:
            raise ValueError("invalid block routes")
        if self.block_routes and type(self.block_store) is not BlockStore:
            raise ValueError("block store required")
        for path, resource in self.block_routes:
            if (type(path) is not str or not path.startswith("/") or path.startswith("//")
                    or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/_-" for ch in path)
                    or path in self._block_routes):
                raise ValueError("invalid exact block route")
            validate_id(resource)
            self._block_routes[path] = resource
            folded = canonical(path)
            if folded in self._block_canonical:
                raise ValueError("invalid exact block route")
            self._block_canonical[folded] = resource
        if self.capture_resource is not None:
            validate_id(self.capture_resource)
            self.response_capture = ResponseCapture()

    def handle(self, request: dict, method: str, headers: dict[str, str], body: bytes) -> Proxied:
        request, headers = self._admit(request, headers)
        client = client_address(request)
        if self._refused(client, request["path"]):
            return self._turn_away(request, method)
        hold = self.directive_feed.slow_seconds(client) if self.directive_feed is not None else 0.0
        if hold and self.directive_feed.decoyed(client):
            # The same wait every time would be a sign of its own.
            hold *= random.uniform(0.3, 1.0)
        if not hold:
            return self._respond(request, method, headers, body)
        # Hold the request BEFORE it reaches the app, so the slowed client's pace
        # is what the app sees too. Past the in-flight limit, refuse cheaply.
        if not self._enter_tarpit(client):
            self._log({**request, "enforced": MARK_REFUSED}, method, 429)
            return self._turned_away(client, 429)
        try:
            self.sleep(hold)
            # The path may have been closed while we held this request: it must not
            # reach the app just because it arrived a moment before the closure did.
            if self._refused(client, request["path"]):
                return self._turn_away(request, method)
            return self._respond({**request, "enforced": MARK_SLOW, "held": hold}, method, headers, body)
        finally:
            self._leave_tarpit(client)

    def refuse(self, request: dict, method: str, status: int) -> Proxied:
        """A request whose body cannot be passed on (mirage.bodies): the app never
        hears of it, and the log says that it came."""
        request, _ = self._admit(request, {})
        self._log(request, method, status)
        return self._turned_away(client_address(request), status, ("Connection", "close"))

    def _refused(self, client: str, raw_path: str) -> bool:
        return self._closed(raw_path) or self._closed_for(client, raw_path)

    def _turn_away(self, request: dict, method: str) -> Proxied:
        """One answer for a path closed to everyone and for a path closed to this
        client alone, so he cannot tell which of the two he has met."""
        self._log({**request, "enforced": MARK_BLOCKED}, method, 503)
        return self._turned_away(client_address(request), 503)

    def _closed_for(self, client: str, raw_path: str) -> bool:
        """Is this path closed to this one client? Everyone else's request for it
        goes through untouched. Only an edge that has been told whose word to take
        for a client's address holds such closures at all (DirectiveFeed.slows)."""
        feed = self.directive_feed
        if feed is None or not feed.closing_for_clients():
            return False
        return feed.closed_for(client, interpretations(raw_path)) is not None

    def _closed(self, raw_path: str) -> bool:
        """Is this a request for a closed path — under any spelling a router
        behind us might accept (mirage.paths)? Only a request that reads as the
        closed path is refused; every other path is untouched. Costs nothing
        while nothing is closed."""
        feed = self.directive_feed
        fed = feed is not None and feed.closing()
        blocked = self.block_store.snapshot() if self._block_canonical else frozenset()
        configured = [path for path, resource in self._block_canonical.items() if resource in blocked]
        if not fed and not configured:
            return False
        readings = interpretations(raw_path)
        if covering(readings, configured, ()) is not None:
            return True
        return fed and feed.closed(readings) is not None

    def _admit(self, request: dict, headers: dict[str, str]) -> tuple[dict, dict[str, str]]:
        """Settle whose request this is before anything else reads it. Once the
        operator has declared who may speak for a client, a CF-Connecting-IP from
        anyone else is dropped here — so the session key, the log, a directive and
        the app behind us never see an address a client merely claimed."""
        if self.trusted_proxies is None:
            return request, headers
        if _peer_is_trusted(request.get("ip", ""), self.trusted_proxies):
            return {**request, "cf_ip": normalize_client(request.get("cf_ip", "")) or ""}, headers
        return ({**request, "cf_ip": ""},
                {name: value for name, value in headers.items() if name.lower() != "cf-connecting-ip"})

    def _enter_tarpit(self, client: str) -> bool:
        with self._slowed_lock:
            mine = self._slowed.get(client, 0)
            if (mine >= _SLOWED_IN_FLIGHT_PER_CLIENT
                    or sum(self._slowed.values()) >= _SLOWED_IN_FLIGHT_TOTAL):
                return False
            self._slowed[client] = mine + 1
            return True

    def _leave_tarpit(self, client: str) -> None:
        with self._slowed_lock:
            remaining = self._slowed.get(client, 0) - 1
            if remaining > 0:
                self._slowed[client] = remaining
            else:
                self._slowed.pop(client, None)

    def _respond(self, request: dict, method: str, headers: dict[str, str], body: bytes) -> Proxied:
        session = _session_key(request)
        client = client_address(request)
        decoyed = self.directive_feed is not None and self.directive_feed.decoyed(client)
        if decoyed:
            step = self._lead_on(request, session, method)
            if step is not None:
                return step
        caught = self._inspect(request, session)
        if caught is not None:
            self._remember(session, request, caught.status)
            self._log(request, method, caught.status)
            self._capture(caught)
            return caught
        if decoyed:
            return self._pretend(request, session, client, method, headers)
        started = self.timer()
        response = self._forward(method, request, headers, body)
        # What the app itself sent, before we weave anything in — and nothing when
        # the app did not answer at all (our own 502).
        answer = (None if response.origin is ResponseOrigin.PROXY_ERROR
                  else observe(response.headers, response.body, self.timer() - started,
                               said(f'{request.get("path", "")}?{request.get("query", "")}',
                                    headers.values(), body)))
        self._remember(session, request, response.status, answer)
        if method.upper() != "HEAD":
            kept = response.headers
            response = self._maybe_inject(response, session)
            if answer is not None and self._may_keep(kept):
                # As he got it, with whatever we wove into it, but with the app's own headers.
                self._given.note(client, request, method.upper(), response.status, kept, response.body)
        self._log(request, method, response.status, answer)
        self._capture(response)
        return response

    def _may_keep(self, headers: list[tuple[str, str]]) -> bool:
        return (self.directive_feed is not None and self.directive_feed.decoys
                and "no-store" not in _header(headers, "cache-control").lower())

    def _lead_on(self, request: dict, session: str, method: str) -> Proxied | None:
        """The next step of the chase, if a decoyed client walked one of its own. A
        step given to another session is left to _inspect, which reports the link.

        Nothing extra is waited here: a decoyed client is slowed as well, and that
        hold is already bounded per client and in total."""
        step = self.agentlure.advance(request, session) if self.agentlure is not None else None
        if step is None or step.cross_identity:
            return None
        self._log({**request, "enforced": MARK_DECOY, "lure_step": step.depth + 1}, method, 200)
        return Proxied(200, [*self._signature, ("Content-Type", step.content_type),
                             ("Cache-Control", "no-store")], step.body.encode("utf-8"), origin=ResponseOrigin.DECOY)

    def _pretend(self, request: dict, session: str, client: str, method: str,
                 headers: dict[str, str]) -> Proxied:
        """Answer a decoyed client from the fake app. The upstream is not contacted."""
        with self._seen_lock:
            served = [seen.path for seen in self._seen.get(session, []) if seen.status == 200]
        sent = list(headers.items())
        given = self._given.of(client, request)
        self._given.keep(client)
        answer = self.fake_app.answer(client, session, method.upper(), request["path"], _header(sent, "accept"), served,
                                      request.get("query", ""), given,
                                      bool(_header(sent, "if-none-match") or _header(sent, "if-modified-since")))
        self._log({**request, "enforced": MARK_DECOY}, method, answer.status)
        described = [("Content-Type", answer.content_type)] if answer.content_type else []
        # Never to be kept by a cache in front of us, which would hand it to everyone.
        return Proxied(answer.status, [*(() if answer.whole else self._signature), *described, *answer.headers,
                                       ("Cache-Control", "no-store")],
                       answer.body, origin=ResponseOrigin.DECOY)

    def _capture(self, response: Proxied) -> None:
        # Metadata only, best effort; never expose references to clients or
        # run a verifier/LLM here. This is before delivery, not proof of receipt.
        if self.response_capture is None or response.origin is None:
            return
        try:
            self.response_capture.record(self.capture_resource, response.origin, response.status)
        except Exception:
            # Capture must not alter HTTP behavior or expose diagnostics.
            pass

    def _forward_origin(self, response, requested_url: str) -> ResponseOrigin | None:
        if self.response_capture is None:
            return None
        try:
            # Do not attribute a different effective URL (e.g. redirect) to
            # this configured resource. Not authentication of upstream content.
            if response.geturl() == requested_url:
                return ResponseOrigin.UPSTREAM
        except Exception:
            pass
        return None

    def _remember(self, session: str, request: dict, status: int, answer: Answer | None = None) -> None:
        full_path = request["path"] + (f"?{request['query']}" if request.get("query") else "")
        with self._seen_lock:
            history = self._seen.setdefault(session, [])
            self._seen.move_to_end(session)
            history.append(Request(full_path, status, request.get("ts", 0.0), answer=answer))
            if len(history) > _SESSION_HISTORY:
                del history[:-_SESSION_HISTORY]
            while len(self._seen) > _MAX_SESSIONS:
                self._seen.popitem(last=False)

    def _bait(self, session: str) -> bool:
        if self.should_bait is not None:
            return self.should_bait(session)
        if not self.bait_when_hostile:
            return True
        with self._seen_lock:
            history = list(self._seen.get(session, []))
        return classify(history).is_attacker

    def _inspect(self, request: dict, session: str) -> Proxied | None:
        if self.agentbait is not None:
            signal = self.agentbait.inspect(request, session)
            if signal is not None:
                self.agent_signals.append(signal)
                return self._bland(session)
        if self.agentlure is not None:
            origin = self.agentlure.origin(request)
            if origin is not None and origin[0] != session:
                # An address only a decoyed client was given, asked for by someone else.
                link = Link("", "agent_lure", origin[0], session)
                self.links.append(link)
                if self.on_link is not None:
                    self.on_link(link, request)
                return self._bland(session)
        if self.watermarker is not None:
            link = self.watermarker.inspect(request, session)
            if link is not None:
                self.links.append(link)
                if self.on_link is not None:
                    self.on_link(link, request)
                return self._bland(session)
        return None

    def _response_headers(self, headers) -> list[tuple[str, str]]:
        """The app's headers for the client. The app sees our upstream address as
        its own host, so a redirect it addresses to itself absolutely would send
        the browser to an internal address: such a Location is made relative."""
        base = self.upstream.rstrip("/")
        kept = []
        for name, value in _keep_response_headers(headers):
            if name.lower() in ("location", "content-location") and value[:len(base)].lower() == base.lower():
                rest = value[len(base):]
                if rest == "" or rest[0] in "/?#":
                    value = rest if rest.startswith("/") else "/" + rest
            kept.append((name, value))
        self._signature = tuple((name, value) for name, value in kept if name.lower() in _APP_SIGNATURE)
        return kept

    def _forward(self, method: str, request: dict, headers: dict[str, str], body: bytes) -> Proxied:
        url = self.upstream.rstrip("/") + request["path"]
        if request.get("query"):
            url += "?" + request["query"]
        connection_headers = _connection_header_names(headers.items())
        forwarded = {name: value for name, value in headers.items()
                     if name.lower() not in _DROP_REQUEST_HEADERS
                     and name.lower() not in connection_headers}
        forwarded["Accept-Encoding"] = "identity"  # we rewrite the body, so never let it arrive compressed
        proxy_request = urllib.request.Request(url, data=body or None, method=method, headers=forwarded)
        try:
            with _open_upstream(proxy_request, _UPSTREAM_TIMEOUT) as response:
                return Proxied(response.status, self._response_headers(response.getheaders()), response.read(),
                               origin=self._forward_origin(response, proxy_request.full_url))
        except urllib.error.HTTPError as error:
            # Every status the opener does not treat as success arrives here —
            # 4xx, 5xx, and each redirect, which is passed on as it came.
            return Proxied(error.code, self._response_headers(error.headers.items()), error.read(),
                           origin=self._forward_origin(error, proxy_request.full_url))
        except (urllib.error.URLError, TimeoutError, OSError):
            return Proxied(502, [("Content-Type", "text/plain; charset=utf-8")], b"bad gateway",
                           origin=ResponseOrigin.PROXY_ERROR)

    def _maybe_inject(self, response: Proxied, session: str) -> Proxied:
        if (response.status < 200 or response.status in (204, 205, 304)
                or response.status >= 400 or not self._bait(session)):
            return response
        content_type = _header(response.headers, "content-type").lower()
        if "text/html" in content_type:
            body = self._inject_html(response.body, session)
        elif _is_json_content_type(content_type):
            body = self._inject_json(response.body, session)
        else:
            return response
        if body == response.body:
            return response
        # Body-dependent validators and digests no longer describe the rewritten response.
        stale_headers = {"cache-control", "etag", "content-md5", "digest",
                         "content-digest", "repr-digest", "last-modified"}
        headers = [(name, value) for name, value in response.headers
                   if name.lower() not in stale_headers]
        headers.append(("Cache-Control", "no-store"))
        return Proxied(response.status, headers, body, origin=ResponseOrigin.DECOY)

    def _inject_html(self, body: bytes, session: str) -> bytes:
        lines = []
        if self.agentbait is not None:
            lines.append(self.agentbait.line_for(session)[0])
        if self.watermarker is not None:
            lines.append(_endpoint_mark(self.watermarker.surface_for(session)))
        return into_html(body, lines, self._voices.of(session))

    def _inject_json(self, body: bytes, session: str) -> bytes:
        if self.watermarker is None:
            return body
        try:
            document = json.loads(body)
        except ValueError:
            return body
        if not isinstance(document, dict):
            return body
        marked = into_json(document, _reference_mark(self.watermarker.surface_for(session)), self._voices.of(session))
        return body if marked is document else json.dumps(marked).encode("utf-8")

    def _bland(self, session: str) -> Proxied:
        """A normal-looking answer that says nothing. The catch is recorded on our side
        and never shown to him."""
        status, content_type, body = bland(self._voices.of(session))
        headers = [("Content-Type", content_type)] if content_type else []
        return Proxied(status, headers, body.encode("utf-8"), self.tarpit_seconds * random.uniform(0.3, 1.0),
                       origin=ResponseOrigin.DECOY)

    def _turned_away(self, client: str, status: int, *headers: tuple[str, str]) -> Proxied:
        content_type, body = refusal(self._voices.of(client), status)
        return Proxied(status, [("Content-Type", content_type), ("Cache-Control", "no-store"), *headers],
                       body.encode("utf-8"))

    def _log(self, request: dict, method: str, status: int, answer: Answer | None = None) -> None:
        """`answer` is what the app sent back (mirage.answers) — absent when the
        edge answered by itself: a decoy, a hold it refused, a closed path."""
        if self.on_request is None:
            return
        self.on_request({**request, "method": method, "status": status,
                         **({"answer": answer} if answer is not None else {})})


def _session_key(request: dict) -> str:
    """One session. Behind Cloudflare the real client is in CF-Connecting-IP; a
    real deployment keys on that plus a cookie and JA4. Here: CF ip, else cookie,
    else the peer ip."""
    return request.get("cf_ip") or request.get("cookie") or request.get("ip", "")


def client_address(request: dict) -> str:
    """The address a request is logged under (`src`) and a directive is keyed on:
    the client Cloudflare reports, else the peer. The log and the enforcement
    must agree on this, so both call here.

    CF-Connecting-IP is only as trustworthy as whoever sent it: a client that
    reaches the edge directly can set it himself — to dodge a hold, or to point
    one at someone else's address. Edge._admit drops it unless it came from a
    declared proxy, and an edge with no declaration enforces nothing."""
    return request.get("cf_ip") or request.get("ip", "")


def trusted_proxies(raw: str | None = None) -> tuple[Network, ...] | None:
    """Parse MIRAGE_TRUSTED_PROXIES (or the given value): unset means "never
    declared" (None), `none` means clients connect directly, otherwise a
    comma-separated list of addresses or CIDR ranges."""
    raw = os.environ.get(ENV_TRUSTED_PROXIES, "") if raw is None else raw
    raw = raw.strip()
    if not raw:
        return None
    if raw.lower() == "none":
        return ()
    try:
        return tuple(ipaddress.ip_network(part.strip(), strict=False)
                     for part in raw.split(",") if part.strip())
    except ValueError as error:
        raise ValueError(f"{ENV_TRUSTED_PROXIES}: {error}") from None


def _peer_is_trusted(peer: str, networks: tuple[Network, ...]) -> bool:
    try:
        address = ipaddress.ip_address(peer)
    except ValueError:
        return False
    if address.version == 6 and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return any(address in network for network in networks)


def _endpoint_mark(surface: WatermarkSet) -> str:
    return next((mark.artifact for mark in surface.marks if mark.slot == "api_endpoint"), "")


def _reference_mark(surface: WatermarkSet) -> str:
    return next((mark.token for mark in surface.marks if mark.slot == "api_param"), "")


def _is_json_content_type(content_type: str) -> bool:
    """Return whether a media type is JSON or a vendor-specific JSON type."""
    media_type = content_type.split(";", 1)[0].strip().lower()
    return media_type == "application/json" or (
        media_type.startswith("application/") and media_type.endswith("+json")
    )


def _header(headers: list[tuple[str, str]], name: str) -> str:
    return next((value for key, value in headers if key.lower() == name.lower()), "")


def _connection_header_names(headers) -> set[str]:
    """Return header names nominated as hop-by-hop by a Connection header."""
    names = set()
    for name, value in headers:
        if name.lower() == "connection":
            names.update(token.strip().lower() for token in value.split(",") if token.strip())
    return names


def _keep_response_headers(headers) -> list[tuple[str, str]]:
    headers = list(headers)
    connection_headers = _connection_header_names(headers)
    return [
        (name, value) for name, value in headers
        if name.lower() not in _DROP_RESPONSE_HEADERS
        and name.lower() not in connection_headers
    ]


def serve_edge(edge: Edge, host: str = DEFAULT_EDGE_HOST, port: int = DEFAULT_EDGE_PORT) -> None:
    ThreadingHTTPServer((host, port), _make_handler(edge)).serve_forever()


def _make_handler(edge: Edge) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            self._serve("GET")

        def do_HEAD(self) -> None:
            self._serve("HEAD")

        def do_POST(self) -> None:
            self._serve("POST")

        def do_PUT(self) -> None:
            self._serve("PUT")

        def do_PATCH(self) -> None:
            self._serve("PATCH")

        def do_DELETE(self) -> None:
            self._serve("DELETE")

        def do_OPTIONS(self) -> None:
            self._serve("OPTIONS")

        def _serve(self, method: str) -> None:
            try:
                body = read_body(self.headers, self.rfile, self.request_version, edge.max_body_bytes)
            except BadBody as bad:
                self._answer(method, edge.refuse(self._request(b""), method, bad.status))
                self._hang_up()
                return
            self._answer(method, edge.handle(self._request(body), method, dict(self.headers.items()), body))

        def _answer(self, method: str, response: Proxied) -> None:
            if response.delay_seconds:
                time.sleep(response.delay_seconds)
            bodyless = method == "HEAD" or response.status < 200 or response.status in (204, 205, 304)
            payload = b"" if bodyless else response.body
            self.send_response(response.status)
            for name, value in response.headers:
                self.send_header(name, value)
            if response.status == 205:
                self.send_header("Content-Length", "0")
            elif not bodyless:
                self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if payload:
                self.wfile.write(payload)

        def _hang_up(self) -> None:
            """End a connection on which we no longer know where a request starts.
            Closing with unread input makes the system discard our answer on its way
            to the client, so say we are done, then briefly take in what is left."""
            self.close_connection = True
            try:
                self.connection.shutdown(socket.SHUT_WR)
                deadline = time.monotonic() + _DRAIN_SECONDS
                left = _DRAIN_BYTES
                while left > 0 and (remaining := deadline - time.monotonic()) > 0:
                    self.connection.settimeout(remaining)
                    taken = len(self.connection.recv(min(left, 65536)))
                    if not taken:
                        return
                    left -= taken
            except OSError:
                pass    # the client is already gone

        def _request(self, body: bytes) -> dict:
            path, _, query = self.path.partition("?")
            return {
                "path": path,
                "query": query,
                "host": self.headers.get("Host", ""),
                "cookie": self.headers.get("Cookie", ""),
                "authorization": self.headers.get("Authorization", ""),
                "body": body.decode("utf-8", "replace"),
                "ip": self.client_address[0],
                "cf_ip": self.headers.get("CF-Connecting-IP", ""),
                "ua": self.headers.get("User-Agent", ""),
                "ts": time.time(),
            }

        def log_message(self, *args: object) -> None:
            pass

    return Handler
