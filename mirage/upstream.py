"""Talking to the app behind the edge: ordinary requests, long answers, WebSockets.

An answer is read whole only when it is short or when something has to be woven into
it. Anything else is handed on piece by piece as it arrives (`Rest`), so a download
costs no memory and an event reaches the browser when the app sends it.
"""
from __future__ import annotations

import functools
import http.client
import io
import selectors
import socket
import ssl
import urllib.request
from collections.abc import Callable, Iterator
from urllib.parse import urlsplit

PIECE = 64 * 1024
# An app has CONNECT_SECONDS to start answering. After that it may be silent this long:
# a stream of events has quiet times, and a dead connection must not be held for ever.
CONNECT_SECONDS = 15.0
SILENT_SECONDS = 600.0
# How often an open connection is checked for "is this client still welcome?".
_LOOK_SECONDS = 1.0
_WRITE_SECONDS = 30.0

FAILURES = (OSError, http.client.HTTPException)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A reverse proxy hands a redirect to the client; it never follows one.

    Following it would swallow whatever came with the redirect (the session
    cookie of a login, most of all) and answer the browser from a URL it never
    asked for — and it would let any redirect the app can be talked into
    emitting make this edge fetch an address of the attacker's choosing."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _Patient:
    """Keeps hold of the socket, so that the time allowed for silence can be longer
    once the app has begun to answer."""

    def getresponse(self):
        sock = self.sock
        response = super().getresponse()
        response.allow_silence = lambda: sock.settimeout(SILENT_SECONDS)
        return response


class _HttpConnection(_Patient, http.client.HTTPConnection):
    pass


class _HttpsConnection(_Patient, http.client.HTTPSConnection):
    pass


@functools.cache
def _trusted() -> ssl.SSLContext:
    return ssl.create_default_context()     # reads every root certificate, so once is enough


class _HttpHandler(urllib.request.HTTPHandler):
    def http_open(self, request):
        return self.do_open(_HttpConnection, request)


class _HttpsHandler(urllib.request.HTTPSHandler):
    def https_open(self, request):
        return self.do_open(_HttpsConnection, request, context=_trusted())


_OPENER = urllib.request.build_opener(_NoRedirect, _HttpHandler, _HttpsHandler)


def open_upstream(request: urllib.request.Request, timeout: float):
    return _OPENER.open(request, timeout=timeout)


class Rest:
    """What is still to come of an answer. Iterating yields it as it arrives; whoever
    takes a Rest must close it, whether or not he read it to the end."""

    def __init__(self, response, length: int | None):
        self._response = response
        self.length = length        # bytes still to come, None when the app did not say
        response.allow_silence()

    def __iter__(self) -> Iterator[bytes]:
        left = self.length
        while left is None or left > 0:
            piece = self._response.read1(PIECE)
            if not piece:
                if left:
                    raise http.client.IncompleteRead(b"", left)
                return
            if left is not None:
                left -= len(piece)
            yield piece

    def close(self) -> None:
        self._response.close()


class Tunnel:
    """A WebSocket the app has agreed to. From here on it is bytes in both directions;
    MIRAGE does not read them."""

    def __init__(self, sock: socket.socket):
        self._sock = sock

    def join(self, client: socket.socket, early: bytes, welcome: Callable[[], bool]) -> None:
        """Pass bytes until either side ends, or the client is no longer welcome.
        `early`: what the client sent before the app's answer reached him."""
        app = self._sock
        for sock in (client, app):
            sock.settimeout(_WRITE_SECONDS)     # one side that stops reading ends it
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)      # and one that vanished
        with selectors.DefaultSelector() as ready:
            try:
                for sock in (client, app):
                    ready.register(sock, selectors.EVENT_READ)
                if early:
                    app.sendall(early)
                while welcome():
                    # TLS may hold bytes the system no longer reports as waiting.
                    held = isinstance(app, ssl.SSLSocket) and app.pending()
                    for source in [app] if held else [key.fileobj for key, _ in ready.select(_LOOK_SECONDS)]:
                        piece = source.recv(PIECE)
                        if not piece:
                            return
                        (app if source is client else client).sendall(piece)
            except OSError:
                pass        # one of the two is gone

    def close(self) -> None:
        self._sock.close()


class _Unbuffered:
    """A socket as http.client wants it, reading not one byte beyond the head of the
    answer: what follows a 101 belongs to the WebSocket."""

    def __init__(self, sock: socket.socket):
        self._sock = sock

    def makefile(self, mode: str):
        return self._sock.makefile(mode, buffering=0)


def ask_for_websocket(url: str, headers: dict[str, str]) -> tuple[http.client.HTTPResponse, Tunnel | None]:
    """Pass a WebSocket request on. With a Tunnel if the app agreed, else its answer."""
    parts = urlsplit(url)
    kind = _HttpsConnection if parts.scheme == "https" else _HttpConnection
    options = {"context": _trusted()} if parts.scheme == "https" else {}
    connection = kind(parts.hostname, parts.port, timeout=CONNECT_SECONDS, **options)
    connection.connect()
    sock = connection.sock
    try:
        connection.request("GET", (parts.path or "/") + (f"?{parts.query}" if parts.query else ""), headers=headers)
        response = http.client.HTTPResponse(_Unbuffered(sock), method="GET")
        response.begin()
    except BaseException:
        sock.close()
        raise
    response.url = url
    response.allow_silence = lambda: None
    if response.status == 101:
        return response, Tunnel(sock)
    response.fp = io.BufferedReader(response.fp)
    # The file keeps the connection open until the answer has been read.
    sock.close()
    return response, None
