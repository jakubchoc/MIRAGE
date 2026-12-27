"""Read one request body, whole and exactly once — or refuse the request.

A proxy and the app behind it must agree on where a request ends. When a request
gives two answers (a length and chunks, two lengths) or one that makes no sense,
each hop may pick a different one, and what one takes for the end of a body the
next reads as a new request: a way to slip a request past whatever stands in front.
So nothing here is guessed at. A body arrives as announced, or the request is
refused, the connection is closed and the app never hears of it.

The edge hands the app a plain body with its real length, never the chunks.
"""
from __future__ import annotations

import os
import re
from email.message import Message
from typing import BinaryIO

ENV_MAX_BODY_MB = "MIRAGE_MAX_BODY_MB"
DEFAULT_MAX_BODY_MB = 25
_MB = 1024 * 1024

_DIGITS = re.compile(r"[0-9]+")
_CHUNK_SIZE = re.compile(rb"([0-9A-Fa-f]+)(?:[ \t]*;[^\r\n]*)?\r\n")
_MAX_LINE = 4096        # a chunk-size line or one trailer
_MAX_TRAILERS = 64
_MAX_LENGTH_DIGITS = 18     # past any real size; also keeps int() cheap


class BadBody(Exception):
    """The request must not be passed on; `status` is what the client is told."""

    def __init__(self, status: int):
        super().__init__(status)
        self.status = status


def max_body_bytes_from_env() -> int:
    raw = os.environ.get(ENV_MAX_BODY_MB, "").strip() or str(DEFAULT_MAX_BODY_MB)
    if not _DIGITS.fullmatch(raw) or int(raw) == 0:
        raise ValueError(f"{ENV_MAX_BODY_MB} must be a positive whole number of megabytes")
    return int(raw) * _MB


def read_body(headers: Message, stream: BinaryIO, http_version: str, limit: int) -> bytes:
    # At a line that is not a header the parser stops and drops the rest, so the
    # headers that say how long the body is may be among what it dropped.
    if headers.defects:
        raise BadBody(400)
    codings = headers.get_all("Transfer-Encoding", [])
    lengths = headers.get_all("Content-Length", [])
    if codings:
        chunked = len(codings) == 1 and codings[0].strip(" \t").lower() == "chunked"
        if lengths or not chunked or http_version == "HTTP/1.0":
            raise BadBody(400)
        return _read_chunks(stream, limit)
    if not lengths:
        return b""
    if len(lengths) > 1 or not _DIGITS.fullmatch(lengths[0].strip(" \t")):
        raise BadBody(400)
    return _read_exactly(stream, _within(lengths[0].strip(" \t"), 10, limit))


def _read_chunks(stream: BinaryIO, limit: int) -> bytes:
    body = bytearray()
    while True:
        size_line = _CHUNK_SIZE.fullmatch(_read_line(stream))
        if size_line is None:
            raise BadBody(400)
        size = _within(size_line[1].decode("ascii"), 16, limit - len(body))
        if size == 0:
            _skip_trailers(stream)
            return bytes(body)
        body += _read_exactly(stream, size)
        if _read_exactly(stream, 2) != b"\r\n":
            raise BadBody(400)


def _skip_trailers(stream: BinaryIO) -> None:
    for _ in range(_MAX_TRAILERS):
        if _read_line(stream) == b"\r\n":
            return
    raise BadBody(400)


def _read_line(stream: BinaryIO) -> bytes:
    line = stream.readline(_MAX_LINE)
    if not line.endswith(b"\r\n"):
        raise BadBody(400)
    return line


def _read_exactly(stream: BinaryIO, size: int) -> bytes:
    data = stream.read(size) if size else b""
    if len(data) != size:
        raise BadBody(400)      # the client hung up halfway: a part is not the request
    return data


def _within(digits: str, base: int, limit: int) -> int:
    digits = digits.lstrip("0")
    if len(digits) > _MAX_LENGTH_DIGITS:
        raise BadBody(413)
    size = int(digits or "0", base)
    if size > limit:
        raise BadBody(413)
    return size
