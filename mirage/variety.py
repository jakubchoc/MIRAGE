"""Never the same twice — the source of difference behind everything we fake.

This repository is public, so whatever is written in it, an attacker has read: every
phrase, every list, every shape. What he cannot read is which of them he is going to
meet. Each attack gets a Dice of its own, seeded with random bytes that exist only in
this process's memory, and every choice about what he is shown is a throw of it.

Within one attack the same question gives the same throw, so the fake holds together.
The next attack, another client or another install gets another seed.
"""
from __future__ import annotations

import hmac
import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Sequence
from hashlib import sha256
from typing import TypeVar

T = TypeVar("T")

_BASE36 = "0123456789abcdefghijklmnopqrstuvwxyz"


class Dice:
    def __init__(self, seed: bytes | None = None):
        self._seed = secrets.token_bytes(32) if seed is None else seed

    def number(self, below: int, *what: object) -> int:
        return int.from_bytes(self._bytes(what)[:16], "big") % below

    def pick(self, options: Sequence[T], *what: object) -> T:
        return options[self.number(len(options), *what)]

    def some(self, options: Sequence[T], count: int, *what: object) -> list[T]:
        """`count` different options, in an order of their own."""
        ranked = sorted(range(len(options)), key=lambda index: self._bytes((*what, index)))
        return [options[index] for index in ranked[:count]]

    def hex(self, length: int, *what: object) -> str:
        digits = ""
        while len(digits) < length:
            digits += self._bytes((*what, len(digits))).hex()
        return digits[:length]

    def base36(self, length: int, *what: object) -> str:
        return "".join(self.pick(_BASE36, *what, index) for index in range(length))

    def opaque(self, kind: int, *what: object) -> str:
        """An unguessable value of at least 60 bits, one word or a uuid. Its look is one
        of four; `kind` says which."""
        if kind == 0:
            raw = self.hex(32, *what)
            return "-".join((raw[:8], raw[8:12], raw[12:16], raw[16:20], raw[20:]))
        if kind == 1:
            return self.hex(16 + self.number(17, "length"), *what)
        if kind == 2:
            return self.base36(13 + self.number(11, "length"), *what)
        return str(10 ** 18 + self.number(9 * 10 ** 18, *what))

    def _bytes(self, what: Sequence[object]) -> bytes:
        message = "\x1f".join(str(part) for part in what).encode("utf-8", "replace")
        return hmac.new(self._seed, message, sha256).digest()


class Episodes:
    """One Dice per client for as long as he keeps coming. After a quiet spell the
    same client is a new attack and meets something new."""

    def __init__(self, quiet_seconds: float = 3600.0, limit: int = 4096,
                 clock: Callable[[], float] = time.monotonic):
        self._quiet, self._limit, self._clock = quiet_seconds, limit, clock
        self._dice: OrderedDict[str, tuple[Dice, float]] = OrderedDict()
        self._lock = threading.Lock()

    def of(self, client: str) -> Dice:
        now = self._clock()
        with self._lock:
            dice, seen = self._dice.get(client, (None, 0.0))
            if dice is None or now - seen > self._quiet:
                dice = Dice()
            self._dice[client] = (dice, now)
            self._dice.move_to_end(client)
            while len(self._dice) > self._limit:
                self._dice.popitem(last=False)
            return dice
