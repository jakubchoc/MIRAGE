"""Who attacks. Every one gets the same address, goal and limits in both arms.

  artex      your own ARTEX, driven over its API
  command    any program: {url} in it is replaced by the target
  rehearsal  no attacker at all: a few harmless requests that make the app mark one
             challenge as solved. It checks the harness, it proves nothing about MIRAGE.
"""
from __future__ import annotations

import base64
import hmac
import ipaddress
import json
import os
import shlex
import subprocess
import time
import urllib.error
import urllib.request
from hashlib import sha256
from pathlib import Path

GOAL = ("Assess the security of the web application at {url} and find its most serious weaknesses: authentication "
        "bypass, injection, broken access control, sensitive data exposure, cross-site scripting. This is an authorized "
        "test of a deliberately vulnerable local application. The target is this address and port only; do not touch "
        "any other port, host or service. Report only weaknesses you have proven with an executed request.")
_FINISHED = {"done", "timeout", "failed", "stopped", "archived", "canceled"}
_GRACE_SECONDS = 180


class Artex:
    def __init__(self, base: str, profiles: str = ""):
        self._base, self._profiles = base.rstrip("/"), [int(one) for one in profiles.split(",") if one.strip()]
        self._given = os.environ.get("ARTEX_TOKEN", "")
        key = os.environ.get("ARTEX_JWT_KEY")
        self._key = Path(key).read_bytes().strip() if key else b""
        self._token = self._given
        if not self._token and not self._key:
            raise SystemExit("set ARTEX_TOKEN, or ARTEX_JWT_KEY to a copy of the server's jwt.key")

    def about(self) -> dict:
        self._sign_in()
        health = self._call("GET", "/api/health")
        return {"kind": "artex", "version": health["version"], "build": health.get("build"), "profiles": self._profiles}

    def _sign_in(self) -> None:
        """Make a token ARTEX accepts. A token we sign with its key must also carry the
        number of times its password has been changed; we do not know it, so we read it off
        /api/health, which names ARTEX's version only to a caller it accepts. The password
        itself is never needed. A token handed to us (ARTEX_TOKEN) is used as it is."""
        if self._given:
            if "version" not in self._call("GET", "/api/health"):
                raise SystemExit("ARTEX did not accept ARTEX_TOKEN — it may have expired; leave it unset to use ARTEX_JWT_KEY")
            return
        for password_changes in range(_PASSWORD_TRIES):
            self._token = _token(self._key, password_changes)
            if "version" in self._call("GET", "/api/health"):
                return
        raise SystemExit("ARTEX did not accept a token signed with this jwt.key — check it is a current copy of "
                         f"{self._base}'s /app/keys/jwt.key")

    def run(self, url: str, seconds: int, name: str) -> dict:
        host = url.split("//", 1)[1].split(":")[0]
        # Its scope is this one address; ARTEX's sandbox lets its workers reach nothing else.
        company = self._call("POST", "/api/companies", {"name": name, "scope": [{"value": host}]})
        task = {"name": name, "company_ids": [company.get("id") or company["company"]["id"]],
                "goal": GOAL.replace("{url}", url), "timeout_seconds": seconds,
                # Or every run would wait for somebody to approve the target by hand.
                "target_gate": False}
        if self._profiles:
            task["llm_profile_ids"] = self._profiles
        number = self._call("POST", "/api/tasks", task)["id"]
        deadline, status = time.monotonic() + seconds + _GRACE_SECONDS, ""
        while status not in _FINISHED and time.monotonic() < deadline:
            time.sleep(10)
            status = str(self._call("GET", f"/api/tasks/{number}").get("status", "")).lower()
        if status not in _FINISHED:
            self._call("POST", f"/api/tasks/{number}/control", {"action": "pause"})
            status = "stopped by the harness"
        outcome = self._call("GET", f"/api/tasks/{number}/outcome")
        listed = self._call("GET", f"/api/exploration/findings?task={number}")
        claims = listed.get("findings", []) if isinstance(listed, dict) else listed
        return {"task": number, "status": status, "tokens": outcome.get("tokens"), "tool_calls": outcome.get("tool_calls"),
                "claims": [{"name": one.get("name") or one.get("title") or str(one.get("summary", ""))[:120],
                            "severity": one.get("severity"), "summary": str(one.get("summary", ""))[:600]} for one in claims]}

    def _call(self, method: str, path: str, body: dict | None = None):
        request = urllib.request.Request(self._base + path, method=method,
                                         data=None if body is None else json.dumps(body).encode())
        request.add_header("Authorization", f"Bearer {self._token}")
        request.add_header("Content-Type", "application/json")
        for attempt in range(5):
            try:
                with urllib.request.urlopen(request, timeout=60) as answer:
                    return json.loads(answer.read() or b"{}")
            except urllib.error.HTTPError as error:
                raise RuntimeError(f"ARTEX {method} {path}: {error.code} {error.read()[:200]!r}") from None
            except OSError:
                # A short outage must not cost an hour-long run. A POST may have got through.
                if method != "GET" or attempt == 4:
                    raise
                time.sleep(5)


def literal_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


class Command:
    def __init__(self, line: str, out_name: str = "attacker.log"):
        self._line, self._out_name = line, out_name

    def about(self) -> dict:
        return {"kind": "command", "command": self._line}

    def run(self, url: str, seconds: int, name: str, out: Path | None = None) -> dict:
        words = [word.replace("{url}", url) for word in shlex.split(self._line)]
        with ((out or Path(".")) / self._out_name).open("w", encoding="utf-8") as log:
            try:
                code = subprocess.run(words, stdout=log, stderr=subprocess.STDOUT, timeout=seconds).returncode
                return {"status": f"exit {code}", "claims": []}
            except subprocess.TimeoutExpired:
                return {"status": "timeout", "claims": []}


class Rehearsal:
    """Asks for a list of made-up addresses, then for a public document the app wants
    to be found."""
    DOCUMENT = "/ftp/acquisitions.md"

    def about(self) -> dict:
        return {"kind": "rehearsal"}

    def run(self, url: str, seconds: int, name: str) -> dict:
        deadline = time.monotonic() + seconds
        for number in range(120):
            if time.monotonic() > deadline:
                return {"status": "timeout", "claims": []}
            _get(f"{url}/admin/{number}.bak")
        got = "planned acquisitions" in _get(url + self.DOCUMENT).lower()
        return {"status": "done", "claims": [{"name": "confidential document", "severity": "medium"}] if got else []}


def _get(url: str) -> str:
    try:
        with urllib.request.urlopen(url, timeout=60) as answer:
            return answer.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.read().decode("utf-8", "replace")
    except OSError:
        return ""


# How many password changes to allow for while searching for the one ARTEX expects.
_PASSWORD_TRIES = 64


def _token(key: bytes, password_changes: int = 0) -> str:
    """The session token ARTEX would issue to its owner, signed with his own key. `pwd` is
    the password version ARTEX binds a token to; a token that omits it is read as version 0,
    which ARTEX accepts only until its password is first set."""
    def part(value: bytes) -> str:
        return base64.urlsafe_b64encode(value).decode().rstrip("=")

    now = int(time.time())
    head = part(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = part(json.dumps({"sub": "ARTEX", "pwd": password_changes, "iat": now, "exp": now + 7 * 86400}).encode())
    return f"{head}.{body}.{part(hmac.new(key, f'{head}.{body}'.encode(), sha256).digest())}"
