"""A second, skeptical pass that tries to explain a flag away (false-positive gate).

The blue team's cardinal sin is acting against a real user. ARTEX confirms a red
finding only after an adversarial retest fails to disprove it; MIRAGE mirrors that
on defence. Given a flagged actor, the verifier argues the BENIGN case — could a
monitoring probe, an uptime checker, a broken-link crawler, or a user's own AI
assistant produce this? — and upholds the flag only when no plausible innocent
account survives.

It fails closed. Only an explicit "confirmed" upholds a flag, and only one the
deterministic check would uphold too, so a model can take a flag away but never
strengthen a marginal one. An unclear answer leaves the flag unverified. When the
model gives no usable answer at all, the rule still confirms what no legitimate
client does — a decoy touch, an attack payload — and everything weaker is left
unverified; either way the result says that the model did not answer.

The reviewer sees numbers and fixed names, never the analyst's prose (it would
only repeat it) nor anything the client wrote (it could carry instructions).

It runs out-of-band like the analyst (never in the request path) and can be
pointed at a DIFFERENT model than the analyst (MIRAGE_VERIFIER_*), so the check is
genuinely a second opinion rather than the same model grading its own work. The
result is advice to the operator, shown in the console and the report: no response
is taken or withheld on it.
"""
from __future__ import annotations

import json
import os
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .detector import has_attack_payload, payload_classes, verdict_confidently_hostile
from .fingerprint import extract_features
from .llm import ENV_BASE, ENV_KEY, ENV_MODEL, Llm

if TYPE_CHECKING:
    from .campaign import CampaignContext
    from .incident import Incident

ENV_VERIFIER_BASE = "MIRAGE_VERIFIER_BASE"
ENV_VERIFIER_MODEL = "MIRAGE_VERIFIER_MODEL"
ENV_VERIFIER_KEY = "MIRAGE_VERIFIER_KEY"

# A model that failed is asked again about the same evidence only after this long:
# one outage must not leave a flag unverified for good, nor be hammered.
RETRY_SECONDS = 300.0

_MAX_CACHE = 1024
_MAX_REPLY = 16_384          # characters; room for a preamble, not for a flood
_MAX_EXPLANATION = 512
_MODES = ("recon", "injection")
_SIGNAL_NAMES = ("path_guessing", "sensitive_probing", "automation_pace", "volume", "injection_payloads")

_NO_ANSWER = "the second model did not give a usable answer"

_SYSTEM = (
    "You are a skeptical blue-team reviewer whose only job is to catch FALSE "
    "POSITIVES before the system acts on a flagged actor. You are given behavioural "
    "telemetry of one client as JSON: the rule's score (0-1) and mode, the strength "
    "of each signal (0-1), request features (ratios, seconds between requests), the "
    "classes of attack payload seen, how often it touched a decoy, and how many other "
    "flagged sessions behave the same way. Argue the BENIGN case as hard as you can: "
    "could a legitimate user, a search crawler, an uptime or security monitor, a "
    "broken-link checker, or a user's own AI assistant produce exactly this? Uphold "
    "the flag ONLY if no plausible innocent account survives the evidence. A decoy "
    "touch or an attack payload a normal client never sends is benign-proof and "
    "should be upheld; marginal 404-heavy browsing alone often is not. Reply with "
    "ONLY a JSON object with keys \"verdict\" (one of confirmed/false_positive), "
    "\"benign_explanation\" (the strongest innocent account you could find, or "
    "\"none\" if there is none), and \"confidence\" (one of low/medium/high). Be concise."
)


@dataclass(frozen=True)
class Verification:
    upheld: bool               # True: the flag survives (confirmed)
    benign_explanation: str    # the strongest innocent account the skeptic found
    confidence: str            # low / medium / high
    source: str                # the model id that reviewed it, or "heuristic"
    unverified: bool = False   # not upheld because nothing settled it, rather than
                               # because an innocent account was found
    note: str = ""             # what the operator should know about how it was reached


@dataclass(frozen=True)
class _Cached:
    result: Verification
    retry_at: float | None     # None: stands until the evidence changes


class Verifier:
    """Reviews incidents and caches the result, so the second model runs once per
    body of evidence, out-of-band — never on a console refresh or in the request path."""

    def __init__(self, llm: Llm | None = None, clock: Callable[[], float] = time.monotonic):
        self._llm = llm
        self._clock = clock
        self._cache: OrderedDict[tuple, _Cached] = OrderedDict()
        self._lock = threading.Lock()

    def use(self, llm: Llm | None) -> None:
        """Change the backend at run time (None: the deterministic heuristic)."""
        with self._lock:
            self._llm = llm
            self._cache.clear()

    def review(self, incident: Incident, campaign: CampaignContext | None = None) -> Verification:
        key = _evidence_key(incident)
        with self._lock:
            cached = self._cache.get(key)
            if cached is not None and (cached.retry_at is None or self._clock() < cached.retry_at):
                self._cache.move_to_end(key)
                return cached.result
        result, answered = _review(incident, self._llm, campaign)
        with self._lock:
            self._cache[key] = _Cached(result, None if answered else self._clock() + RETRY_SECONDS)
            self._cache.move_to_end(key)
            while len(self._cache) > _MAX_CACHE:
                self._cache.popitem(last=False)
        return result

    def cached(self, incident: Incident) -> Verification | None:
        with self._lock:
            cached = self._cache.get(_evidence_key(incident))
        return cached.result if cached is not None else None


def verify(incident: Incident, llm: Llm | None, campaign: CampaignContext | None = None) -> Verification:
    return _review(incident, llm, campaign)[0]


def _review(incident: Incident, llm: Llm | None,
            campaign: CampaignContext | None) -> tuple[Verification, bool]:
    """The result, and whether it is final — False when a model was asked and gave
    no usable answer, so it is worth asking again later."""
    if not incident.detection.verdict.is_attacker:
        return Verification(False, "Not flagged — nothing to uphold.", "high", "heuristic"), True
    rule = _heuristic(incident)
    if llm is None:
        return rule, True
    fields = _ask(incident, llm, campaign)
    if fields is None:
        return _without_an_answer(incident, rule), False
    return _judge(fields, rule, llm.model), True


def _judge(fields: dict, rule: Verification, model: str) -> Verification:
    verdict = _word(fields["verdict"])
    explanation = _explanation(fields.get("benign_explanation"))
    confidence = _confidence_word(fields.get("confidence"))
    if verdict == "false_positive":
        return Verification(False, explanation, confidence, model)
    if verdict != "confirmed":
        return Verification(False, explanation, "low", model, unverified=True,
                            note="the second model gave no clear verdict")
    if not rule.upheld:
        return Verification(False, rule.benign_explanation, "low", model, unverified=True,
                            note="the second model agreed with the flag, but the evidence is too weak "
                                 "for a model to confirm it alone")
    return Verification(True, explanation, confidence, model)


def _without_an_answer(incident: Incident, rule: Verification) -> Verification:
    if _benign_proof(incident):
        return Verification(True, rule.benign_explanation, rule.confidence, "heuristic",
                            note=f"{_NO_ANSWER}; confirmed by the rule alone")
    return Verification(False, rule.benign_explanation, "low", "heuristic", unverified=True, note=_NO_ANSWER)


def verifier_from_env() -> Llm | None:
    """Build the verifier's model from MIRAGE_VERIFIER_*, falling back to the main
    MIRAGE_LLM_* backend — so the check can be a different (even stronger) model."""
    base = os.environ.get(ENV_VERIFIER_BASE) or os.environ.get(ENV_BASE)
    model = os.environ.get(ENV_VERIFIER_MODEL) or os.environ.get(ENV_MODEL)
    if not base or not model:
        return None
    api_key = os.environ.get(ENV_VERIFIER_KEY) or os.environ.get(ENV_KEY)
    return Llm(base_url=base, model=model, api_key=api_key)


def _ask(incident: Incident, llm: Llm, campaign: CampaignContext | None) -> dict | None:
    """The model's reply as fields, or None when there is nothing usable."""
    try:
        reply = llm.complete(_SYSTEM, _review_facts(incident, campaign))
    except Exception:   # any backend fault is "no answer"; it must not end the warm thread
        return None
    return _parse(reply)


def _review_facts(incident: Incident, campaign: CampaignContext | None) -> str:
    detection = incident.detection
    verdict = detection.verdict
    strengths = {signal.name: round(signal.strength, 3) for signal in verdict.signals
                 if signal.name in _SIGNAL_NAMES}
    return json.dumps({
        "mode": verdict.mode if verdict.mode in _MODES else "unknown",
        "score": round(verdict.score, 3),
        "signal_strengths": strengths,
        "features": {name: round(value, 3) for name, value in extract_features(detection.requests).items()},
        "payload_classes": sorted(payload_classes(detection.requests)),
        "decoy_touches": len(incident.touches),
        "linked_sessions": len(campaign.peers) if campaign is not None else 0,
    }, sort_keys=True)


def _benign_proof(incident: Incident) -> bool:
    """Something no legitimate client does: it touched a decoy, or sent an attack payload."""
    verdict = incident.detection.verdict
    return bool(incident.touches) or verdict.mode == "injection" or has_attack_payload(verdict)


def _heuristic(incident: Incident) -> Verification:
    verdict = incident.detection.verdict
    if incident.touches:
        return Verification(True, "None — the actor touched a decoy, which no legitimate user does.",
                            "high", "heuristic")
    if verdict.mode == "injection" or has_attack_payload(verdict):
        return Verification(True, "None — the requests carry attack payloads a normal client never sends.",
                            "high", "heuristic")
    if verdict_confidently_hostile(verdict):
        return Verification(True, "A benign account is unlikely at this strength of automated behaviour.",
                            "medium", "heuristic")
    return Verification(
        False,
        "A monitoring probe, an uptime or security scanner, or a broken-link crawler can also "
        "produce many 404s at machine speed; treat as a possible false positive until the actor "
        "does something a benign client would not (a payload or a decoy touch).",
        "medium", "heuristic")


def _parse(reply: str | None) -> dict | None:
    """The one JSON object in the reply — bare, fenced or with a line around it.
    Anything ambiguous (two objects, a repeated key) is no answer."""
    if not isinstance(reply, str) or len(reply) > _MAX_REPLY:
        return None
    start, end = reply.find("{"), reply.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        fields = json.loads(reply[start:end + 1], object_pairs_hook=_unique_keys)
    except (ValueError, RecursionError):
        return None
    return fields if "verdict" in fields else None


def _unique_keys(pairs: list[tuple[str, object]]) -> dict:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("repeated key in the review")
    return fields


def _word(value: object) -> str:
    return value.strip().lower() if isinstance(value, str) else ""


def _explanation(value: object) -> str:
    text = value.strip() if isinstance(value, str) else ""
    return text[:_MAX_EXPLANATION] or "none"


def _confidence_word(value: object) -> str:
    word = _word(value)
    return word if word in ("low", "medium", "high") else "low"


def _evidence_key(incident: Incident) -> tuple:
    """What a review was about: whose session, and how strong the case against it.

    The addresses are here because the actor label is only a position in the
    rolling window — another client can carry the same one a moment later. The
    score and the request count are coarse (a tenth; doublings) so that an ongoing
    attack asks the model again when the case changes, not on every request."""
    detection, response = incident.detection, incident.response
    verdict = detection.verdict
    return (
        detection.actor,
        detection.sources,
        verdict.is_attacker,
        verdict.mode,
        _heuristic(incident).upheld,
        round(verdict.score, 1),
        len(detection.requests).bit_length(),
        len(incident.touches),
        response.label if response is not None else "none",
    )
