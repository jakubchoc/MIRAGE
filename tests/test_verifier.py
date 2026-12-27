"""The second, skeptical pass that gates false positives before MIRAGE acts."""
import json
import unittest
from unittest import mock

from mirage.campaign import CampaignContext
from mirage.detector import Signal, Verdict
from mirage.engine import Detection
from mirage.fingerprint import Request
from mirage.incident import Incident
from mirage.tripwire import TIER_CREDENTIAL, Touch
from mirage.verifier import RETRY_SECONDS, Verifier, verifier_from_env, verify


def _incident(mode: str, score: float, evidence: str = "blind path guessing",
              is_attacker: bool = True, with_touch: bool = False, count: int = 2,
              src: str = "203.0.113.5") -> Incident:
    requests = [Request("/admin", 404, 1.0 + index / 10, src) for index in range(count)]
    verdict = Verdict(is_attacker, score, mode, (Signal(mode, 0.8, evidence),))
    touches = ()
    if with_touch:
        touches = (Touch("a", "tok0123456789ab", TIER_CREDENTIAL, "/about/backup", "203.0.113.5", "curl/8", 2.0),)
    return Incident(Detection("a", requests, verdict, None), None, touches)


def _reply(verdict: str, explanation: str = "none", confidence: str = "high") -> str:
    return json.dumps({"verdict": verdict, "benign_explanation": explanation, "confidence": confidence})


class _FakeLlm:
    def __init__(self, reply: str | None, model: str = "fake-verifier"):
        self.reply, self.model, self.calls, self.prompt = reply, model, 0, ""

    def complete(self, system: str, user: str) -> str | None:
        self.calls += 1
        self.prompt = user
        return self.reply


class HeuristicGateTests(unittest.TestCase):
    def test_injection_is_upheld(self):
        self.assertTrue(verify(_incident("injection", 0.55, "sqli payload in query"), None).upheld)

    def test_a_decoy_touch_is_upheld(self):
        result = verify(_incident("recon", 0.55, with_touch=True), None)
        self.assertTrue(result.upheld)
        self.assertIn("decoy", result.benign_explanation.lower())

    def test_strong_behaviour_is_upheld(self):
        self.assertTrue(verify(_incident("recon", 0.82), None).upheld)

    def test_marginal_recon_is_a_possible_false_positive(self):
        result = verify(_incident("recon", 0.60), None)
        self.assertFalse(result.upheld)
        self.assertTrue(result.benign_explanation)
        self.assertEqual(result.source, "heuristic")

    def test_a_clean_verdict_is_never_upheld(self):
        self.assertFalse(verify(_incident("none", 0.1, is_attacker=False), None).upheld)


class ModelGateTests(unittest.TestCase):
    def test_the_model_can_overturn_a_flag_as_benign(self):
        llm = _FakeLlm('{"verdict":"false_positive","benign_explanation":"an uptime monitor","confidence":"high"}')
        result = verify(_incident("recon", 0.82), llm)  # heuristic alone would uphold
        self.assertFalse(result.upheld)
        self.assertEqual(result.benign_explanation, "an uptime monitor")
        self.assertEqual(result.source, "fake-verifier")

    def test_a_confirmed_reply_upholds_a_strong_flag(self):
        result = verify(_incident("recon", 0.82), _FakeLlm(_reply("confirmed", confidence="medium")))
        self.assertTrue(result.upheld)
        self.assertFalse(result.unverified)
        self.assertEqual((result.source, result.confidence), ("fake-verifier", "medium"))

    def test_the_model_cannot_uphold_a_marginal_flag_by_itself(self):
        result = verify(_incident("recon", 0.60), _FakeLlm(_reply("confirmed")))
        self.assertFalse(result.upheld)
        self.assertTrue(result.unverified)
        self.assertIn("too weak", result.note)

    def test_an_unclear_verdict_never_upholds(self):
        for verdict in ("unsure", "", "not confirmed", "confirmed?"):
            for incident in (_incident("recon", 0.60), _incident("injection", 0.80, "sqli payload")):
                with self.subTest(verdict=verdict, mode=incident.detection.verdict.mode):
                    result = verify(incident, _FakeLlm(_reply(verdict)))
                    self.assertFalse(result.upheld)
                    self.assertTrue(result.unverified)

    def test_a_non_text_verdict_never_upholds(self):
        for verdict in ("true", "1", "null", '["confirmed"]'):
            with self.subTest(verdict=verdict):
                reply = f'{{"verdict":{verdict},"benign_explanation":"none","confidence":"high"}}'
                self.assertFalse(verify(_incident("injection", 0.80), _FakeLlm(reply)).upheld)

    def test_a_fenced_reply_is_read(self):
        for reply in (f"```json\n{_reply('confirmed')}\n```", f"```\n{_reply('confirmed')}\n```",
                      f"Here is my review:\n{_reply('confirmed')}"):
            with self.subTest(reply=reply):
                result = verify(_incident("recon", 0.82), _FakeLlm(reply))
                self.assertTrue(result.upheld)
                self.assertEqual(result.source, "fake-verifier")

    def test_a_confirmation_may_explain_itself(self):
        result = verify(_incident("injection", 0.80), _FakeLlm(_reply("confirmed", "None - the payloads are hostile")))
        self.assertTrue(result.upheld)
        self.assertEqual(result.source, "fake-verifier")

    def test_a_missing_or_unknown_confidence_is_low(self):
        for reply in ('{"verdict":"confirmed","benign_explanation":"none"}', _reply("confirmed", confidence="total")):
            with self.subTest(reply=reply):
                self.assertEqual(verify(_incident("recon", 0.82), _FakeLlm(reply)).confidence, "low")

    def test_a_long_explanation_is_cut(self):
        result = verify(_incident("recon", 0.82), _FakeLlm(_reply("false_positive", "x" * 5000)))
        self.assertLessEqual(len(result.benign_explanation), 512)


class ModelFailureTests(unittest.TestCase):
    """No usable answer: the rule still stands for what no benign client does."""

    UNUSABLE = (
        None,
        "",
        "I cannot answer that.",
        "[]",
        '{"benign_explanation":"none"}',
        '{"verdict":"false_positive","verdict":"confirmed","benign_explanation":"none","confidence":"high"}',
        _reply("confirmed") + _reply("false_positive"),
        _reply("confirmed", "x" * 40_000),
    )

    def test_a_clear_injection_and_a_decoy_touch_stay_confirmed_by_the_rule(self):
        for incident in (_incident("injection", 0.55, "sqli payload"), _incident("recon", 0.55, with_touch=True)):
            for reply in self.UNUSABLE:
                with self.subTest(touches=len(incident.touches), reply=str(reply)[:40]):
                    result = verify(incident, _FakeLlm(reply))
                    self.assertTrue(result.upheld)
                    self.assertEqual(result.source, "heuristic")
                    self.assertIn("did not give a usable answer", result.note)

    def test_anything_weaker_is_left_unverified(self):
        for score in (0.60, 0.82):
            for reply in self.UNUSABLE:
                with self.subTest(score=score, reply=str(reply)[:40]):
                    result = verify(_incident("recon", score), _FakeLlm(reply))
                    self.assertFalse(result.upheld)
                    self.assertTrue(result.unverified)

    def test_a_backend_that_raises_is_a_failure_not_a_crash(self):
        llm = _FakeLlm("")
        with mock.patch.object(llm, "complete", side_effect=RuntimeError("private diagnostic")):
            result = verify(_incident("recon", 0.82), llm)
        self.assertFalse(result.upheld)
        self.assertNotIn("private diagnostic", result.note + result.benign_explanation)


class ReviewFactsTests(unittest.TestCase):
    def test_the_reviewer_gets_numbers_and_fixed_names_only(self):
        llm = _FakeLlm(_reply("confirmed"))
        verify(_incident("private mode", 0.82, "private evidence", with_touch=True), llm,
               CampaignContext("private campaign", ("private peer", "another")))
        for text in ("private", "203.0.113.5", "curl/8", "/about/backup", "/admin", "tok0123456789ab"):
            self.assertNotIn(text, llm.prompt)
        facts = json.loads(llm.prompt)
        self.assertEqual(facts["score"], 0.82)
        self.assertEqual(facts["decoy_touches"], 1)
        self.assertEqual(facts["linked_sessions"], 2)


class VerifierCacheTests(unittest.TestCase):
    def test_the_second_opinion_is_computed_once(self):
        llm = _FakeLlm(_reply("confirmed"))
        verifier = Verifier(llm)
        incident = _incident("recon", 0.82)
        verifier.review(incident)
        verifier.review(incident)
        self.assertEqual(llm.calls, 1)
        self.assertIsNotNone(verifier.cached(incident))

    def test_changed_evidence_is_reviewed_again(self):
        first = _incident("recon", 0.82)
        for changed in (_incident("recon", 0.60), _incident("injection", 0.82),
                        _incident("recon", 0.82, with_touch=True), _incident("recon", 0.82, count=20)):
            llm = _FakeLlm(_reply("confirmed"))
            verifier = Verifier(llm)
            verifier.review(first)
            self.assertIsNone(verifier.cached(changed))
            verifier.review(changed)
            self.assertEqual(llm.calls, 2)

    def test_another_client_under_the_same_label_does_not_inherit_the_review(self):
        verifier = Verifier(_FakeLlm(_reply("confirmed")))
        verifier.review(_incident("recon", 0.82))
        self.assertIsNone(verifier.cached(_incident("recon", 0.82, src="198.51.100.7")))

    def test_a_few_more_requests_of_the_same_kind_do_not_ask_again(self):
        llm = _FakeLlm(_reply("confirmed"))
        verifier = Verifier(llm)
        for count in range(32, 64):
            verifier.review(_incident("recon", 0.82, count=count))
        self.assertEqual(llm.calls, 1)

    def test_a_failed_review_is_retried_only_after_a_pause(self):
        now = [0.0]
        llm = _FakeLlm(None)
        verifier = Verifier(llm, clock=lambda: now[0])
        incident = _incident("recon", 0.82)
        self.assertTrue(verifier.review(incident).unverified)
        llm.reply = _reply("confirmed")
        self.assertTrue(verifier.review(incident).unverified)
        self.assertEqual(llm.calls, 1)
        now[0] = RETRY_SECONDS
        self.assertTrue(verifier.review(incident).upheld)
        self.assertEqual(llm.calls, 2)

    def test_the_cache_is_bounded(self):
        verifier = Verifier()
        with mock.patch("mirage.verifier._MAX_CACHE", 3):
            incidents = [_incident("recon", 0.82, src=f"203.0.113.{index}") for index in range(5)]
            for incident in incidents:
                verifier.review(incident)
        self.assertEqual([verifier.cached(incident) is not None for incident in incidents],
                         [False, False, True, True, True])


class VerifierEnvTests(unittest.TestCase):
    def test_none_when_unconfigured(self):
        with mock.patch.dict("os.environ", {}, clear=True):
            self.assertIsNone(verifier_from_env())

    def test_a_distinct_model_over_the_main_backend(self):
        env = {"MIRAGE_LLM_BASE": "http://localhost:1234/v1", "MIRAGE_VERIFIER_MODEL": "a-second-model"}
        with mock.patch.dict("os.environ", env, clear=True):
            llm = verifier_from_env()
        self.assertEqual(llm.base_url, "http://localhost:1234/v1")
        self.assertEqual(llm.model, "a-second-model")


if __name__ == "__main__":
    unittest.main()
