"""The live surface serves a per-session recon watermark and catches the link.

Delivery for watermarking (docs/watermarking.md): the trap serves a session its
marked recon surface, and a later request from a different session that reuses a
mark is recorded as a recon->exploit link — while the attacker is shown a bland,
normal response (silence is power), not a taunt.
"""
import json
import tempfile
import unittest
from pathlib import Path

from mirage.appmodel import learn
from mirage.trap import Trap, recon_entries
from mirage.tripwire import Tripwire
from mirage.watermark import LinkageStore, Watermarker


def _fields(body: str) -> list:
    return sorted(json.loads(body).keys())


def app_model():
    return learn([{"path": "/api/products", "status": 200},
                  {"path": "/internal/health", "status": 200}])


class TrapWatermarkTest(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.store = LinkageStore(Path(self._dir.name) / "watermarks.db")
        self.marker = Watermarker(app_model(), self.store)
        self.secret = b"install-secret-for-the-test" + b"0" * 12
        self.entries = recon_entries(app_model(), self.secret)
        self.entry = self.entries[0]
        self.trap = Trap(tripwire=Tripwire(), watermarker=self.marker, recon_entries=self.entries, secret=self.secret)

    def tearDown(self):
        self.store.close()
        self._dir.cleanup()

    def _endpoint_mark(self, session: str) -> str:
        surface = self.marker.surface_for(session)
        return next(m for m in surface.marks if m.slot == "api_endpoint").artifact

    def test_recon_surface_is_served_per_session_and_not_cached(self):
        served = self.trap.respond({"path": self.entry, "cookie": "sid=A"})
        self.assertEqual(served.status, 200)
        self.assertTrue(served.no_store)
        self.assertIn(self._endpoint_mark("sid=A"), served.body)

    def test_the_entry_path_and_the_shell_carry_no_constant(self):
        # Nothing an attacker who read the source could look up: not the path, not the shape.
        self.assertNotIn("/api/internal", self.entries)
        body = self.trap.respond({"path": self.entry, "cookie": "sid=A"}).body
        self.assertNotIn('"service": "internal"', body)      # the old fixed shell is gone
        # Another install throws different entry paths and a different shell.
        other_secret = b"another-install" + b"1" * 17
        other = recon_entries(app_model(), other_secret)
        self.assertNotEqual(set(other), set(self.entries))
        here = self.trap.respond({"path": self.entry, "cookie": "sid=shape"}).body
        there = Trap(tripwire=Tripwire(), watermarker=Watermarker(app_model(), self.store),
                     recon_entries=other, secret=other_secret).respond({"path": other[0], "cookie": "sid=shape"}).body
        self.assertNotEqual(_fields(here), _fields(there))

    def test_an_old_fixed_path_is_no_longer_special(self):
        self.assertEqual(self.trap.respond({"path": "/api/internal", "cookie": "sid=A"}).status, 404)

    def test_new_session_reusing_a_mark_is_linked_back_to_recon(self):
        leaked = self._endpoint_mark("sid=A")
        served = self.trap.respond({"path": leaked, "cookie": "sid=B"})
        self.assertIn(served.status, (200, 204))
        self.assertEqual(len(self.trap.links), 1)
        self.assertEqual(self.trap.links[0].recon_session, "sid=A")
        self.assertEqual(self.trap.links[0].exploit_session, "sid=B")

    def test_caught_attacker_is_shown_nothing_no_taunt(self):
        leaked = self._endpoint_mark("sid=A")
        served = self.trap.respond({"path": leaked, "cookie": "sid=B"})
        self.assertNotIn("sid=", served.body)
        self.assertLess(len(served.body), 80)
        self.assertGreater(served.delay_seconds, 0.0)

    def test_same_session_reusing_its_own_mark_is_not_a_link(self):
        leaked = self._endpoint_mark("sid=A")
        served = self.trap.respond({"path": leaked, "cookie": "sid=A"})
        self.assertEqual(served.status, 404)
        self.assertEqual(self.trap.links, [])

    def test_benign_request_is_a_plain_404(self):
        self.marker.surface_for("sid=A")
        served = self.trap.respond({"path": "/", "cookie": "sid=Z"})
        self.assertEqual(served.status, 404)
        self.assertEqual(self.trap.links, [])


if __name__ == "__main__":
    unittest.main()
