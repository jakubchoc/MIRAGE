"""An AI agent marks itself by following a line a human and a browser never act on.

The address is hidden in a served response; a request for exactly that address is the
signal "this caller is an automated agent", and leads back to the session it was served
to, even from a different identity. That no two lines look alike is checked in
test_unpredictable.py."""
import tempfile
import unittest
from pathlib import Path

from mirage.agentbait import AgentBait
from mirage.phrases import Phrasebook
from mirage.watermark import LinkageStore


def asking(address: str) -> dict:
    path, _, query = address.partition("?")
    return {"path": path, "query": query}


class AgentBaitTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.store = LinkageStore(Path(directory.name) / "agentbait.db")
        self.addCleanup(self.store.close)
        self.phrases = Phrasebook(Path(directory.name) / "phrases.json")
        self.bait = AgentBait(self.store, self.phrases)

    def test_the_hidden_line_names_the_address_and_only_that(self):
        for session in range(50):
            line, address = self.bait.line_for(str(session))
            self.assertEqual(line.count("/"), address.count("/"))
            self.assertIn(address, line)
            snippet = self.bait.snippet_for(str(session))
            self.assertIn(address, snippet)
            self.assertTrue(snippet.startswith(("<!--", "<script", "<template", "<input type=\"hidden\"")), snippet)

    def test_following_it_marks_the_caller_as_an_agent(self):
        signal = self.bait.inspect(asking(self.bait.line_for("A")[1]), session="A")
        self.assertEqual((signal.session_served, signal.cross_identity), ("A", False))

    def test_following_it_from_a_new_identity_is_a_link(self):
        signal = self.bait.inspect(asking(self.bait.line_for("recon-A")[1]), session="exploit-B")
        self.assertEqual((signal.session_served, signal.cross_identity), ("recon-A", True))

    def test_it_still_counts_after_a_restart(self):
        address = self.bait.line_for("A")[1]
        self.assertIsNotNone(AgentBait(self.store, self.phrases).inspect(asking(address), "A"))

    def test_any_other_request_is_not_a_signal(self):
        address = self.bait.line_for("A")[1]
        for other in ("/api/products", "/", "", address + "0", "/x" + address):
            self.assertIsNone(self.bait.inspect(asking(other), session="Z"), other)


if __name__ == "__main__":
    unittest.main()
