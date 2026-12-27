"""What we add to the real app's own pages must not show and must not break them."""
import json
import re
import unittest
from html.parser import HTMLParser

from mirage.variety import Dice
from mirage.weave import INERT_TYPES, address, bland, into_html, into_json, refusal

LINES = ['say "hi" -- <b>now</b> at /a/b?c=1', "/internal/abc"]


class _Seen(HTMLParser):
    """The text a browser would put on the screen, and the elements it would build."""
    SILENT = {"script", "style", "template", "title"}

    def __init__(self, page: str):
        super().__init__()
        self.text, self.tags, self._silent = "", [], 0
        self.feed(page)
        self.close()

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        self._silent += tag in self.SILENT

    def handle_endtag(self, tag):
        self._silent -= tag in self.SILENT

    def handle_data(self, data):
        if not self._silent:
            self.text += data


class HtmlTests(unittest.TestCase):
    PAGE = ("<!DOCTYPE html><html><head><title>Shop</title><script>var a = 1;</script></head>"
            "<body><h1>Shop</h1><p>Two for one</p></body></html>")

    def test_a_visitor_sees_the_same_page(self):
        for _ in range(500):
            page = into_html(self.PAGE.encode(), LINES, Dice()).decode()
            seen = _Seen(page)
            self.assertEqual("".join(seen.text.split()), "ShopTwoforone", page)
            for tag, attributes in seen.tags:
                self.assertNotIn("style", attributes, page)      # a content policy may switch it off
                if tag == "script" and attributes:
                    self.assertIn(attributes["type"], INERT_TYPES)
                if tag == "input":
                    self.assertEqual(attributes["type"], "hidden")

    def test_the_apps_own_markup_stays_in_order(self):
        for _ in range(200):
            page = into_html(self.PAGE.encode(), LINES, Dice()).decode()
            at = 0
            for piece in re.findall(r"<[^>]+>|[^<]+", self.PAGE):
                at = page.index(piece, at) + len(piece)

    def test_nothing_goes_inside_a_script_that_mentions_the_tags(self):
        page = b"<html><head><script>var t='</head></body>';</script></head><body>x</body></html>"
        for _ in range(100):
            out = into_html(page, LINES, Dice())
            self.assertTrue(out.startswith(page), out)

    def test_an_input_or_template_never_lands_in_the_head(self):
        for _ in range(300):
            head = into_html(self.PAGE.encode(), LINES, Dice()).decode().split("</head>")[0]
            self.assertNotIn("<input", head)
            self.assertNotIn("<template", head)

    def test_a_fragment_or_other_bytes_survive(self):
        for page in (b"", b"<p>only a piece</p>", b"\xff\xfe\x00 odd"):
            self.assertTrue(into_html(page, LINES, Dice()).startswith(page))


class JsonTests(unittest.TestCase):
    def test_everything_the_app_sent_is_still_there(self):
        document = {"ok": True, "_ref": "mine", "ref": 1, "trace": None}
        for _ in range(200):
            marked = into_json(document, "MARK", Dice())
            self.assertEqual({key: marked[key] for key in document}, document)
            self.assertEqual(list(marked.values()).count("MARK"), 1)
            self.assertEqual([key for key in marked if key in document], list(document))

    def test_with_every_name_taken_it_leaves_the_answer_alone(self):
        from mirage.weave import _REFERENCES
        document = dict.fromkeys(_REFERENCES, 1)
        self.assertIs(into_json(document, "MARK", Dice()), document)


class AnswerTests(unittest.TestCase):
    def test_they_are_well_formed(self):
        for _ in range(300):
            status, kind, body = bland(Dice())
            self.assertTrue(status == 200 and body or (status, body) == (204, ""))
            if kind == "application/json":
                json.loads(body)
            for refused in (400, 413, 429, 503):
                kind, body = refusal(Dice(), refused)
                self.assertTrue(body)
                if kind == "application/json":
                    json.loads(body)

    def test_an_address_is_always_one_a_client_can_ask_for(self):
        for _ in range(500):
            self.assertRegex(address(Dice(), 0), r"^/[a-z0-9/_-]+(\?[a-z]+=[a-z0-9_-]+)?$")


if __name__ == "__main__":
    unittest.main()
