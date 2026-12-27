"""What a client sends in a request body reaches the app whole, or not at all."""
import json
import os
import socket
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

from mirage.bodies import DEFAULT_MAX_BODY_MB, max_body_bytes_from_env
from mirage.edge import Edge, _make_handler
from tests.test_edge_proxy_fidelity import _recording_app

LIMIT = 1000
POST = b"POST /upload HTTP/1.1\r\nHost: shop\r\n"
CHUNKED = POST + b"Transfer-Encoding: chunked\r\n\r\n"


class BodyCase(unittest.TestCase):
    def setUp(self):
        self.seen, self.logged = [], []
        upstream = self.serve(_recording_app({}, self.seen))
        edge = Edge(upstream=f"http://127.0.0.1:{upstream}", max_body_bytes=LIMIT, on_request=self.logged.append)
        self.edge_port = self.serve(_make_handler(edge))

    def serve(self, handler) -> int:
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    def send(self, raw: bytes, hang_up: bool = False) -> bytes:
        """Everything the edge says to these bytes, until it closes or goes quiet."""
        with socket.create_connection(("127.0.0.1", self.edge_port), timeout=5) as client:
            client.sendall(raw)
            if hang_up:
                client.shutdown(socket.SHUT_WR)
            answer = b""
            client.settimeout(5 if hang_up else 0.5)
            try:
                while part := client.recv(65536):
                    answer += part
                self.closed = True
            except TimeoutError:
                self.closed = False
            return answer

    def assertRefused(self, raw: bytes, status: int = 400, hang_up: bool = False):
        answer = self.send(raw, hang_up)
        self.assertTrue(answer.startswith(b"HTTP/1.1 %d " % status), answer[:80])
        self.assertEqual(answer.count(b"HTTP/1.1 "), 1, "answered more than once")
        self.assertTrue(self.closed, "the connection was left open")
        self.assertEqual(self.seen, [], "the app was contacted")


class ChunkedTests(BodyCase):
    def assertDelivered(self, raw: bytes, body: bytes):
        self.assertTrue(self.send(raw).startswith(b"HTTP/1.1 200 "))
        self.assertEqual(self.seen, [("POST", "/upload", body)])

    def test_one_chunk(self):
        self.assertDelivered(CHUNKED + b"5\r\nhello\r\n0\r\n\r\n", b"hello")

    def test_several_chunks_with_extensions_and_trailers(self):
        self.assertDelivered(CHUNKED + b"5;name=x\r\nhello\r\n00A\r\n, world\r\n!\r\n0;last\r\nX-Sum: 1\r\nX-B: 2\r\n\r\n",
                             b"hello, world\r\n!")

    def test_an_empty_body(self):
        self.assertDelivered(CHUNKED + b"0\r\n\r\n", b"")

    def test_the_coding_name_is_case_insensitive(self):
        self.assertDelivered(POST + b"transfer-encoding: Chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n", b"hi")

    def test_the_connection_goes_on_after_a_chunked_request(self):
        answer = self.send(CHUNKED + b"5\r\nhello\r\n0\r\n\r\n" + b"GET /next HTTP/1.1\r\nHost: shop\r\n\r\n")
        self.assertEqual(answer.count(b"HTTP/1.1 200 "), 2)
        self.assertEqual(self.seen, [("POST", "/upload", b"hello"), ("GET", "/next", b"")])

    def test_a_request_hidden_in_a_chunk_stays_a_body(self):
        hidden = b"GET /admin HTTP/1.1\r\nHost: shop\r\n\r\n"
        self.assertDelivered(CHUNKED + b"%x\r\n%s\r\n0\r\n\r\n" % (len(hidden), hidden), hidden)

    def test_malformed_chunks_are_refused(self):
        for body in (b"zz\r\nhello\r\n0\r\n\r\n", b"\r\nhello\r\n0\r\n\r\n", b"-5\r\nhello\r\n0\r\n\r\n",
                     b"+5\r\nhello\r\n0\r\n\r\n", b"0x5\r\nhello\r\n0\r\n\r\n", b"5_0\r\nhello\r\n0\r\n\r\n",
                     b"5 \r\nhello\r\n0\r\n\r\n", b"5\nhello\r\n0\r\n\r\n", b"3\r\nhello\r\n0\r\n\r\n",
                     b"5\r\nhelloXX0\r\n\r\n", b"5;" + b"a" * 9000 + b"\r\nhello\r\n0\r\n\r\n",
                     b"0\r\n" + b"X: y\r\n" * 5000 + b"\r\n"):
            with self.subTest(body=body[:20]):
                self.assertRefused(CHUNKED + body)

    def test_a_chunked_body_cut_short_is_refused(self):
        for body in (b"", b"5", b"5\r\nhel", b"5\r\nhello\r\n", b"5\r\nhello\r\n0\r\n"):
            with self.subTest(body=body):
                self.assertRefused(CHUNKED + body, hang_up=True)


class LengthTests(BodyCase):
    def test_an_ordinary_body_is_untouched(self):
        self.assertTrue(self.send(POST + b"Content-Length: 5\r\n\r\nhello").startswith(b"HTTP/1.1 200 "))
        self.assertEqual(self.seen, [("POST", "/upload", b"hello")])

    def test_a_length_that_is_not_a_plain_number_is_refused(self):
        for value in (b"-1", b"abc", b"+5", b"5.0", b"0x5", b"1_0", b"5, 5", b"", "٥".encode()):
            with self.subTest(value=value):
                self.assertRefused(POST + b"Content-Length: " + value + b"\r\n\r\nhello")

    def test_two_answers_to_how_long_are_refused(self):
        for headers in (b"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n",
                        b"Content-Length: 5\r\nContent-Length: 3\r\n",
                        b"Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
                        b"Transfer-Encoding: gzip, chunked\r\n", b"Transfer-Encoding: identity\r\n",
                        b"Transfer-Encoding: \x0bchunked\r\n"):
            with self.subTest(headers=headers):
                self.assertRefused(POST + headers + b"\r\n5\r\nhello\r\n0\r\n\r\n")

    def test_headers_that_do_not_parse_are_refused(self):
        """Python stops at such a line and drops what follows — here, the framing."""
        for line in (b"Transfer-Encoding : chunked\r\n", b"Nonsense\r\nTransfer-Encoding: chunked\r\n"):
            with self.subTest(line=line):
                self.assertRefused(POST + line + b"\r\n5\r\nhello\r\n0\r\n\r\n")

    def test_a_body_shorter_than_announced_is_refused(self):
        self.assertRefused(POST + b"Content-Length: 50\r\n\r\nhello", hang_up=True)

    def test_chunks_from_an_http_1_0_client_are_refused(self):
        self.assertRefused(CHUNKED.replace(b"HTTP/1.1", b"HTTP/1.0") + b"5\r\nhello\r\n0\r\n\r\n")


class SizeTests(BodyCase):
    def test_a_body_at_the_limit_passes(self):
        self.send(POST + b"Content-Length: %d\r\n\r\n" % LIMIT + b"x" * LIMIT)
        self.send(CHUNKED + b"%x\r\n" % LIMIT + b"x" * LIMIT + b"\r\n0\r\n\r\n")
        self.assertEqual([len(body) for _, _, body in self.seen], [LIMIT, LIMIT])

    def test_a_body_over_the_limit_is_refused_and_the_client_hears_it(self):
        over = b"x" * (LIMIT + 1)
        self.assertRefused(POST + b"Content-Length: %d\r\n\r\n" % len(over) + over, 413)
        self.assertRefused(POST + b"Content-Length: 300000\r\n\r\n" + b"x" * 300_000, 413)
        self.assertRefused(CHUNKED + b"%x\r\n" % len(over) + over + b"\r\n0\r\n\r\n", 413)
        self.assertRefused(CHUNKED + (b"190\r\n" + b"x" * 400 + b"\r\n") * 3 + b"0\r\n\r\n", 413)

    def test_an_absurd_length_is_refused_without_reading_it(self):
        self.assertRefused(POST + b"Content-Length: " + b"9" * 6000 + b"\r\n\r\n", 413)
        self.assertRefused(CHUNKED + b"f" * 16 + b"\r\n", 413)


class LogTests(BodyCase):
    def test_a_refusal_is_logged_without_the_body(self):
        self.send(POST + b"Content-Length: -1\r\n\r\nprivate")
        self.assertEqual([(line["method"], line["path"], line["status"]) for line in self.logged],
                         [("POST", "/upload", 400)])
        self.assertNotIn("private", json.dumps(self.logged))


class SettingTests(unittest.TestCase):
    def test_the_limit_comes_from_the_environment(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(max_body_bytes_from_env(), DEFAULT_MAX_BODY_MB * 1024 * 1024)
        for raw, expected in (("", DEFAULT_MAX_BODY_MB), ("100", 100)):
            with mock.patch.dict(os.environ, {"MIRAGE_MAX_BODY_MB": raw}):
                self.assertEqual(max_body_bytes_from_env(), expected * 1024 * 1024)

    def test_a_bad_limit_is_refused_at_start(self):
        for raw in ("0", "-1", "lots", "1.5"):
            with mock.patch.dict(os.environ, {"MIRAGE_MAX_BODY_MB": raw}):
                with self.assertRaisesRegex(ValueError, "MIRAGE_MAX_BODY_MB"):
                    max_body_bytes_from_env()


if __name__ == "__main__":
    unittest.main()
