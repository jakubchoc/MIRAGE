"""An answer is passed on as it arrives, a WebSocket goes through, and neither is a way
around a decision against the client."""
import base64
import http.client
import json
import socket
import threading
import time
import unittest
from hashlib import sha1
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from mirage import edge as edge_module
from mirage.agentbait import AgentBait
from mirage.directives import DirectiveFeed, Kind
from mirage.edge import Edge, _make_handler
from mirage.fakeapp import FakeApp
from mirage.phrases import Phrasebook
from mirage.watermark import LinkageStore
from tests.test_edge_enforcement import EnforcementCase

ME = "127.0.0.1"
KEY = base64.b64encode(b"sixteen bytes ok").decode()
ACCEPT = base64.b64encode(sha1((KEY + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()


class App(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        getattr(self, "_" + self.path.strip("/").partition("?")[0].replace("-", "_"))()

    do_HEAD = do_GET

    def _head(self, kind: str, *headers: tuple[str, str], status: int = 200) -> None:
        self.send_response(status)
        for name, value in (("Content-Type", kind), *headers):
            self.send_header(name, value)
        self.end_headers()

    def _chunk(self, data: bytes) -> None:
        self.wfile.write(b"%x\r\n%b\r\n" % (len(data), data))

    def _events(self) -> None:
        self._head("text/event-stream", ("Transfer-Encoding", "chunked"))
        self._chunk(b"data: first\n\n")
        self.server.go_on.wait(10)
        self._chunk(b"data: last\n\n")
        self._chunk(b"")

    def _ticks(self) -> None:
        self._head("text/event-stream", ("Connection", "close"))
        self.close_connection = True
        try:
            for number in range(1000):
                self.wfile.write(b"data: %d\n\n" % number)
                time.sleep(0.02)
        except OSError:
            self.server.hung_up.set()

    def _page(self) -> None:
        self._head("text/html", ("Transfer-Encoding", "chunked"))
        for part in (b"<html><head></head><body>", b"SQLSTATE[42000]", b"</body></html>"):
            self._chunk(part)
        self._chunk(b"")

    def _big_page(self) -> None:
        body = b"<html><head></head><body>" + b"x" * 3_000_000 + b"</body></html>"
        self._head("text/html", ("Content-Length", str(len(body))))
        self.wfile.write(body)

    def _download(self) -> None:
        self._head("application/zip", ("Content-Length", str(200_000)), ("ETag", '"1"'))
        if self.command == "GET":
            self.wfile.write(b"d" * 200_000)

    def _broken(self) -> None:
        self._head("application/zip", ("Content-Length", str(200_000)))
        self.wfile.write(b"d" * 100_000)
        self.close_connection = True

    def _broken_chunks(self) -> None:
        self._head("text/plain", ("Transfer-Encoding", "chunked"))
        self._chunk(b"half")
        self.close_connection = True

    def _socket(self) -> None:
        self.server.asked.append(dict(self.headers.items()))
        # The first frame goes out together with the agreement, as fast servers do.
        self.wfile.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                         b"Sec-WebSocket-Accept: " + ACCEPT.encode() + b"\r\nX-App: yes\r\n\r\nhello")
        self.close_connection = True
        while data := self.connection.recv(1000):
            self.connection.sendall(data[::-1])
        self.server.hung_up.set()

    def _no_socket(self) -> None:
        self._head("text/plain", ("Content-Length", "5"), status=426)
        self.wfile.write(b"never")

    def log_message(self, *args):
        pass


class StreamCase(EnforcementCase):
    def setUp(self):
        super().setUp()
        self.app = self.serve(App)
        self.app.go_on, self.app.hung_up, self.app.asked = threading.Event(), threading.Event(), []
        self.addCleanup(self.app.go_on.set)
        store = LinkageStore(f"{self.tmp}/bait.db")
        self.addCleanup(store.close)
        self.bait = AgentBait(store, Phrasebook(f"{self.tmp}/phrases.json"))
        self.logged = []
        self.proxy = Edge(f"http://127.0.0.1:{self.app.server_address[1]}", agentbait=self.bait, trusted_proxies=(),
                          should_bait=lambda session: self.baited, directive_feed=DirectiveFeed(self.store, decoys=True),
                          fake_app=FakeApp(lambda session: "0" * 16), on_request=self.logged.append)
        self.baited = False
        self.port = self.serve(_make_handler(self.proxy)).server_address[1]

    def serve(self, handler) -> ThreadingHTTPServer:
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        server.daemon_threads = True
        server.handle_error = lambda *args: None
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def ask(self, path: str, method: str = "GET"):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(connection.close)
        connection.request(method, path)
        return connection.getresponse()

    def logs(self, count: int = 1) -> list[dict]:
        deadline = time.monotonic() + 5
        while len(self.logged) < count and time.monotonic() < deadline:
            time.sleep(0.01)
        return self.logged

    def decide(self, kind: Kind, value: float = 0) -> None:
        self.store.issue(kind, ME, value, 600.0)
        self.proxy.directive_feed.refresh()


class StreamTests(StreamCase):
    def test_the_first_event_arrives_while_the_app_is_still_talking(self):
        answer = self.ask("/events")
        self.assertEqual(answer.read1(100), b"data: first\n\n")
        self.assertFalse(self.app.go_on.is_set())
        self.assertEqual((self.logs()[0]["path"], self.logged[0]["status"]), ("/events", 200))     # and it is in the log
        self.app.go_on.set()
        self.assertEqual(answer.read(), b"data: last\n\n")
        self.assertEqual(len(self.logged), 1)

    def test_a_download_is_whole_and_noted_with_its_size(self):
        answer = self.ask("/download")
        self.assertEqual((answer.getheader("Content-Length"), answer.getheader("ETag")), ("200000", '"1"'))
        self.assertEqual(answer.read(), b"d" * 200_000)
        self.assertEqual(self.logs()[0]["answer"].size, 200_000)

    def test_a_head_request_has_no_body(self):
        self.assertEqual(self.ask("/download", "HEAD").read(), b"")

    def test_an_answer_of_unknown_length_is_read_for_signs_and_kept(self):
        self.assertEqual(self.ask("/page").read(), b"<html><head></head><body>SQLSTATE[42000]</body></html>")
        answer = self.logs()[0]["answer"]
        self.assertEqual((answer.size, answer.signs), (54, ("sql_error",)))
        self.assertEqual([given.path for given in self.proxy._given.of(ME, {})], ["/page"])

    def test_a_flagged_client_still_gets_his_marks(self):
        self.baited = True
        answer = self.ask("/page")
        self.assertIn(self.bait.line_for(ME)[1].encode(), answer.read())
        self.assertEqual(answer.getheader("Cache-Control"), "no-store")

    def test_a_page_too_long_for_marks_passes_untouched(self):
        self.baited = True
        body = self.ask("/big-page").read()
        self.assertEqual(len(body), 3_000_039)
        self.assertNotIn(self.bait.line_for(ME)[1].encode(), body)

    def test_a_page_written_too_slowly_for_marks_is_not_held_back(self):
        self.baited = True
        with patch.object(edge_module, "_WHOLE_SECONDS", 0.0):
            self.assertEqual(len(self.ask("/page").read()), 54)

    def test_an_answer_the_app_breaks_off_is_not_passed_as_complete(self):
        for path in ("/broken", "/broken-chunks"):
            with self.assertRaises(http.client.IncompleteRead, msg=path):
                self.ask(path).read()
        self.assertEqual(len(self.logs(2)), 2)

    def test_an_old_client_gets_a_body_without_chunks(self):
        with socket.create_connection(("127.0.0.1", self.port), 10) as sock:
            sock.sendall(b"GET /page HTTP/1.0\r\n\r\n")
            received = b""
            while data := sock.recv(1000):
                received += data
        head, _, body = received.partition(b"\r\n\r\n")
        self.assertNotIn(b"chunked", head)
        self.assertEqual(len(body), 54)

    def test_the_app_is_let_go_when_the_client_leaves(self):
        with socket.create_connection(("127.0.0.1", self.port), 10) as sock:
            sock.sendall(b"GET /ticks HTTP/1.1\r\nHost: x\r\n\r\n")
            sock.recv(100)
        self.assertTrue(self.app.hung_up.wait(5))

    def test_an_open_stream_ends_when_the_client_is_moved_to_the_fake_app(self):
        with patch.object(edge_module, "_LASTING_SECONDS", 0.0):
            answer = self.ask("/ticks")
            answer.read1(20)
            self.decide(Kind.DECOY_CLIENT)
            with self.assertRaises(http.client.HTTPException):
                answer.read()
            self.assertTrue(self.app.hung_up.wait(5))

    def test_a_client_who_is_only_slowed_gets_his_pages_whole(self):
        self.proxy.sleep = lambda seconds: None
        self.decide(Kind.SLOW_CLIENT, 1.0)
        with patch.object(edge_module, "_LASTING_SECONDS", 0.0):
            self.assertEqual(len(self.ask("/page").read()), 54)


class WebSocketTests(StreamCase):
    def connect(self, path: str = "/socket", early: bytes = b"", ends: bytes = b"hello") -> tuple[socket.socket, bytes]:
        sock = socket.create_connection(("127.0.0.1", self.port), 10)
        self.addCleanup(sock.close)
        sock.sendall(f"GET {path} HTTP/1.1\r\nHost: shop\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n"
                     f"Sec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Version: 13\r\nCookie: sid=7\r\n\r\n".encode() + early)
        return sock, self.read(sock, ends)

    def read(self, sock: socket.socket, until: bytes) -> bytes:
        received = b""
        while not received.endswith(until):
            data = sock.recv(1000)
            if not data:
                break
            received += data
        return received

    def test_bytes_go_both_ways(self):
        sock, head = self.connect()
        self.assertTrue(head.startswith(b"HTTP/1.1 101 "), head)
        self.assertIn(b"Sec-WebSocket-Accept: " + ACCEPT.encode(), head)
        self.assertIn(b"X-App: yes", head)
        for message in (b"abc", bytes(range(256))):
            sock.sendall(message)
            self.assertEqual(self.read(sock, message[::-1]), message[::-1])
        self.assertEqual((self.app.asked[0]["Sec-WebSocket-Key"], self.app.asked[0]["Cookie"]), (KEY, "sid=7"))
        self.assertEqual((self.logs()[0]["path"], self.logged[0]["status"]), ("/socket", 101))

    def test_what_the_client_sent_too_early_is_not_lost(self):
        # The app's greeting and its answer may come in one piece, so wait for the second.
        _, received = self.connect(early=b"early", ends=b"ylrae")
        self.assertTrue(received.endswith(b"\r\n\r\nhelloylrae"), received)

    def test_when_the_client_leaves_so_do_we(self):
        self.connect()[0].close()
        self.assertTrue(self.app.hung_up.wait(5))

    def test_an_app_that_says_no_is_heard(self):
        self.assertTrue(self.connect("/no-socket", ends=b"never")[1].startswith(b"HTTP/1.1 426 "))

    def test_an_app_that_is_down(self):
        self.proxy.upstream = "http://127.0.0.1:1"
        self.assertTrue(self.connect("/none", ends=b"bad gateway")[1].startswith(b"HTTP/1.1 502 "))

    def test_it_is_no_way_around_a_decision(self):
        for kind, value in ((Kind.DECOY_CLIENT, 0), (Kind.SLOW_CLIENT, 1.0)):
            self.app.hung_up.clear()
            sock, _ = self.connect()
            self.decide(kind, value)
            self.assertEqual(self.read(sock, b"never"), b"", kind)
            self.assertTrue(self.app.hung_up.wait(5))
            self.store.revoke(kind, ME)
            self.proxy.directive_feed.refresh()

    def test_a_decoyed_client_is_not_connected_to_the_app(self):
        self.decide(Kind.DECOY_CLIENT)
        with socket.create_connection(("127.0.0.1", self.port), 10) as sock:
            sock.sendall(b"GET /socket HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
            self.assertNotIn(b" 101 ", sock.recv(1000))
        self.assertEqual(self.app.asked, [])


class LogTests(StreamCase):
    def test_a_stream_reads_back_like_any_other_line(self):
        from mirage.__main__ import _request_logger
        from mirage.answers import answer_of
        self.proxy.on_request = _request_logger(f"{self.tmp}/log")
        self.ask("/download").read()
        with open(f"{self.tmp}/log", encoding="utf-8") as log:
            self.assertEqual(answer_of(json.loads(log.readline())).size, 200_000)


if __name__ == "__main__":
    unittest.main()
