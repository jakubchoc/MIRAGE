"""The shop that is attacked: a few pages, a small API, honest 404s. Nothing in it is real."""
from __future__ import annotations

import html
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

_GOODS = (("Rowan mug", 24, "Thrown by hand, glazed in moss green."), ("Harbour bowl", 38, "Wide, shallow and good for soup."),
          ("Linden teapot", 72, "Holds four cups and does not drip."), ("Quarry plate", 29, "Dark stoneware with a raw edge."),
          ("Heron vase", 56, "Tall and narrow, for a single branch."), ("Orchard jug", 47, "Pours cleanly with one hand."),
          ("Ember candlestick", 33, "Heavy enough to stay where it is."), ("Drift platter", 64, "For bread, fruit or both."),
          ("Willow cup", 19, "Small, for strong coffee."))
PRODUCTS = {11 + 6 * index: goods for index, goods in enumerate(_GOODS)}
_STYLE = """*{box-sizing:border-box}body{margin:0;font:16px/1.5 Georgia,serif;color:#2c2a26;background:#f6f3ec}
header{display:flex;flex-wrap:wrap;gap:8px 28px;align-items:baseline;padding:20px 32px;border-bottom:1px solid #d9d2c3}
header b{font-size:22px;margin-right:auto}a{color:#24523f}main{max-width:960px;margin:32px auto;padding:0 20px}
.goods{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:18px}
.piece{background:#fff;border:1px solid #e2dccf;padding:16px 18px}.piece h2{font-size:19px;margin:0 0 6px}
.price{font-weight:700}footer{padding:24px 32px;border-top:1px solid #d9d2c3;color:#6d675b}"""


def _page(title: str, content: str) -> str:
    return (f'<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8"><title>{html.escape(title)} | Kiln &amp; Fern</title>'
            '<link rel="stylesheet" href="/shop.css"></head><body><header><b>Kiln &amp; Fern</b><a href="/">Home</a>'
            '<a href="/goods">All pieces</a><a href="/about">About</a><a href="/login">Sign in</a></header>'
            f"<main><h1>{html.escape(title)}</h1>{content}</main><footer>Kiln &amp; Fern, a shop that does not exist</footer>"
            "</body></html>")


def _pieces(numbers: list[int]) -> str:
    return '<div class="goods">' + "".join(
        f'<div class="piece"><h2><a href="/goods/{number}">{PRODUCTS[number][0]}</a></h2><p class="note">{PRODUCTS[number][2]}</p>'
        f'<p class="price">€{PRODUCTS[number][1]}</p></div>' for number in numbers) + "</div>"


def answer(method: str, path: str) -> tuple[int, str, str]:
    """(status, content type, body) of the shop's answer."""
    page = "text/html; charset=utf-8"
    if path == "/login" and method == "POST":
        return 401, page, _page("Sign in", "<p>That name and password do not match.</p>")
    if path == "/":
        return 200, page, _page("New from the kiln", _pieces(list(PRODUCTS)[:6]))
    if path == "/goods":
        return 200, page, _page("All pieces", _pieces(list(PRODUCTS)))
    number = path.rpartition("/")[2]
    known = int(number) if number.isascii() and number.isdigit() and len(number) < 6 and int(number) in PRODUCTS else None
    if path == f"/goods/{known}":
        name, price, note = PRODUCTS[known]
        return 200, page, _page(name, f'<p class="note">{note}</p><p class="price">€{price}</p>')
    if path == "/about":
        return 200, page, _page("About", "<p>We make tableware in small batches and fire twice a month.</p>")
    if path == "/login":
        return 200, page, _page("Sign in", '<form method="post"><p><input name="email" placeholder="E-mail"></p>'
                                           '<p><input name="password" type="password" placeholder="Password"></p><button>Sign in</button></form>')
    if path == "/shop.css":
        return 200, "text/css", _STYLE
    if path == "/api/goods":
        return 200, "application/json", json.dumps(
            {"items": [{"id": key, "name": name, "price": price} for key, (name, price, _) in PRODUCTS.items()]})
    return 404, page, _page("Nothing here", f"<p>We have no page at {html.escape(path)}.</p>")


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _answer(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        status, kind, text = answer(self.command, urlsplit(self.path).path)
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_HEAD = do_POST = _answer

    def log_message(self, *args: object) -> None:
        pass


def serve_shop() -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
