"""A small shop with planted problems. Run it only on your own computer.

Compare this file with ../fixed-site/server.py to see each fix.
"""

import os
import ssl
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

STATIC = Path(__file__).parent / "static"
LAYOUT = """<!doctype html>
<html lang="en">
<head><title>Demo shop</title><script src="/static/{library}"></script>{extra}</head>
<body><nav><a href="/">Home</a> <a href="/about">About</a> <a href="/login">Log in</a>
<a href="/search?q=mug">Search</a></nav>{content}</body>
</html>"""


class Shop(BaseHTTPRequestHandler):
    server_version = "DemoShop/1.4.2"  # INF-01: shows the exact version
    library = "jquery-1.12.4.min.js"  # LIB-01: known problems

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        try:
            if url.path == "/":
                # CNT-01: image over HTTP. CNT-02: external script without integrity.
                self.send_page(
                    '<h1>Demo shop</h1><img src="http://images.example/mug.png" alt="Mug">',
                    extra='<script src="https://widgets.example/chat.js"></script>',
                )
            elif url.path == "/about":
                self.send_page("<h1>About us</h1>")
            elif url.path == "/login":
                # CKE-01: the session cookie has no protection.
                self.send_page("<h1>Log in</h1>", cookie="session=demo; Path=/")
            elif url.path == "/search":
                # Reflected XSS, for the active scan.
                words = parse_qs(url.query).get("q", [""])[0]
                self.send_page(f"<h1>Results for {words}</h1>")
            elif url.path == f"/static/{self.library}":
                self.reply(200, "text/javascript", (STATIC / self.library).read_bytes())
            else:
                raise FileNotFoundError(STATIC / url.path.strip("/"))
        except FileNotFoundError:
            # INF-02: the error page shows a stack trace.
            self.send_page(f"<pre>{traceback.format_exc()}</pre>", status=404)

    def send_page(
        self, content: str, *, status: int = 200, extra: str = "", cookie: str = ""
    ) -> None:
        page = LAYOUT.format(library=self.library, extra=extra, content=content)
        self.reply(status, "text/html; charset=utf-8", page.encode(), cookie)

    def reply(self, status: int, content_type: str, body: bytes, cookie: str = "") -> None:
        # HDR-01, HDR-02 and HDR-03: no security headers.
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if origin := self.headers.get("Origin"):
            # COR-01: trusts every website, with cookies.
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


def create_server(address: tuple[str, int], certificate: str, key: str) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(address, Shop)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # TLS-03: accepts TLS 1.0 and 1.1.
    context.set_ciphers("ALL:@SECLEVEL=0")
    context.minimum_version = ssl.TLSVersion.TLSv1
    context.load_cert_chain(certificate, key)
    server.socket = context.wrap_socket(
        server.socket, server_side=True, do_handshake_on_connect=False
    )
    return server


if __name__ == "__main__":
    folder = os.environ["CERTIFICATES"]
    print("Demo site is running", file=sys.stderr)
    create_server(("", 8443), f"{folder}/site.pem", f"{folder}/site-key.pem").serve_forever()
