"""The demo shop with every planted problem fixed.

Compare this file with ../vulnerable-site/server.py to see each fix.
"""

import html
import os
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

STATIC = Path(__file__).parent / "static"
LAYOUT = """<!doctype html>
<html lang="en">
<head><title>Demo shop</title><script src="/static/{library}"></script></head>
<body><nav><a href="/">Home</a> <a href="/about">About</a> <a href="/login">Log in</a>
<a href="/search?q=mug">Search</a></nav>{content}</body>
</html>"""

# HDR-01, HDR-02 and HDR-03
SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000",
    "Content-Security-Policy": (
        "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
}


class Shop(BaseHTTPRequestHandler):
    server_version = "DemoShop"  # INF-01: no version
    sys_version = ""
    library = "jquery-3.7.1.min.js"  # LIB-01: no known problem

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        try:
            if url.path == "/":
                # CNT-01: no content over HTTP. CNT-02: no external script.
                self.send_page("<h1>Demo shop</h1><p>One mug, still in stock.</p>")
            elif url.path == "/about":
                self.send_page("<h1>About us</h1>")
            elif url.path == "/login":
                # CKE-01: the session cookie is protected.
                self.send_page(
                    "<h1>Log in</h1>",
                    cookie="session=demo; Path=/; Secure; HttpOnly; SameSite=Lax",
                )
            elif url.path == "/search":
                # The search words are escaped, so they cannot become a script.
                words = parse_qs(url.query).get("q", [""])[0]
                self.send_page(f"<h1>Results for {html.escape(words)}</h1>")
            elif url.path == f"/static/{self.library}":
                self.reply(200, "text/javascript", (STATIC / self.library).read_bytes())
            else:
                raise FileNotFoundError(STATIC / url.path.strip("/"))
        except FileNotFoundError:
            # INF-02: the error page shows no details.
            self.send_page("<h1>Page not found</h1>", status=404)

    def send_page(self, content: str, *, status: int = 200, cookie: str = "") -> None:
        page = LAYOUT.format(library=self.library, content=content)
        self.reply(status, "text/html; charset=utf-8", page.encode(), cookie)

    def reply(self, status: int, content_type: str, body: bytes, cookie: str = "") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        # COR-01: no other website is trusted, so there is no CORS header.
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


def create_server(address: tuple[str, int], certificate: str, key: str) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(address, Shop)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # TLS-03: accepts only modern versions.
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate, key)
    server.socket = context.wrap_socket(
        server.socket, server_side=True, do_handshake_on_connect=False
    )
    return server


if __name__ == "__main__":
    folder = os.environ["CERTIFICATES"]
    print("Demo site is running", file=sys.stderr)
    create_server(("", 8443), f"{folder}/site.pem", f"{folder}/site-key.pem").serve_forever()
