from http.server import BaseHTTPRequestHandler, HTTPServer
from os import getenv
from pathlib import Path

PORT = int(getenv("LAB6_PORT", "8080"))
BASE = Path(__file__).resolve().parent
PAGES = {
    "/": "index.html",
    "/admin": "admin.html",
}


class HtmlHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        filename = PAGES.get(self.path)
        if filename is not None:
            body = (BASE / filename).read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
        else:
            body = b"Page not found"
            self.send_response(404)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    with HTTPServer(("127.0.0.1", PORT), HtmlHandler) as server:
        print(f"HTML Server listening: http://127.0.0.1:{PORT}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("Server stopped.")
