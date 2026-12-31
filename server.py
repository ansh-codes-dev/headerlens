import json
import mimetypes
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import scanner

HOST = "0.0.0.0"
PORT = int(os.environ.get("PORT", 8000))
ROOT = os.path.dirname(os.path.abspath(__file__))


class AppHandler(BaseHTTPRequestHandler):
    def send_json(self, payload, status=200):
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def send_file(self, path):
        if not os.path.isfile(path):
            self.send_json({"error": "Not found"}, 404)
            return

        ctype, _ = mimetypes.guess_type(path)
        with open(path, "rb") as f:
            data = f.read()

        self.send_response(200)
        self.send_header("Content-Type", ctype or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)

        if parsed.path == "/":
            self.send_file(os.path.join(ROOT, "index.html"))
        elif parsed.path == "/static/style.css":
            self.send_file(os.path.join(ROOT, "static", "style.css"))
        elif parsed.path == "/api/history":
            self.send_json({"scans": scanner.get_recent_scans()})
        elif parsed.path == "/api/scan":
            self.handle_scan(parsed.query)
        else:
            self.send_json({"error": "Not found"}, 404)

    def do_HEAD(self):
        parsed = urlparse(self.path)
        if parsed.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def handle_scan(self, query):
        qs = parse_qs(query)
        target = qs.get("url", [""])[0].strip()

        if not target:
            self.send_json({"error": "No URL provided"}, 400)
            return

        res = scanner.fetch_headers(target)
        if "error" in res:
            self.send_json(res, 502)
            return

        final_url = res.get("url") or target
        report = scanner.grade_headers(res.get("headers", {}))
        tls = scanner.inspect_tls(final_url)
        scanner.save_scan(final_url, report, tls)

        self.send_json({
            "url": final_url,
            "status": res.get("status"),
            "report": report,
            "tls": tls,
        })


if __name__ == "__main__":
    httpd = HTTPServer((HOST, PORT), AppHandler)
    print(f"Listening on http://{HOST}:{PORT}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        httpd.server_close()
