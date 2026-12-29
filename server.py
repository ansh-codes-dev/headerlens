import json
import mimetypes
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import scanner

HOST = "127.0.0.1"
PORT = 8000
BASE_DIR = Path(__file__).resolve().parent


class HeaderLensHandler(BaseHTTPRequestHandler):
    def send_json(self, data, status=200):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_file(self, filepath):
        if not filepath.is_file():
            self.send_json({"error": "Not found"}, status=404)
            return

        mime_type, _ = mimetypes.guess_type(str(filepath))
        body = filepath.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mime_type or "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/":
            self.send_file(BASE_DIR / "index.html")
        elif path == "/static/style.css":
            self.send_file(BASE_DIR / "static" / "style.css")
        elif path == "/api/history":
            self.send_json({"scans": scanner.get_recent_scans()})
        elif path == "/api/scan":
            self.handle_scan(parsed.query)
        else:
            self.send_json({"error": "Route not found"}, status=404)

    def handle_scan(self, query):
        params = parse_qs(query)
        target = params.get("url", [""])[0].strip()

        if not target:
            self.send_json({"error": "Missing url parameter"}, status=400)
            return

        result = scanner.fetch_headers(target)
        if "error" in result:
            self.send_json(result, status=502)
            return

        final_url = result.get("url") or target
        report = scanner.grade_headers(result.get("headers", {}))
        tls_info = scanner.inspect_tls(final_url)
        scanner.save_scan(final_url, report, tls_info)

        self.send_json({
            "url": final_url,
            "status": result.get("status"),
            "report": report,
            "tls": tls_info,
        })


if __name__ == "__main__":
    server = HTTPServer((HOST, PORT), HeaderLensHandler)
    print(f"HeaderLens running at http://{HOST}:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
        server.server_close()
