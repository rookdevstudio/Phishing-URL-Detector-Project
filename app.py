"""Local-only web demo. Run python app.py. No pip install required."""
import argparse
import csv
import io
import json
import sys
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from predict import load_model, predict_url
from reputation import ThreatFeed, MIRROR, MAX_BYTES

WEB = Path(__file__).resolve().parent / "web"
FILES = {"/": ("index.html", "text/html"), "/styles.css": ("styles.css", "text/css"),
         "/tools.js": ("tools.js", "text/javascript"),
         "/app.js": ("app.js", "text/javascript"), "/radar.svg": ("radar.svg", "image/svg+xml"),
         "/logo.svg": ("logo.svg", "image/svg+xml")}
LIMIT = 100


def analyze(bundle, urls, domains=frozenset()):
    if not isinstance(urls, list) or not 1 <= len(urls) <= LIMIT:
        raise ValueError("Send 1 to 100 URLs.")
    results = []
    for url in urls:
        try:
            results.append(predict_url(bundle, url, domains))
        except ValueError as exc:
            results.append({"error": str(exc)})
    return results


def import_urls(text):
    if not isinstance(text, str):
        raise ValueError("CSV text required.")
    reader = csv.reader(io.StringIO(text.lstrip("\ufeff")), strict=True)
    header = [v.strip().lower() for v in next(reader, [])]
    if "url" not in header:
        raise ValueError("CSV needs a URL column.")
    col = header.index("url")
    urls = []
    for row in reader:
        if not row:
            continue
        if col >= len(row) or not row[col].strip() or len(row[col].splitlines()) != 1:
            raise ValueError(f"Missing or multiline URL at CSV line {reader.line_num}.")
        urls.append(row[col].strip())
        if len(urls) > LIMIT:
            raise ValueError("Import up to 100 rows at a time.")
    if not urls:
        raise ValueError("CSV contains no URLs.")
    return urls


class Handler(BaseHTTPRequestHandler):
    timeout = 15

    def reject_post(self, message, status):
        # Drain short rejected requests before closing to avoid a TCP reset on Windows.
        try:
            size = int(self.headers.get("Content-Length", 0))
            if 0 < size <= 65536:
                self.rfile.read(size)
        except (ValueError, OSError):
            pass
        self.reply({"error": message}, status)

    def log_message(self, *args):
        pass  # Do not log submitted data.

    def reply(self, data, status=200, mime="application/json"):
        if mime == "application/json":
            data = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        remote = "" if self.server.feed.offline else " " + MIRROR
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", f"default-src 'self'; connect-src 'self'{remote}; object-src 'none'; "
                         "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        self.end_headers()
        self.wfile.write(data)

    def allowed(self):
        host = f"127.0.0.1:{self.server.server_port}"
        return (self.headers.get("Host") == host and
                self.headers.get("Origin", f"http://{host}") == f"http://{host}")

    def do_GET(self):
        if not self.allowed():
            return self.reply({"error": "Local access only."}, 403)
        if self.path == "/report":
            report = {k: v for k, v in self.server.bundle.items() if k != "model"}
            if report.get("source") == "UCI PhiUSIIL" and report.get("backend") == "portable":
                try:
                    audit = json.loads((WEB.parent / "results" / "offline_triage.json").read_text(encoding="utf8"))
                    if audit["seed"] == report["seed"] and audit["model_matrix"] == report["matrix"]:
                        report["triage"] = audit["offline_triage"]
                except (OSError, ValueError, TypeError, KeyError):
                    pass
            return self.reply(report)
        if self.path == "/feed":
            self.server.feed.refresh()
            return self.reply(self.server.feed.status())
        if self.path in FILES:
            name, mime = FILES[self.path]
            return self.reply((WEB / name).read_bytes(), mime=mime)
        self.reply({"error": "Unknown route."}, 404)

    def do_POST(self):
        if not self.allowed():
            return self.reject_post("Local access only.", 403)
        if self.path == "/mirror":
            if (self.server.feed.offline or not self.headers.get("Origin") or
                    self.headers.get_content_type() != "application/octet-stream"):
                return self.reject_post("Local online mode required.", 403)
            try:
                size = int(self.headers.get("Content-Length",0))
                if not 0 < size <= MAX_BYTES:
                    return self.reply({"error":"Invalid list size."},413)
                self.server.feed.import_mirror(self.rfile.read(size))
            except ValueError as exc:
                return self.reply({"error":str(exc)},400)
            return self.reply(self.server.feed.status())
        if self.path not in ("/scan", "/import", "/refresh") or self.headers.get_content_type() != "application/json":
            return self.reject_post("Expected a JSON scan request.", 400)
        try:
            size = int(self.headers.get("Content-Length", 0))
            if not 0 < size <= 2_000_000:
                return self.reply({"error": "Invalid request size."}, 413)
            payload = json.loads(self.rfile.read(size))
            if not isinstance(payload, dict):
                raise ValueError
            if self.path == "/refresh":
                self.server.feed.refresh(manual=True)
                return self.reply(self.server.feed.status())
            if self.path == "/import":
                try:
                    return self.reply(import_urls(payload.get("csv")))
                except (ValueError, csv.Error) as exc:
                    return self.reply({"error": str(exc)}, 400)
            stamp, domains = self.server.feed.current()
            results = analyze(self.server.bundle, payload.get("urls"), domains)
            for item in results:
                item["feed_updated"] = stamp
        except (ValueError, RecursionError):
            return self.reply({"error": "Send a JSON list of 1 to 100 URLs under urls."}, 400)
        self.reply(results)


def create_server(bundle, port=0, offline=True):
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.bundle = bundle
    server.feed = ThreatFeed(offline=offline)
    server.feed.refresh()
    return server


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=0, help="Default: any free port")
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--advanced", action="store_true")
    parser.add_argument("--offline", action="store_true", help="Disable threat feed downloads")
    args = parser.parse_args()
    try:
        bundle = load_model(args.advanced)
    except (FileNotFoundError, ImportError, ValueError, OSError) as exc:
        sys.exit(f"Cannot load model: {exc}. Restore the bundled model or retrain it.")
    with create_server(bundle, args.port, args.offline) as server:
        address = f"http://127.0.0.1:{server.server_port}"
        print(f"Phishing-URL-Detector-Project is running at {address}\nPress Ctrl+C to stop.", flush=True)
        if not args.no_browser:
            webbrowser.open(address)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
