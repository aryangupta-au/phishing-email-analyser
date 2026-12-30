"""REST API on http.server — no third-party dependencies.

Endpoints
---------
GET    /health
GET    /api/stats
GET    /api/cases?verdict=&status=&min_score=
GET    /api/cases/<id>
POST   /api/cases/import        {"filename": "...", "eml": "<raw .eml text>"}
POST   /api/analyse             {"eml": "<raw .eml text>"}  (not persisted)
POST   /api/cases/<id>/status   {"status": "triaging", "actor": "aryan"}
POST   /api/cases/<id>/assign   {"assignee": "aryan"}
POST   /api/cases/<id>/notes    {"author": "aryan", "body": "..."}
GET    /api/cases/<id>/report?format=json|html
GET    /api/lists?kind=allow|block
POST   /api/lists               {"kind": "block", "value": "evil.example"}
DELETE /api/lists/<id>
GET    /api/quarantine
GET    /api/audit
"""
from __future__ import annotations
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
from ..services.parser import MalformedEmailError
from ..services.platform import Platform, WorkflowError
from ..services.reporting import case_report_html, case_report_json


def make_handler(platform: Platform):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):  # keep test output clean
            pass

        # -- helpers ---------------------------------------------------
        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, payload: dict) -> None:
            self._send(status, json.dumps(payload).encode(), "application/json")

        def _body(self) -> dict:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            try:
                return json.loads(raw or b"{}")
            except json.JSONDecodeError:
                raise WorkflowError("request body must be JSON")

        def _route(self, method: str) -> None:
            parsed = urlparse(self.path)
            path, query = parsed.path.rstrip("/") or "/", parse_qs(parsed.query)
            try:
                self._dispatch(method, path, query)
            except WorkflowError as exc:
                status = 404 if "not found" in str(exc) else 400
                self._json(status, {"error": str(exc)})
            except MalformedEmailError as exc:
                self._json(422, {"error": str(exc), "quarantined": True})

        # -- routing ---------------------------------------------------
        def _dispatch(self, method: str, path: str, query: dict) -> None:
            if method == "GET" and path == "/health":
                return self._json(200, {"status": "ok", "service": "phishing-email-analyser"})
            if method == "GET" and path == "/api/stats":
                return self._json(200, platform.stats())
            if method == "GET" and path == "/api/cases":
                min_score = query.get("min_score", [None])[0]
                cases = platform.list_cases(
                    verdict=query.get("verdict", [""])[0],
                    status=query.get("status", [""])[0],
                    min_score=int(min_score) if min_score else None)
                return self._json(200, {"cases": cases})
            if method == "POST" and path == "/api/analyse":
                eml = self._body().get("eml", "")
                return self._json(200, platform.analyse_only(eml.encode()))
            if method == "POST" and path == "/api/cases/import":
                body = self._body()
                outcome = platform.import_email(
                    body.get("eml", "").encode(),
                    filename=body.get("filename", "message.eml"),
                    actor=body.get("actor", "analyst"))
                return self._json(201, outcome)
            if method == "GET" and path == "/api/lists":
                return self._json(200, {"entries": platform.list_entries(
                    query.get("kind", [""])[0])})
            if method == "POST" and path == "/api/lists":
                body = self._body()
                entry = platform.add_list_entry(
                    body.get("kind", ""), body.get("value", ""),
                    body.get("reason", ""), actor=body.get("actor", "analyst"))
                return self._json(201, entry)
            if method == "GET" and path == "/api/quarantine":
                return self._json(200, {"quarantine": platform.list_quarantine()})
            if method == "GET" and path == "/api/audit":
                return self._json(200, {"audit": platform.list_audit()})

            m = re.fullmatch(r"/api/lists/(\d+)", path)
            if method == "DELETE" and m:
                removed = platform.remove_list_entry(int(m.group(1)))
                return self._json(200 if removed else 404, {"removed": removed})

            m = re.fullmatch(r"/api/cases/(\d+)(?:/(status|assign|notes|report))?", path)
            if m:
                case_id, action = int(m.group(1)), m.group(2)
                if method == "GET" and action is None:
                    return self._json(200, platform.get_case(case_id))
                if method == "GET" and action == "report":
                    case = platform.get_case(case_id)
                    if query.get("format", ["json"])[0] == "html":
                        return self._send(200, case_report_html(case).encode(),
                                          "text/html; charset=utf-8")
                    return self._send(200, case_report_json(case).encode(),
                                      "application/json")
                if method == "POST" and action == "status":
                    body = self._body()
                    return self._json(200, platform.update_status(
                        case_id, body.get("status", ""),
                        actor=body.get("actor", "analyst")))
                if method == "POST" and action == "assign":
                    body = self._body()
                    return self._json(200, platform.assign(
                        case_id, body.get("assignee", ""),
                        actor=body.get("actor", "analyst")))
                if method == "POST" and action == "notes":
                    body = self._body()
                    return self._json(201, platform.add_note(
                        case_id, body.get("author", "analyst"),
                        body.get("body", "")))
            self._json(404, {"error": f"no route for {method} {path}"})

        def do_GET(self): self._route("GET")
        def do_POST(self): self._route("POST")
        def do_DELETE(self): self._route("DELETE")

    return Handler


def serve(platform: Platform, host: str = "127.0.0.1", port: int = 8765) -> None:
    server = ThreadingHTTPServer((host, port), make_handler(platform))
    print(f"Phishing Email Analyser API on http://{host}:{port} (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
