import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from helpers import PHISH, make_email
from phishing_analyser.api.server import make_handler
from phishing_analyser.cli.main import main as cli_main
from phishing_analyser.services.platform import Platform

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "sample-data")


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.platform = Platform(":memory:")
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cls.platform))
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def request(self, method, path, payload=None):
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req) as res:
                return res.status, res.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode()

    def test_health(self):
        status, body = self.request("GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["status"], "ok")

    def test_import_and_fetch_case(self):
        status, body = self.request("POST", "/api/cases/import",
                                    {"filename": "p.eml", "eml": PHISH.decode()})
        self.assertEqual(status, 201)
        case = json.loads(body)["case"]
        status, body = self.request("GET", f"/api/cases/{case['id']}")
        self.assertEqual(json.loads(body)["verdict"], "High confidence phishing")

    def test_analyse_malformed_is_422(self):
        status, _ = self.request("POST", "/api/analyse", {"eml": "junk"})
        self.assertEqual(status, 422)

    def test_status_transition_and_invalid(self):
        _, body = self.request("POST", "/api/cases/import",
                               {"filename": "l.eml", "eml": make_email().decode()})
        case_id = json.loads(body)["case"]["id"]
        status, _ = self.request("POST", f"/api/cases/{case_id}/status",
                                 {"status": "closed"})
        self.assertEqual(status, 400)
        status, body = self.request("POST", f"/api/cases/{case_id}/status",
                                    {"status": "triaging", "actor": "aryan"})
        self.assertEqual(json.loads(body)["status"], "triaging")

    def test_assign_and_notes(self):
        _, body = self.request("POST", "/api/cases/import",
                               {"filename": "l.eml", "eml": make_email().decode()})
        case_id = json.loads(body)["case"]["id"]
        status, body = self.request("POST", f"/api/cases/{case_id}/assign",
                                    {"assignee": "aryan"})
        self.assertEqual(json.loads(body)["assignee"], "aryan")
        status, body = self.request("POST", f"/api/cases/{case_id}/notes",
                                    {"author": "aryan", "body": "looks benign"})
        self.assertEqual(status, 201)
        self.assertEqual(len(json.loads(body)["notes"]), 1)

    def test_lists_crud(self):
        status, body = self.request("POST", "/api/lists",
                                    {"kind": "block", "value": "evil.example.net"})
        self.assertEqual(status, 201)
        entry_id = json.loads(body)["id"]
        _, body = self.request("GET", "/api/lists?kind=block")
        self.assertTrue(any(e["id"] == entry_id for e in json.loads(body)["entries"]))
        status, _ = self.request("DELETE", f"/api/lists/{entry_id}")
        self.assertEqual(status, 200)
        status, _ = self.request("DELETE", f"/api/lists/{entry_id}")
        self.assertEqual(status, 404)

    def test_stats_and_quarantine_and_audit(self):
        self.request("POST", "/api/cases/import", {"filename": "bad.eml", "eml": "junk"})
        status, body = self.request("GET", "/api/stats")
        self.assertIn("verdict_counts", json.loads(body))
        status, body = self.request("GET", "/api/quarantine")
        self.assertGreaterEqual(len(json.loads(body)["quarantine"]), 1)
        status, body = self.request("GET", "/api/audit")
        self.assertGreaterEqual(len(json.loads(body)["audit"]), 1)

    def test_report_formats(self):
        _, body = self.request("POST", "/api/cases/import",
                               {"filename": "p.eml", "eml": PHISH.decode()})
        case_id = json.loads(body)["case"]["id"]
        status, body = self.request("GET", f"/api/cases/{case_id}/report?format=html")
        self.assertIn("Phishing case", body)
        self.assertIn("[.]", body)
        status, body = self.request("GET", f"/api/cases/{case_id}/report")
        self.assertEqual(json.loads(body)["case"]["id"], case_id)

    def test_unknown_route_404(self):
        status, _ = self.request("GET", "/api/nope")
        self.assertEqual(status, 404)

    def test_missing_case_404(self):
        status, _ = self.request("GET", "/api/cases/424242")
        self.assertEqual(status, 404)


class CliTests(unittest.TestCase):
    def test_cli_analyse_sample(self):
        path = os.path.join(SAMPLES, "02-paypal-credential-phish.eml")
        self.assertEqual(cli_main(["analyse", path]), 0)

    def test_cli_import_list_stats_flow(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "cases.db")
            self.assertEqual(cli_main(["--db", db, "import", SAMPLES]), 0)
            self.assertEqual(cli_main(["--db", db, "list", "--min-score", "45"]), 0)
            self.assertEqual(cli_main(["--db", db, "stats"]), 0)
            self.assertEqual(cli_main(["--db", db, "status", "1", "triaging"]), 0)

    def test_cli_invalid_transition_returns_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "cases.db")
            cli_main(["--db", db, "import",
                      os.path.join(SAMPLES, "01-legitimate-newsletter.eml")])
            self.assertEqual(cli_main(["--db", db, "status", "1", "closed"]), 2)

    def test_cli_missing_file_returns_2(self):
        self.assertEqual(cli_main(["analyse", "/nonexistent/nope.eml"]), 2)


if __name__ == "__main__":
    unittest.main()
