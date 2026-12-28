import http.client
import json
import re
import tempfile
import threading
import unittest
from pathlib import Path

from storage import Store
from webapp import AppServer, FRONTEND


class ReactApiTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.store = Store(Path(self.directory.name) / "react-api.sqlite3")
        frontend = FRONTEND if (FRONTEND / "index.html").is_file() else None
        self.server = AppServer(("127.0.0.1", 0), self.store, frontend_dir=frontend)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})
        self.thread.start()
        self.addCleanup(self.stop_server)
        status, data, _ = self.request("GET", "/api/state")
        self.assertEqual(status, 200)
        self.token = json.loads(data)["csrf"]

    def stop_server(self):
        self.server.shutdown()
        self.thread.join(timeout=2)
        self.server.server_close()

    def request(self, method, path, data=None, token=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=2)
        try:
            request_headers = dict(headers or {})
            body = json.dumps(data, ensure_ascii=False).encode("utf-8") if data is not None else None
            if body is not None:
                request_headers["Content-Type"] = "application/json"
            if token is not None:
                request_headers["X-CSRF-Token"] = token
            connection.request(method, path, body, request_headers)
            response = connection.getresponse()
            return response.status, response.read().decode("utf-8"), dict(response.getheaders())
        finally:
            connection.close()

    def event(self, **changes):
        return {
            "timestamp": "2026-12-27T10:00:00-03:00",
            "service": "api",
            "alert": "Timeout",
            "severity": "warning",
            "host": "api-01",
            **changes,
        }

    def test_json_crud_and_derived_dashboard(self):
        status, body, _ = self.request("POST", "/api/alerts", self.event(), self.token)
        self.assertEqual(status, 201)
        identifier = json.loads(body)["id"]
        path = f"/api/alerts/{identifier}"
        status, body, _ = self.request("GET", path)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["alert"]["timestamp"], "2026-12-27T13:00:00Z")

        status, _, _ = self.request("PUT", path, self.event(severity="critical", host="api-02"), self.token)
        self.assertEqual(status, 200)
        status, body, _ = self.request("GET", "/api/state")
        state = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(state["summary"]["severity_groups"]["critical"], 1)
        self.assertEqual(state["alerts"][0]["host"], "api-02")
        status, _, _ = self.request("DELETE", path, {"confirm": False}, self.token)
        self.assertEqual(status, 422)
        self.assertEqual(len(self.store.all()), 1)
        status, _, _ = self.request("DELETE", path, {"confirm": True}, self.token)
        self.assertEqual(status, 200)
        status, _, _ = self.request("GET", path)
        self.assertEqual(status, 404)
        self.assertEqual(self.store.all(), [])

    def test_mutations_require_csrf_and_origin(self):
        status, _, _ = self.request("POST", "/api/alerts", self.event())
        self.assertEqual(status, 403)
        status, _, _ = self.request(
            "POST", "/api/alerts", self.event(), self.token, {"Origin": "https://outside.example"}
        )
        self.assertEqual(status, 403)
        status, _, _ = self.request("GET", "/api/state", headers={"Host": "outside.example"})
        self.assertEqual(status, 403)
        self.assertEqual(self.store.all(), [])

    def test_invalid_payload_does_not_create_record(self):
        for data in (["bad"], self.event(severity="unknown"), self.event(host=123)):
            with self.subTest(data=data):
                status, _, _ = self.request("POST", "/api/alerts", data, self.token)
                self.assertIn(status, (400, 422))
        self.assertEqual(self.store.all(), [])

    def test_import_and_sample_are_transactional(self):
        sample = (Path(__file__).parent / "exemplo_alertas.csv").read_text(encoding="utf-8")
        status, _, _ = self.request("POST", "/api/import", {"csv": sample + "invalid,row"}, self.token)
        self.assertEqual(status, 422)
        self.assertEqual(self.store.all(), [])
        status, body, _ = self.request("POST", "/api/sample", {}, self.token)
        self.assertEqual(status, 201)
        self.assertEqual(json.loads(body)["imported"], 7)
        status, _, _ = self.request("POST", "/api/sample", {}, self.token)
        self.assertEqual(status, 409)
        self.assertEqual(len(self.store.all()), 7)
        status, body, _ = self.request("GET", "/api/state")
        self.assertEqual(json.loads(body)["summary"]["incident_groups"], 3)
        status, body, _ = self.request("POST", "/api/import", {"csv": sample}, self.token)
        self.assertEqual(status, 201)
        self.assertEqual(json.loads(body)["imported"], 7)
        self.assertEqual(len(self.store.all()), 14)

    def test_report_from_react_data(self):
        status, _, _ = self.request("POST", "/api/alerts", self.event(service="<script>"), self.token)
        self.assertEqual(status, 201)
        status, html, _ = self.request("GET", "/report")
        self.assertEqual(status, 200)
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("<script>", html)

    def test_react_build_served_with_restrictive_csp(self):
        if self.server.frontend_dir is None:
            self.skipTest("execute npm run build in frontend before this test")
        status, index, headers = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn('id="root"', index)
        self.assertIn("script-src 'self'", headers["Content-Security-Policy"])
        self.assertIn("connect-src 'self'", headers["Content-Security-Policy"])
        assets = re.findall(r'(?:src|href)="(/assets/[^"]+)"', index)
        self.assertEqual(len(assets), 2)
        for asset in assets:
            status, body, headers = self.request("GET", asset)
            self.assertEqual(status, 200)
            self.assertTrue(body)
            self.assertIn(headers["Content-Type"].split(";")[0], ("text/javascript", "text/css"))
        status, _, _ = self.request("GET", "/assets/../../webapp.py")
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()
