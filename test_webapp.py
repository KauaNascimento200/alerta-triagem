import http.client
import re
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import urlencode

from storage import Store
from webapp import AppServer

ROOT = Path(__file__).resolve().parent


class WebTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.database = Path(self.directory.name) / "test.sqlite3"
        self.store = Store(self.database)
        self.server = AppServer(("127.0.0.1", 0), self.store)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})
        self.thread.start()
        self.addCleanup(self.stop_server)
        status, page, headers = self.request("GET", "/new")
        self.assertEqual(status, 200)
        self.csrf = re.search(r'name="csrf" value="([^"]+)"', page)[1]

    def stop_server(self):
        self.server.shutdown()
        self.thread.join(timeout=2)
        self.server.server_close()

    def request(self, method, path, fields=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=2)
        try:
            headers = dict(headers or {})
            body = urlencode(fields) if fields is not None else None
            if body is not None:
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            conn.request(method, path, body, headers)
            response = conn.getresponse()
            return response.status, response.read().decode("utf-8"), dict(response.getheaders())
        finally:
            conn.close()

    def fields(self, **overrides):
        return {
            "csrf": self.csrf,
            "timestamp": "2026-12-27T10:00:00-03:00",
            "service": "api",
            "alert": "Timeout",
            "severity": "error",
            "host": "api-01",
            **overrides,
        }

    def test_crud_routes_and_persistence(self):
        status, _, headers = self.request("POST", "/alerts", self.fields())
        self.assertEqual(status, 303)
        path = headers["Location"]
        status, detail, _ = self.request("GET", path)
        self.assertEqual(status, 200)
        self.assertIn("2026-12-27T13:00:00Z", detail)
        self.assertIn("Timeout", detail)

        status, edit, _ = self.request("GET", path + "/edit")
        self.assertEqual(status, 200)
        self.assertIn('value="api-01"', edit)
        status, _, _ = self.request("POST", path, self.fields(severity="critical", host="api-02"))
        self.assertEqual(status, 303)

        reopened = Store(self.database)
        rows = reopened.all()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["severity"], "critical")
        self.assertEqual(rows[0]["host"], "api-02")
        status, listing, _ = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("api-02", listing)
        self.assertIn("Crítico", listing)

        status, confirmation, _ = self.request("GET", path + "/delete")
        self.assertEqual(status, 200)
        self.assertIn("Confirmo a exclusão", confirmation)
        self.assertEqual(len(self.store.all()), 1)
        status, _, _ = self.request("POST", path + "/delete", {"csrf": self.csrf})
        self.assertEqual(status, 422)
        status, _, _ = self.request("POST", path + "/delete", {"csrf": self.csrf, "confirm": "yes"})
        self.assertEqual(status, 303)
        self.assertEqual(self.store.all(), [])
        status, _, _ = self.request("GET", path)
        self.assertEqual(status, 404)

        status, _, headers = self.request("POST", "/alerts", self.fields())
        self.assertEqual(status, 303)
        self.assertNotEqual(headers["Location"], path)

    def test_validation_and_safe_html(self):
        status, response, _ = self.request("POST", "/alerts", self.fields(timestamp="not-a-date"))
        self.assertEqual(status, 422)
        self.assertIn("alert", response)
        self.assertEqual(self.store.all(), [])
        status, _, _ = self.request("POST", "/alerts", self.fields(host="x" * 201))
        self.assertEqual(status, 422)
        status, _, headers = self.request("POST", "/alerts", self.fields(service='<script>alert("x")</script>'))
        self.assertEqual(status, 303)
        status, response, headers = self.request("GET", headers["Location"])
        self.assertEqual(status, 200)
        self.assertIn("&lt;script&gt;", response)
        self.assertNotIn("<script>", response)
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])

    def test_csrf_origin_and_host_restriction(self):
        status, _, _ = self.request("POST", "/alerts", self.fields(csrf=""))
        self.assertEqual(status, 403)
        status, _, _ = self.request("POST", "/alerts", self.fields(), {"Origin": "https://other.example"})
        self.assertEqual(status, 403)
        status, _, _ = self.request("GET", "/", headers={"Host": "other.example"})
        self.assertEqual(status, 403)
        self.assertEqual(self.store.all(), [])

    def test_import_atomic_and_report(self):
        sample = (ROOT / "exemplo_alertas.csv").read_text(encoding="utf-8")
        status, _, _ = self.request("POST", "/import", {"csrf": self.csrf, "csv": sample + "bad,data\n"})
        self.assertEqual(status, 422)
        self.assertEqual(self.store.all(), [])
        status, _, _ = self.request("POST", "/import", {"csrf": self.csrf, "csv": sample})
        self.assertEqual(status, 303)
        self.assertEqual(len(self.store.all()), 7)
        status, report, _ = self.request("GET", "/report")
        self.assertEqual(status, 200)
        self.assertIn("Linha do tempo", report)
        self.assertIn("api-03", report)
        self.assertNotIn("<script", report)

    def test_sample_load_only_when_empty(self):
        status, _, _ = self.request("POST", "/sample", {"csrf": self.csrf})
        self.assertEqual(status, 303)
        self.assertEqual(len(self.store.all()), 7)
        status, _, _ = self.request("POST", "/sample", {"csrf": self.csrf})
        self.assertEqual(status, 409)
        self.assertEqual(len(self.store.all()), 7)

    def test_sql_fields_are_not_executable(self):
        service = "x'); DROP TABLE alerts;--"
        status, _, _ = self.request("POST", "/alerts", self.fields(service=service))
        self.assertEqual(status, 303)
        self.assertEqual(self.store.all()[0]["service"], service)
        self.assertEqual(len(self.store.all()), 1)


if __name__ == "__main__":
    unittest.main()
