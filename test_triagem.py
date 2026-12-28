import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from triagem import Alert, build_summary, format_html, group_alerts, load_alerts, parse_timestamp


ROOT = Path(__file__).resolve().parent


def event(timestamp, service="api", alert="Timeout", severity="warning", host="h1"):
    return Alert(parse_timestamp(timestamp), service, alert, severity, host)


class GroupingTests(unittest.TestCase):
    def test_rolling_window_including_boundary(self):
        events = [
            event("2026-12-27T12:20:00Z"),
            event("2026-12-27T12:00:00Z"),
            event("2026-12-27T12:10:00Z"),
            event("2026-12-27T12:30:01Z"),
        ]
        incidents = group_alerts(events, 10)
        self.assertEqual([item.count for item in incidents], [3, 1])
        self.assertEqual(incidents[0].to_dict()["duration_seconds"], 1200)

    def test_services_and_alert_names_remain_separate(self):
        events = [
            event("2026-12-27T12:00:00Z"),
            event("2026-12-27T12:01:00Z", service="payment"),
            event("2026-12-27T12:02:00Z", alert="DiskFull"),
            event("2026-12-27T12:03:00Z"),
        ]
        incidents = group_alerts(events, 10)
        self.assertEqual([item.count for item in incidents], [2, 1, 1])

    def test_highest_severity_unique_hosts_and_timezone(self):
        events = [
            event("2026-12-27T09:00:00-03:00", severity="warning", host="h2"),
            event("2026-12-27T12:01:00Z", severity="critical", host="h1"),
            event("2026-12-27T12:02:00+00:00", severity="info", host="h1"),
        ]
        item = group_alerts(events, 10)[0].to_dict()
        self.assertEqual(item["highest_severity"], "critical")
        self.assertEqual(item["hosts"], ["h1", "h2"])
        self.assertEqual(item["first_seen"], "2026-12-27T12:00:00Z")
        self.assertEqual(item["last_seen"], "2026-12-27T12:02:00Z")
        self.assertEqual(item["records"], 3)

    def test_empty_summary(self):
        summary = build_summary([], 10)
        self.assertEqual(summary["alert_records"], 0)
        self.assertEqual(summary["incident_groups"], 0)
        self.assertEqual(summary["affected_hosts"], 0)
        self.assertEqual(summary["affected_services"], 0)
        self.assertEqual(summary["incidents"], [])
        self.assertIn("Nenhum grupo corresponde aos filtros", format_html(summary))

    def test_rollups_and_filter_preserve_context(self):
        events = [
            event("2026-12-27T12:00:00Z", severity="warning", host="h1"),
            event("2026-12-27T12:01:00Z", severity="critical", host="h2"),
            event("2026-12-27T12:02:00Z", severity="error", host="h1", service="payment"),
            event("2026-12-27T12:30:00Z", severity="info", host="h1"),
        ]
        complete = build_summary(events, 10)
        self.assertEqual(complete["affected_hosts"], 2)
        self.assertEqual(complete["affected_services"], 2)
        self.assertEqual(complete["severity_groups"], {"info": 1, "warning": 0, "error": 1, "critical": 1})
        self.assertEqual(complete["host_impact"], [{"host": "h1", "groups": 3}, {"host": "h2", "groups": 1}])
        report = build_summary(events, 10, service="api", min_severity="critical")
        self.assertEqual(report["alert_records"], 4)
        self.assertEqual(report["total_incident_groups"], 3)
        self.assertEqual(report["incident_groups"], 1)
        self.assertEqual(report["included_records"], 2)
        self.assertEqual(report["incidents"][0]["hosts"], ["h1", "h2"])
        self.assertEqual(report["services"], [{"service": "api", "groups": 1, "records": 2}])

    def test_html_escapes_source_data_and_filters(self):
        name = '<img src=x onerror="alert(1)">'
        events = [event("2026-12-27T12:00:00Z", service=name, alert="<script>", host="x&y")]
        report = format_html(build_summary(events, 10, service=name))
        self.assertNotIn("<img src=x", report)
        self.assertNotIn("<script>", report)
        self.assertIn("&lt;script&gt;", report)
        self.assertIn("x&amp;y", report)
        self.assertIn("Content-Security-Policy", report)


    def test_invalid_grouping_window(self):
        with self.assertRaises(ValueError):
            group_alerts([], 0)


class CsvTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "alerts.csv"

    def write_csv(self, rows):
        with self.path.open("w", encoding="utf-8", newline="") as stream:
            csv.writer(stream).writerows(rows)

    def test_valid_bom_csv_with_extra_column(self):
        self.path.write_text(
            "\ufefftimestamp,service,alert,severity,host,details\n"
            '2026-12-27T12:00:00Z,api,"Network, latency", WARNING ,h1,ignored\n',
            encoding="utf-8",
        )
        alerts = load_alerts(self.path)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].alert, "Network, latency")
        self.assertEqual(alerts[0].severity, "warning")

    def test_missing_columns(self):
        self.write_csv([["timestamp", "service"]])
        with self.assertRaisesRegex(ValueError, "missing CSV columns"):
            load_alerts(self.path)

    def test_duplicate_header(self):
        self.write_csv([["timestamp", "service", "alert", "severity", "host", "host"]])
        with self.assertRaisesRegex(ValueError, "duplicate column"):
            load_alerts(self.path)

    def test_invalid_values_and_rows(self):
        header = ["timestamp", "service", "alert", "severity", "host"]
        cases = (
            ["2026-12-27T12:00:00", "api", "Timeout", "warning", "h1"],
            ["bad-date", "api", "Timeout", "warning", "h1"],
            ["2026-12-27T12:00:00Z", "api", "Timeout", "emergency", "h1"],
            ["2026-12-27T12:00:00Z", "", "Timeout", "warning", "h1"],
            ["2026-12-27T12:00:00Z", "api", "Timeout", "warning"],
            ["2026-12-27T12:00:00Z", "api", "Timeout", "warning", "h1", "extra"],
        )
        for row in cases:
            with self.subTest(row=row):
                self.write_csv([header, row])
                with self.assertRaisesRegex(ValueError, "CSV line 2"):
                    load_alerts(self.path)

    def test_header_only_csv_is_valid(self):
        self.write_csv([["timestamp", "service", "alert", "severity", "host"]])
        self.assertEqual(load_alerts(self.path), [])


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(ROOT / "triagem.py"), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_json_example(self):
        result = self.run_cli(str(ROOT / "exemplo_alertas.csv"), "--format", "json")
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)
        self.assertEqual(summary["alert_records"], 7)
        self.assertEqual(summary["incident_groups"], 3)
        self.assertEqual([item["records"] for item in summary["incidents"]], [4, 2, 1])
        self.assertEqual(summary["affected_hosts"], 5)
        self.assertEqual(summary["affected_services"], 2)

    def test_text_example(self):
        result = self.run_cli(str(ROOT / "exemplo_alertas.csv"), "--format", "text")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Incident groups: 3", result.stdout)
        self.assertIn("[CRITICAL] api-pedidos / DatabaseUnreachable", result.stdout)

    def test_html_output_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.html"
            arguments = (str(ROOT / "exemplo_alertas.csv"), "--format", "html",
                         "--min-severity", "critical", "--output", str(output))
            first = self.run_cli(*arguments)
            self.assertEqual(first.returncode, 0, first.stderr)
            document = output.read_text(encoding="utf-8")
            self.assertIn("<!doctype html>", document)
            self.assertIn("Linha do tempo", document)
            self.assertIn("api-03", document)
            self.assertNotIn("pay-01", document)
            duplicate = self.run_cli(*arguments)
            self.assertEqual(duplicate.returncode, 1)
            self.assertEqual(output.read_text(encoding="utf-8"), document)

    def test_missing_file_and_invalid_window(self):
        missing = self.run_cli(str(ROOT / "inexistente.csv"))
        self.assertEqual(missing.returncode, 1)
        self.assertIn("Error:", missing.stderr)
        invalid = self.run_cli(
            str(ROOT / "exemplo_alertas.csv"), "--window-minutes", "0"
        )
        self.assertEqual(invalid.returncode, 2)
        self.assertIn("positive integer", invalid.stderr)


if __name__ == "__main__":
    unittest.main()
