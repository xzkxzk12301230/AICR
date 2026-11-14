"""Offline checks for conservative PHP asset audit decisions and input bounds."""

from pathlib import Path
from argparse import Namespace
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import csv
import io
import json
import ssl
import tempfile
import threading
import unittest
from unittest.mock import MagicMock, patch

import php_cve_2026_audit as audit


class VersionStatusTests(unittest.TestCase):
    def test_each_supported_branch_fix_boundary(self):
        for before, fixed, later in (
            ("8.2.34", "8.2.35", "8.2.100"),
            ("8.3.35", "8.3.36", "8.3.100"),
            ("8.4.26", "8.4.27", "8.4.100"),
            ("8.5.11", "8.5.12", "8.5.100"),
        ):
            with self.subTest(version=before):
                self.assertEqual(audit.version_status(before), "SUSPECTED_AFFECTED")
            for version in (fixed, later):
                with self.subTest(version=version):
                    self.assertEqual(audit.version_status(version), "REPORTED_FIXED_VERSION")

    def test_old_branches_remain_suspect(self):
        for version in ("5.6.40", "7.4.33", "8.0.30", "8.1.33"):
            with self.subTest(version=version):
                self.assertEqual(audit.version_status(version), "SUSPECTED_AFFECTED")

    def test_unmapped_and_nonstable_versions_are_unknown(self):
        for version in (
            "", "8.3", "8.3.36.1", "8.3.36RC1", "8.3.36-dev",
            "8.3.36-1ubuntu1", "8.3.36+vendor", "8.3.36custom",
            "4.4.9", "6.0.0", "8.6.0", "9.0.0", "PHP/8.3.36",
        ):
            with self.subTest(version=version):
                self.assertEqual(audit.version_status(version), "UNKNOWN_VERSION_RANGE")


class HeaderAnalysisTests(unittest.TestCase):
    def test_header_names_are_case_insensitive(self):
        result = audit.analyze_headers([("x-PoWeReD-bY", "PHP/8.3.35")])
        self.assertEqual(result["assessment"], "SUSPECTED_AFFECTED")
        self.assertIn("8.3.35", result["php_versions"])
        self.assertTrue(result["php_evidence"])
        self.assertTrue(result["reason"])

    def test_server_header_can_report_php_in_composite_banner(self):
        result = audit.analyze_headers([
            ("Server", "Apache/2.4.62 (Unix) PHP/8.2.35 OpenSSL/3.3.2")
        ])
        self.assertEqual(result["assessment"], "REPORTED_FIXED_VERSION")
        self.assertEqual(result["php_versions"], ["8.2.35"])

    def test_an_affected_banner_wins_over_a_fixed_banner(self):
        result = audit.analyze_headers([
            ("Server", "PHP/8.3.36"),
            ("X-Powered-By", "PHP/8.2.34"),
        ])
        self.assertEqual(result["assessment"], "SUSPECTED_AFFECTED")

    def test_unknown_suffixed_version_prevents_fixed_conclusion(self):
        result = audit.analyze_headers([
            ("Server", "PHP/8.3.36"),
            ("X-Powered-By", "PHP/8.3.36-1ubuntu1"),
        ])
        self.assertEqual(result["assessment"], "UNKNOWN_VERSION_RANGE")
        self.assertIn("8.3.36-1ubuntu1", result["php_versions"])

    def test_php_without_patch_version_is_unknown(self):
        for value in ("PHP", "PHP/8.3"):
            with self.subTest(value=value):
                result = audit.analyze_headers([("X-Powered-By", value)])
                self.assertEqual(result["assessment"], "UNKNOWN_PHP_VERSION")

    def test_unrelated_headers_do_not_supply_php_version_evidence(self):
        result = audit.analyze_headers([
            ("Server", "nginx"),
            ("Location", "https://example.invalid/PHP/8.3.35"),
            ("X-AspNet-Version", "PHP/8.3.35"),
            ("X-Debug", "PHP/8.3.35"),
        ])
        self.assertEqual(result["assessment"], "UNKNOWN_NO_PHP_EVIDENCE")
        self.assertEqual(result["php_versions"], [])

    def test_php_session_cookie_is_weak_evidence_and_value_is_not_saved(self):
        secret = "session-secret-must-never-appear-in-report"
        result = audit.analyze_headers([
            ("Set-Cookie", f"PHPSESSID={secret}; Path=/; HttpOnly")
        ])
        self.assertEqual(result["assessment"], "UNKNOWN_PHP_VERSION")
        self.assertEqual(result["php_versions"], [])
        self.assertTrue(result["php_evidence"])
        self.assertNotIn(secret, str(result))

    def test_php_session_cookie_text_in_a_value_is_not_php_evidence(self):
        result = audit.analyze_headers([
            ("Set-Cookie", "tracking=PHPSESSID; Path=/"),
            ("Set-Cookie", "OTHERPHPSESSID=12345; Path=/"),
        ])
        self.assertEqual(result["assessment"], "UNKNOWN_NO_PHP_EVIDENCE")
        self.assertEqual(result["php_versions"], [])

    def test_no_banner_does_not_mean_unaffected(self):
        result = audit.analyze_headers([])
        self.assertEqual(result["assessment"], "UNKNOWN_NO_PHP_EVIDENCE")


class InputTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def write_input(self, contents, name="input.txt", encoding="utf-8"):
        path = self.root / name
        path.write_text(contents, encoding=encoding)
        return path

    def test_targets_accept_bom_comments_and_deduplicate(self):
        path = self.write_input(
            "# Inventory\n192.0.2.1\n192.0.2.0/30 # lab\n192.0.2.2\n",
            encoding="utf-8-sig",
        )
        self.assertEqual(audit.load_targets(path, max_hosts=2), ["192.0.2.1", "192.0.2.2"])

    def test_point_to_point_and_single_host_networks_are_preserved(self):
        path = self.write_input("192.0.2.0/31\n192.0.2.9/32\n2001:db8::/127\n2001:db8::9/128\n")
        self.assertEqual(audit.load_targets(path, max_hosts=6), [
            "192.0.2.0", "192.0.2.1", "192.0.2.9", "2001:db8::", "2001:db8::1", "2001:db8::9",
        ])

    def test_ipv6_hosts_follow_ipaddress_hosts_semantics(self):
        path = self.write_input("2001:db8::/126\n")
        self.assertEqual(audit.load_targets(path, max_hosts=3), [
            "2001:db8::1", "2001:db8::2", "2001:db8::3",
        ])

    def test_targets_reject_host_bits_hostnames_urls_and_bad_ips(self):
        for value in ("192.0.2.1/24", "example.invalid", "https://192.0.2.1", "999.1.1.1"):
            with self.subTest(value=value):
                path = self.write_input(value)
                with self.assertRaises(ValueError):
                    audit.load_targets(path, max_hosts=512)

    def test_target_limit_applies_before_unbounded_expansion(self):
        path = self.write_input("2001:db8::/32\n")
        with self.assertRaises(ValueError):
            audit.load_targets(path, max_hosts=16)

    def test_target_limit_applies_to_combined_inventory(self):
        path = self.write_input("192.0.2.1\n192.0.2.2\n192.0.2.3\n")
        with self.assertRaises(ValueError):
            audit.load_targets(path, max_hosts=2)

    def test_ports_expand_deduplicate_and_sort(self):
        self.assertEqual(audit.parse_ports("443,80,8000-8002,443"), [80, 443, 8000, 8001, 8002])
        self.assertEqual(audit.parse_ports("1,65535"), [1, 65535])

    def test_ports_reject_ambiguous_or_invalid_input(self):
        for value in ("", "80,", "80,,443", "abc", "0", "65536", "-1", "90-80", "1-2-3"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    audit.parse_ports(value)

    def test_absent_vhost_file_is_allowed(self):
        self.assertEqual(audit.load_vhosts(None, ["192.0.2.1"]), {})

    def test_vhosts_require_explicit_column_header(self):
        path = self.write_input("192.0.2.1,example.com\n", name="vhosts.csv")
        with self.assertRaises(ValueError):
            audit.load_vhosts(path, ["192.0.2.1"])

    def test_vhosts_support_idna_normalization_and_multiple_names(self):
        path = self.write_input(
            "ip,hostname\n192.0.2.1,Example.COM\n192.0.2.1,example.com\n192.0.2.1,例子.测试\n",
            name="vhosts.csv",
        )
        self.assertEqual(audit.load_vhosts(path, ["192.0.2.1"]), {
            "192.0.2.1": ["example.com", "xn--fsqu00a.xn--0zwm56d"],
        })

    def test_vhost_mapping_cannot_add_an_out_of_scope_ip(self):
        path = self.write_input("ip,hostname\n192.0.2.2,example.com\n", name="vhosts.csv")
        with self.assertRaises(ValueError):
            audit.load_vhosts(path, ["192.0.2.1"])

    def test_vhosts_reject_urls_ports_wildcards_and_header_injection(self):
        for name in ("https://example.com", "example.com:443", "*.example.com", "example.com/path", "bad\tname"):
            with self.subTest(name=name):
                path = self.write_input(f"ip,hostname\n192.0.2.1,{name}\n", name="vhosts.csv")
                with self.assertRaises(ValueError):
                    audit.load_vhosts(path, ["192.0.2.1"])


@contextmanager
def local_http_service():
    """Serve only loopback; never resolve or contact the redirect target."""
    requests = []
    release_body = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_HEAD(self):
            self.reply()

        def do_GET(self):
            self.reply()

        def reply(self):
            requests.append((self.command, self.path, self.headers.get("Host")))
            self.send_response(302 if self.path == "/redirect" else 200)
            self.send_header("X-Powered-By", "PHP/8.3.36")
            self.send_header("Set-Cookie", "PHPSESSID=secret-cookie-value; Path=/; HttpOnly")
            if self.path == "/redirect":
                self.send_header("Location", "https://outside.example.invalid/should-not-be-visited")
            self.send_header("Content-Length", "1000000")
            self.end_headers()
            self.wfile.flush()
            if self.command == "GET":
                # A client reading the body cannot finish until this is released.
                release_body.wait(2)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    worker.start()
    try:
        yield server.server_address[1], requests, release_body
    finally:
        release_body.set()
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


class NetworkBehaviorTests(unittest.TestCase):
    def make_args(self, method="HEAD"):
        return Namespace(timeout=0.6, insecure=False, method=method, path=["/"])

    def test_redirect_is_recorded_without_following_or_resolving_it(self):
        with local_http_service() as (port, requests, _event):
            with patch.object(audit.socket, "getaddrinfo", side_effect=AssertionError("DNS must not be used")):
                row = audit.probe_http(
                    "127.0.0.1", port, "app.example.invalid", "http", "/redirect",
                    self.make_args(), MagicMock(), ssl.create_default_context(),
                )
            self.assertEqual(requests, [("HEAD", "/redirect", f"app.example.invalid:{port}")])
        self.assertEqual(row["http_status"], 302)
        self.assertEqual(row["redirect_hostname"], "outside.example.invalid")
        self.assertEqual(row["assessment"], "REPORTED_FIXED_VERSION")
        self.assertEqual(row["ip"], "127.0.0.1")

    def test_get_returns_from_headers_without_waiting_for_body_or_saving_cookies(self):
        with local_http_service() as (port, requests, release_body):
            row = audit.probe_http(
                "127.0.0.1", port, "127.0.0.1", "http", "/",
                self.make_args("GET"), MagicMock(), ssl.create_default_context(),
            )
            self.assertFalse(release_body.is_set())
            self.assertEqual(requests, [("GET", "/", f"127.0.0.1:{port}")])
        self.assertEqual(row["http_status"], 200)
        self.assertEqual(row["error"], "")
        self.assertEqual(row["assessment"], "REPORTED_FIXED_VERSION")
        self.assertNotIn("secret-cookie-value", json.dumps(row))
        with tempfile.TemporaryDirectory() as directory:
            report_paths = audit.write_reports(Path(directory) / "audit", {"results": [row]})
            for path in report_paths:
                self.assertNotIn("secret-cookie-value", path.read_text(encoding="utf-8-sig"))

    def test_scan_port_covers_ip_and_supplied_virtual_host_for_both_protocols(self):
        with local_http_service() as (port, requests, _event):
            rows = audit.scan_port(
                "127.0.0.1", port, self.make_args(), {"127.0.0.1": ["app.example.invalid"]},
                MagicMock(), ssl.create_default_context(),
            )
            self.assertEqual(len(requests), 2)
            self.assertEqual({entry[2] for entry in requests}, {f"127.0.0.1:{port}", f"app.example.invalid:{port}"})
        self.assertEqual(len(rows), 4)
        self.assertEqual({(row["hostname"], row["scheme"]) for row in rows}, {
            ("127.0.0.1", "http"), ("127.0.0.1", "https"),
            ("app.example.invalid", "http"), ("app.example.invalid", "https"),
        })
        self.assertTrue(all(row["assessment"] == "REPORTED_FIXED_VERSION" for row in rows if row["scheme"] == "http"))
        self.assertTrue(all(row["assessment"] == "UNKNOWN_PROTOCOL" for row in rows if row["scheme"] == "https"))

    def test_tls_uses_supplied_sni_while_connection_remains_pinned_to_ip(self):
        plain_socket = MagicMock()
        tls_socket = MagicMock()
        tls_socket.recv.return_value = b"HTTP/1.1 200 OK\r\nX-Powered-By: PHP/8.3.36\r\n\r\n"
        context = MagicMock()
        context.wrap_socket.return_value = tls_socket
        with patch.object(audit, "connect_ip", return_value=plain_socket) as connect:
            with patch.object(audit.socket, "getaddrinfo", side_effect=AssertionError("DNS must not be used")):
                row = audit.probe_http(
                    "192.0.2.1", 443, "app.example.invalid", "https", "/",
                    self.make_args(), MagicMock(), context,
                )
        connect.assert_called_once_with("192.0.2.1", 443, 0.6)
        context.wrap_socket.assert_called_once_with(plain_socket, server_hostname="app.example.invalid")
        self.assertIn(b"\r\nHost: app.example.invalid\r\n", tls_socket.sendall.call_args.args[0])
        self.assertTrue(row["tls_verified"])
        self.assertEqual(row["assessment"], "REPORTED_FIXED_VERSION")
        tls_socket.close.assert_called_once()

    def test_certificate_failure_remains_unknown(self):
        plain_socket = MagicMock()
        context = MagicMock()
        context.wrap_socket.side_effect = ssl.SSLCertVerificationError("certificate not trusted")
        with patch.object(audit, "connect_ip", return_value=plain_socket):
            row = audit.probe_http(
                "192.0.2.1", 443, "app.example.invalid", "https", "/",
                self.make_args(), MagicMock(), context,
            )
        self.assertEqual(row["assessment"], "UNKNOWN_PROTOCOL")
        self.assertEqual(row["error"], "SSLCertVerificationError")
        self.assertIsNone(row["http_status"])
        self.assertIsNone(row["tls_verified"])
        plain_socket.close.assert_called_once()


class ReportTests(unittest.TestCase):
    def test_main_writes_complete_but_not_safe_reports_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as directory, local_http_service() as (port, requests, _event):
            root = Path(directory)
            targets = root / "ips.txt"
            targets.write_text("127.0.0.1\n", encoding="utf-8")
            prefix = root / "report"
            argv = [
                "--targets", str(targets), "--output", str(prefix), "--ports", str(port),
                "--workers", "1", "--rate", "1000", "--timeout", "0.6",
            ]
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(audit.main(argv), 0)
            json_path = prefix.with_suffix(".json")
            csv_path = prefix.with_suffix(".csv")
            original_json = json_path.read_text(encoding="utf-8")
            report = json.loads(original_json)
            self.assertTrue(report["scan_complete"])
            self.assertFalse(report["absence_confirmed"])
            self.assertFalse(report["assets"][0]["absence_confirmed"])
            self.assertEqual(report["scope"]["targets"], ["127.0.0.1"])
            self.assertEqual(report["scope"]["ports"], [port])
            self.assertFalse(report["scope"]["redirects_followed"])
            self.assertEqual(report["completed_port_tasks"], 1)
            self.assertEqual(report["planned_port_tasks"], 1)
            self.assertTrue(report["results"])
            for row in report["results"]:
                for cve in audit.CVES:
                    self.assertEqual(row[cve], row["assessment"])
            with csv_path.open(encoding="utf-8-sig", newline="") as handle:
                csv_rows = list(csv.DictReader(handle))
            self.assertEqual(len(csv_rows), len(report["results"]))
            for row in csv_rows:
                for cve in audit.CVES:
                    self.assertEqual(row[cve], row["assessment"])
            self.assertNotIn("secret-cookie-value", original_json)
            request_count = len(requests)
            errors = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(errors):
                with self.assertRaises(SystemExit) as raised:
                    audit.main(argv)
            self.assertEqual(raised.exception.code, 2)
            self.assertIn("output already exists", errors.getvalue())
            self.assertEqual(len(requests), request_count)
            self.assertEqual(json_path.read_text(encoding="utf-8"), original_json)

    def test_remote_values_cannot_become_spreadsheet_formulas(self):
        for value in ("=1+1", "+1+1", "-1+1", "@SUM(A1)", "  =1+1", "\t=1+1", "\r=1+1", "\n=1+1"):
            with self.subTest(value=value):
                self.assertEqual(audit.csv_value(value), "'" + value)
        self.assertEqual(audit.csv_value("Apache/2.4.62"), "Apache/2.4.62")
        self.assertEqual(audit.csv_value(200), 200)


if __name__ == "__main__":
    unittest.main()
