#!/usr/bin/env python3
"""Focused integration tests for the dependency-free zoro-tool CLI."""
import http.server
import importlib.util
import json
import pathlib
import subprocess
import threading
import time
import tempfile
import urllib.parse
import unittest
import shutil

ROOT = pathlib.Path(__file__).resolve().parent
CLI = ROOT / "zoro_runtime.py"
spec = importlib.util.spec_from_file_location("zoro_runtime", CLI)
runtime = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runtime)


class ProbeServer(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        value = (query.get("id") or query.get("q") or query.get("f") or [""])[0]
        if "SLEEP" in value:
            time.sleep(2.3)
            body = "slow"
        elif "../" in value:
            body = "root:x:0:0:root:/root:/bin/bash"
        elif "{{7*7}}" in value:
            body = "x " + value.replace("{{7*7}}", "49") + " y"
        elif "OR '1'='1" in value:
            body = "rows " * 100
        else:
            body = "ok"
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class RuntimeCliTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ProbeServer)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.port = cls.server.server_port

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def run_cli(self, *args, timeout=10):
        proc = subprocess.run([str(CLI), *args], capture_output=True, text=True, timeout=timeout)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        return json.loads(proc.stdout)

    def test_totp_shape(self):
        out = self.run_cli("totp", "JBSWY3DPEHPK3PXP")
        self.assertTrue(out["success"])
        self.assertRegex(out["code"], r"^\d{6}$")

    def test_fetch_subcommand_is_gone(self):
        proc = subprocess.run([str(CLI), "fetch", "http://example.com/"], capture_output=True, text=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("invalid choice", proc.stderr)

    def test_parse_metrics(self):
        raw = json.dumps({
            "main": {"tokens": 123, "cost": 0.25},
            "subagents": {"tokens": 456, "cost": 0.5, "runs": 2, "duration_ms": 900},
        })
        self.assertEqual(runtime.parse_metrics(raw), (123, 0.25, 456, 0.5, 2, 900))
        self.assertEqual(runtime.parse_metrics(""), (0, 0.0, 0, 0.0, 0, 0))
        with self.assertRaises(ValueError):
            runtime.parse_metrics("[]")

    def test_controlled_verifiers(self):
        base = f"http://127.0.0.1:{self.port}/x?id=1"
        cases = [
            (("verify-sqli", base, "id"), "confirmed"),
            (("verify-timing", base, "id"), "confirmed"),
            (("verify-path-traversal", f"http://127.0.0.1:{self.port}/x?f=readme", "f"), "confirmed"),
            (("verify-ssti", f"http://127.0.0.1:{self.port}/x?q=hello", "q"), "confirmed"),
        ]
        for args, want in cases:
            with self.subTest(args=args):
                self.assertEqual(self.run_cli(*args)["verdict"], want)

    def test_diff_probe(self):
        base = f"http://127.0.0.1:{self.port}/x?id=1"
        out = self.run_cli("diff-probe", base, "id", "' OR '1'='1")
        self.assertTrue(out["diff"]["reflected"])
        self.assertGreater(out["diff"]["length_delta"], 100)

    def test_tmux_terminal_round_trip(self):
        if shutil.which("tmux") is None:
            self.skipTest("tmux not installed")
        out = self.run_cli("terminal", "spawn", "--command", "cat")
        self.assertTrue(out["success"])
        session = out["session_id"]
        try:
            self.assertTrue(self.run_cli("terminal", "send", session, "ZORO_TMUX_MARKER")["success"])
            deadline = time.time() + 3
            seen = ""
            while time.time() < deadline and "ZORO_TMUX_MARKER" not in seen:
                seen += self.run_cli("terminal", "read", session)["output"]
                time.sleep(0.05)
            self.assertIn("ZORO_TMUX_MARKER", seen)
            rows = self.run_cli("terminal", "list")["sessions"]
            self.assertIn(session, [row["id"] for row in rows])
        finally:
            self.run_cli("terminal", "kill", session)

    def test_report_assembly(self):
        with tempfile.TemporaryDirectory() as td:
            scan = pathlib.Path(td)
            for bucket in ("notes", "coverage", "reports", "degradation"):
                (scan / bucket).mkdir()
            (scan / "notes" / "n1.json").write_text(json.dumps({
                "id": "n1", "title": "RCE proof", "category": "findings", "content": "uid=0(root)", "createdAt": "2026-01-01T00:00:00.000Z"
            }))
            (scan / "coverage" / "c1.json").write_text(json.dumps({
                "id": "c1", "surface": "/api", "riskArea": "injection", "outcome": "needs_follow_up", "evidence": "timeout", "createdAt": "2026-01-01T00:00:00.000Z"
            }))
            (scan / "reports" / "r1.json").write_text(json.dumps({
                "id": "vuln-0001", "title": "Command injection", "severity": "high", "status": "confirmed",
                "cwe": "CWE-78", "cvss": 8.6, "target": "https://example.com", "endpoint": "https://example.com/x",
                "method": "GET", "description": "desc", "evidence": "uid=0(root)", "createdAt": "2026-01-01T00:00:01.000Z"
            }))
            metrics = json.dumps({
                "main": {"tokens": 321, "cost": 0.42},
                "subagents": {"tokens": 654, "cost": 0.84, "runs": 3, "duration_ms": 1200},
            })
            out = self.run_cli("report", str(scan), "--metrics-json", metrics)
            self.assertTrue(out["written"])
            payload = json.loads((scan / "final-report.json").read_text())
            self.assertEqual(len(payload["findings"]), 1)
            self.assertEqual(payload["findings"][0]["cvss"], 8.6)
            self.assertEqual(payload["target"], "https://example.com")
            self.assertEqual(payload["metrics"], {
                "main_session_cost": 0.42,
                "main_session_tokens": 321,
                "subagent_cost": 0.84,
                "subagent_duration_ms": 1200,
                "subagent_runs": 3,
                "subagent_tokens": 654,
            })
            self.assertNotIn("scan_id", payload)
            self.assertNotIn("scan_mode", payload)
            self.assertNotIn("started_at", payload)
            self.assertIn("incomplete", payload)
            self.assertIn("disproven_findings", payload)
            markdown = (scan / "final-report.md").read_text()
            self.assertNotIn("Scan ID", markdown)
            self.assertIn("uid=0(root)", markdown + (scan / "final-report.sarif").read_text())
            sarif = json.loads((scan / "final-report.sarif").read_text())
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "CWE-78")

    def test_scan_parsers(self):
        xml = """<?xml version='1.0'?><nmaprun><host><ports>
        <port protocol='tcp' portid='443'><state state='open'/><service name='https' product='nginx' version='1.24'/></port>
        <port protocol='tcp' portid='22'><state state='closed'/><service name='ssh'/></port>
        </ports></host></nmaprun>"""
        ports = runtime.parse_nmap_xml(xml)
        self.assertEqual(len(ports), 1)
        self.assertEqual((ports[0]["port"], ports[0]["service"], ports[0]["version"]), (443, "https", "nginx 1.24"))
        findings = runtime.parse_nuclei('{"templateID":"cve-1","info":{"severity":"high","name":"Test"},"host":"https://t","matched-at":"https://t/x"}\n', "https://t")
        self.assertEqual(findings[0]["template"], "cve-1")
        self.assertEqual(findings[0]["severity"], "high")
        self.assertEqual(runtime.parse_json_lines('{"ok":true}\n{"broken"\nnope\n'), [{"ok": True}])
        self.assertEqual(runtime.normalize_host("https://example.com [200] [title]"), "")
        self.assertEqual(runtime.normalize_host("https://example.com:443/path"), "example.com")


if __name__ == "__main__":
    unittest.main()
