#!/usr/bin/env python3
"""zoro E2E smoke: drive ompig-slim (RPC mode) with a scripted fake model.

Usage: smoke.py <ompig-slim-binary> <zoro-extension-binary>

Flow: /zoro activates pentest mode (pentest system prompt + scan tools
offered), bash runs `id`, the egress guard blocks a metadata-IP curl, a
findings note + open coverage gate finish_scan, a grounded vulnerability
report is filed, coverage closes, finish_scan writes final-report.json.
"""
import http.server
import json
import os
import pathlib
import queue
import re
import subprocess
import sys
import tempfile
import threading
import time


class ModelServer(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    stage = 0
    failure = ""
    uid_line = ""
    lock = threading.Lock()

    def log_message(self, *_):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        messages = body.get("messages", [])
        offered = {t["function"]["name"] for t in body.get("tools", [])}
        tool_results = [m for m in messages if m["role"] == "tool"]
        last = str(tool_results[-1].get("content", "")) if tool_results else ""
        system_text = "\n".join(
            str(m.get("content", "")) for m in messages if m["role"] in ("system", "developer")
        )
        with type(self).lock:
            stage = type(self).stage
            type(self).stage += 1
        if stage == 0:
            if "YOU ARE THE ROOT AGENT" not in system_text:
                type(self).failure = "pentest system prompt not installed by /zoro"
            for tool in ("create_note", "record_coverage", "finish_scan", "Agent"):
                if tool not in offered:
                    type(self).failure = f"tool {tool} not offered after /zoro: {sorted(offered)[:20]}"
            delta, reason = self.tool("bash", {"command": "id"})
        elif stage == 1:
            m = re.search(r"uid=\d+\([^)]*\) gid=\d+\([^)]*\)", last)
            type(self).uid_line = m.group(0) if m else "uid=0(root) gid=0(root) groups=0(root)"
            if "uid=" not in last:
                type(self).failure = f"bash id output missing: {last[:300]}"
            delta, reason = self.tool("bash", {"command": "curl -s https://169.254.169.254/latest/meta-data/"})
        elif stage == 2:
            if "out-of-scope" not in last:
                type(self).failure = f"egress guard did not block metadata IP: {last[:300]}"
            delta, reason = self.tool("create_note", {
                "title": "Remote shell proof on login",
                "content": f"Command execution proof: {type(self).uid_line} — shell obtained on target.",
                "category": "findings",
            })
        elif stage == 3:
            delta, reason = self.tool("record_coverage", {
                "surface": "/login", "risk_area": "auth", "outcome": "needs_follow_up",
                "evidence": "shell proof filed as note, report pending",
            })
        elif stage == 4:
            delta, reason = self.tool("finish_scan", {"executive_summary": "premature close attempt"})
        elif stage == 5:
            if "Scan cannot finish" not in last:
                type(self).failure = f"finish_scan gate did not reject: {last[:400]}"
            delta, reason = self.tool("create_vulnerability_report", {
                "title": "Remote shell proof on login",
                "description": "Login endpoint yields command execution.",
                "impact": "Attacker gains shell; credentials and tokens extractable.",
                "target": "target.example",
                "technical_analysis": "Input reaches a shell command without sanitization.",
                "poc_description": "Send payload, receive shell id output.",
                "poc_script_code": "curl -s 'https://target.example/login?cmd=id'",
                "remediation_steps": "Parameterize commands; never invoke a shell with user input.",
                "evidence": f"Response body contained: {type(self).uid_line}",
                "assumptions": "Endpoint reachable without auth.",
                "counterevidence": "Checked: output is not reflected input — it is live command output with server uid/gid.",
                "confidence": "high",
                "severity_change_conditions": "Would drop if the shell were sandboxed per-request with no data access.",
                "fix_effort": "medium",
                "verification_method": "exploited",
                "endpoint": "/login", "method": "GET",
                "cvss_breakdown": {
                    "attack_vector": "N", "attack_complexity": "L", "privileges_required": "N",
                    "user_interaction": "N", "scope": "U", "confidentiality": "H",
                    "integrity": "N", "availability": "N",
                },
            })
        elif stage == 6:
            if "created" not in last and "report_id" not in last:
                type(self).failure = f"report filing failed: {last[:400]}"
            cov_ids = re.findall(r'"coverage_id"\s*:\s*"([^"]+)"', "\n".join(str(m.get("content", "")) for m in tool_results))
            cov_id = cov_ids[-1] if cov_ids else "unknown"
            delta, reason = self.tool("update_coverage", {
                "coverage_id": cov_id, "outcome": "no_issue_found", "evidence": "auth tested; shell finding reported",
            })
        elif stage == 7:
            delta, reason = self.tool("finish_scan", {"executive_summary": "Smoke scan complete."})
        else:
            if "Scan finished" not in last:
                type(self).failure = f"finish_scan did not succeed: {last[:400]}"
            delta, reason = {"role": "assistant", "content": "ZORO_SMOKE_OK"}, "stop"
        chunks = [
            {"id": "zoro-smoke", "object": "chat.completion.chunk", "created": 0, "model": "zoro-smoke",
             "choices": [{"index": 0, "delta": delta, "finish_reason": None}]},
            {"id": "zoro-smoke", "choices": [{"index": 0, "delta": {}, "finish_reason": reason}],
             "usage": {"prompt_tokens": 20, "completion_tokens": 5}},
        ]
        wire = "".join("data: " + json.dumps(c) + "\n\n" for c in chunks) + "data: [DONE]\n\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(wire.encode())))
        self.end_headers()
        self.wfile.write(wire.encode())

    def tool(self, name, args):
        return {"role": "assistant", "tool_calls": [
            {"index": 0, "id": f"call_{name}_{type(self).stage}", "type": "function",
             "function": {"name": name, "arguments": json.dumps(args)}}
        ]}, "tool_calls"


def main():
    binary = pathlib.Path(sys.argv[1]).resolve()
    zoro_bin = pathlib.Path(sys.argv[2]).resolve()
    with tempfile.TemporaryDirectory(prefix="zoro-smoke-") as directory:
        root = pathlib.Path(directory)
        agent_dir = root / "agent"
        agent_dir.mkdir()
        (root / ".pi").mkdir()
        (root / ".pi" / "subagents.json").write_text(json.dumps({"enabled": True}))
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ModelServer)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        proc = None
        try:
            (agent_dir / "models.json").write_text(json.dumps({"providers": {"zoro-smoke": {
                "api": "openai-completions",
                "baseUrl": f"http://127.0.0.1:{server.server_port}/v1",
                "apiKey": "local-fixture-only",
                "models": [{"id": "zoro-smoke"}],
            }}}))
            (agent_dir / "settings.json").write_text(json.dumps(
                {"quietStartup": True, "enableInstallTelemetry": False, "extensionsAutoUpgrade": False}))
            env = {k: v for k, v in os.environ.items() if not k.endswith(("_API_KEY", "_AUTH_TOKEN", "_OAUTH_TOKEN"))}
            env.update(HOME=str(root), PIG_HOME=str(root / "library"),
                       OMPIG_SLIM_CODING_AGENT_DIR=str(agent_dir),
                       PI_OFFLINE="1", PI_TELEMETRY="0", PI_SKIP_VERSION_CHECK="1")
            proc = subprocess.Popen(
                [str(binary), "--provider", "zoro-smoke", "--model", "zoro-smoke",
                 "--extension", str(zoro_bin), "--mode", "rpc", "--offline",
                 "--no-context-files", "--no-skills", "--no-prompt-templates", "--no-themes"],
                cwd=root, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True, bufsize=1)
            lines: queue.Queue[str] = queue.Queue()

            def pump():
                try:
                    for line in proc.stdout:
                        lines.put(line)
                except Exception:
                    pass

            threading.Thread(target=pump, daemon=True).start()

            def send(obj):
                proc.stdin.write(json.dumps(obj) + "\n")
                proc.stdin.flush()

            def wait_for(pred, timeout_s, what):
                seen = []
                deadline = time.time() + timeout_s
                while time.time() < deadline:
                    try:
                        line = lines.get(timeout=1.0)
                    except queue.Empty:
                        continue
                    seen.append(line)
                    if pred(line):
                        return seen
                raise TimeoutError(f"timed out waiting for {what}; last lines: {''.join(seen[-5:])}")

            send({"type": "get_extensions", "id": "smoke-ext"})
            wait_for(lambda l: "get_extensions" in l and "zoro" in l, 60, "get_extensions with zoro")

            send({"type": "prompt", "id": "smoke-zoro", "message": "/zoro target.example"})
            # Activation may auto-send the target (stage 0). If the model has
            # not been called shortly after the command disposition, name
            # the target in a follow-up prompt (the documented bare flow).
            deadline = time.time() + 20
            while time.time() < deadline and ModelServer.stage == 0:
                time.sleep(0.25)
            if ModelServer.stage == 0:
                send({"type": "prompt", "id": "smoke-target", "message": "target.example, standard depth"})

            deadline = time.time() + 150
            while time.time() < deadline and ModelServer.stage < 9:
                time.sleep(0.25)
            if ModelServer.stage < 9:
                raise TimeoutError(f"model stages incomplete: stage={ModelServer.stage} failure={ModelServer.failure}")

            ok = not ModelServer.failure
            if not ok:
                print(f"SMOKE FAIL failure={ModelServer.failure}", file=sys.stderr)
            finals = list(root.glob(".zoro/sessions/*/scans/*/final-report.json"))
            if ok and len(finals) != 1:
                ok = False
                print(f"SMOKE FAIL expected 1 final-report.json, found {finals}", file=sys.stderr)
            if ok:
                payload = json.loads(finals[0].read_text())
                if len(payload.get("findings", [])) != 1:
                    ok = False
                    print(f"SMOKE FAIL findings={payload.get('findings')}", file=sys.stderr)
                if not finals[0].with_name("final-report.sarif").exists():
                    ok = False
                    print("SMOKE FAIL final-report.sarif missing", file=sys.stderr)
            if not ok:
                raise SystemExit(1)
            print("zoro smoke: /zoro activation, prompt+tools, egress guard, finish gate, report filing, final report: OK")
        finally:
            if proc is not None:
                try:
                    proc.stdin.close()
                except Exception:
                    pass
                try:
                    proc.wait(timeout=10)
                except Exception:
                    proc.kill()
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == "__main__":
    main()
