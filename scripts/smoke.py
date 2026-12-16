#!/usr/bin/env python3
"""zoro E2E smoke: drive ompig-slim (RPC mode) with a scripted fake model.

Usage: smoke.py <ompig-slim-binary> <zoro-extension-binary>

Flow: the regular chat loop receives zoro's overlay via ompig-slim's native
--append-system-prompt flag and the installed native skill/role assets. The
workspace is the current directory, bash runs `id`, the guard blocks a
metadata-IP curl, `zoro-tool` runs
scan/auth/interactive-terminal helpers as a native CLI, native writes create
workspace-state files and reports, specialists fan out in parallel, mutation
hooks refresh final-report artifacts automatically, and a second ordinary turn
remains stable.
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


def extension_manifest(binary, zoro_bin):
    result = subprocess.run(
        [str(binary), "install", str(zoro_bin), "--validate-only", "--json"],
        check=False, capture_output=True, text=True,
    )
    if result.returncode != 0:
        raise RuntimeError("extension validation failed before smoke: " + result.stderr[-1000:])
    return json.loads(result.stdout)


ZORO_TOOLS = set()
class ModelServer(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    stage = 0
    failure = ""
    uid_line = ""
    prompt_chars = 0
    offered_count = 0
    zoro_direct_count = -1
    specialist_seen = False
    specialist_count = 0
    specialist_tools = set()
    specialist_has_skill = False
    specialist_prompt = ""
    specialist_result = ""
    specialist_branches = set()
    specialist_probe_state = {}
    scan_dir = ""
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
        is_specialist = "You are a reconnaissance specialist" in system_text
        if is_specialist:
            branch_match = re.search(r"branch (one|two)", json.dumps(messages))
            branch = branch_match.group(1) if branch_match else "unknown"
            with type(self).lock:
                type(self).specialist_seen = True
                type(self).specialist_branches.add(branch)
                type(self).specialist_count = len(type(self).specialist_branches)
                type(self).specialist_tools = offered
                type(self).specialist_has_skill = "zoro-pentest" in system_text
                type(self).specialist_prompt = system_text
                probe_state = type(self).specialist_probe_state.get(branch)
            if probe_state is None:
                with type(self).lock:
                    type(self).specialist_probe_state[branch] = "started"
                delta, reason = self.tool("bash", {"command": "zoro-tool terminal list"})
            else:
                if probe_state == "started":
                    with type(self).lock:
                        if "\"success\":true" in last or '"success":true' in last:
                            type(self).specialist_probe_state[branch] = True
                        else:
                            type(self).failure = f"zoro-tool terminal probe failed in {branch}: {last[:300]}"
                delta, reason = {"role": "assistant", "content": "RECON_SPECIALIST_OK"}, "stop"
            chunks = [
                {"id": "zoro-smoke-child", "object": "chat.completion.chunk", "created": 0, "model": "zoro-smoke",
                 "choices": [{"index": 0, "delta": delta, "finish_reason": None}]},
                {"id": "zoro-smoke-child", "choices": [{"index": 0, "delta": {}, "finish_reason": reason}],
                 "usage": {"prompt_tokens": 20, "completion_tokens": 5}},
            ]
            wire = "".join("data: " + json.dumps(c) + "\n\n" for c in chunks) + "data: [DONE]\n\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(wire.encode())))
            self.end_headers()
            self.wfile.write(wire.encode())
            return
        with type(self).lock:
            stage = type(self).stage
            type(self).stage += 1
        if stage == 0:
            type(self).prompt_chars = len(system_text)
            type(self).offered_count = len(offered)
            type(self).zoro_direct_count = len(offered & ZORO_TOOLS)
            if "YOU ARE THE ROOT AGENT" not in system_text:
                type(self).failure = "pentest prompt overlay not injected into the regular chat turn"
            if "coding agent running in ompig-slim" not in system_text:
                type(self).failure = "ompig-slim base prompt was replaced instead of overlaid"
            if "zoro-pentest" not in system_text:
                type(self).failure = "zoro-pentest native skill missing from prompt"
            for tool in ("read", "bash", "codemode", "tool_search", "new_subagent"):
                if tool not in offered:
                    type(self).failure = f"native tool {tool} not offered in pentest loadout: {sorted(offered)[:20]}"
            if "SubagentWorkflow" in offered:
                type(self).failure = "legacy SubagentWorkflow is still directly declared"
            bash_tool = next((t for t in body.get("tools", []) if t["function"]["name"] == "bash"), {})
            bash_props = ((bash_tool.get("function", {}).get("parameters", {}) or {}).get("properties", {}) or {})
            if "run_in_background" not in bash_props:
                type(self).failure = "native bash schema lost run_in_background"
            subagent = next((t for t in body.get("tools", []) if t["function"]["name"] == "new_subagent"), {})
            roles = (((subagent.get("function", {}).get("parameters", {}).get("properties", {}) or {}).get("role", {}) or {}).get("enum", []))
            if "@pentest-recon" not in roles:
                type(self).failure = f"pentest roles missing from new_subagent schema: {roles}"
            zoro_direct = sorted(offered & ZORO_TOOLS)
            if zoro_direct:
                type(self).failure = f"zoro tools directly declared: {zoro_direct}"
            if not type(self).scan_dir:
                type(self).failure = "smoke workspace root was not configured"
            delta, reason = self.tool("bash", {"command": "id && zoro-tool scan --help | head -1 && zoro-tool totp JBSWY3DPEHPK3PXP"})
        elif stage == 1:
            m = re.search(r"uid=\d+\([^)]*\) gid=\d+\([^)]*\)", last)
            type(self).uid_line = m.group(0) if m else "uid=0(root) gid=0(root) groups=0(root)"
            if "uid=" not in last or "usage: zoro-tool scan" not in last or "\"success\":true" not in last:
                type(self).failure = f"bash or zoro-tool CLI output missing: {last[:500]}"
            delta, reason = self.tool("bash", {"command": "curl -s https://169.254.169.254/latest/meta-data/"})
        elif stage == 2:
            if "metadata/internal" not in last:
                type(self).failure = f"egress guard did not block metadata IP: {last[:300]}"
            delta, reason = self.tool("bash", {"command": "zoro-tool terminal spawn --session-id smoke --command cat"})
        elif stage == 3:
            if '"success":true' not in last.replace(" ", "") or "zoro-smoke" not in last:
                type(self).failure = f"zoro-tool terminal spawn failed: {last[:400]}"
            delta, reason = self.tool("bash", {"command": "zoro-tool terminal send zoro-smoke SMOKE_INTERACTIVE_MARK >/dev/null; sleep 0.1; zoro-tool terminal read zoro-smoke; zoro-tool terminal kill zoro-smoke >/dev/null"})
        elif stage == 4:
            if "SMOKE_INTERACTIVE_MARK" not in last:
                type(self).failure = f"zoro-tool terminal post-spawn stdin round trip failed: {last[:400]}"
            if not type(self).scan_dir:
                type(self).failure = "prompt did not expose scan dir"
                scan_path = "/missing"
            else:
                scan_path = type(self).scan_dir
            note = {
                "id": "note-login-rce-proof",
                "title": "Remote shell proof on login",
                "content": f"Command execution proof: {type(self).uid_line} — shell obtained on target.",
                "category": "findings",
                "tags": ["rce"],
                "agent": "root",
                "createdAt": "2026-01-01T00:00:00.000Z",
                "updatedAt": "2026-01-01T00:00:00.000Z",
            }
            delta, reason = self.tool("write", {"path": scan_path + "/notes/note-login-rce-proof.json", "content": json.dumps(note, indent=2)})
        elif stage == 5:
            coverage = {
                "id": "cov-login-auth",
                "surface": "/login",
                "riskArea": "auth",
                "outcome": "needs_follow_up",
                "evidence": "shell proof filed as note, report pending",
                "agent": "root",
                "createdAt": "2026-01-01T00:00:00.000Z",
                "updatedAt": "2026-01-01T00:00:00.000Z",
                "history": [],
            }
            delta, reason = self.tool("write", {"path": type(self).scan_dir + "/coverage/cov-login-auth.json", "content": json.dumps(coverage, indent=2)})
        elif stage == 6:
            if "error" in last.lower() or "permission denied" in last.lower():
                type(self).failure = f"native coverage write failed: {last[:300]}"
            report = {
                "id": "vuln-0001",
                "findingClass": "dynamic",
                "agent": "root",
                "createdAt": "2026-01-01T00:00:00.000Z",
                "updatedAt": "2026-01-01T00:00:00.000Z",
                "title": "Remote shell proof on login",
                "description": "Login endpoint yields command execution.",
                "severity": "high",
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
                "cvss": 8.1,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "verification_method": "exploited",
                "endpoint": "/login", "method": "GET",
                "cvss_breakdown": {
                    "attack_vector": "N", "attack_complexity": "L", "privileges_required": "N",
                    "user_interaction": "N", "scope": "U", "confidentiality": "H",
                    "integrity": "N", "availability": "N",
                },
                "code_locations": [],
                "http_exchange_ids": [],
                "revisions": [],
                "status": "confirmed",
            }
            delta, reason = self.tool("write", {"path": type(self).scan_dir + "/reports/vuln-0001.json", "content": json.dumps(report, indent=2)})
        elif stage == 7:
            if "error" in last.lower() or "permission denied" in last.lower():
                type(self).failure = f"native report write failed: {last[:400]}"
            coverage = {
                "id": "cov-login-auth",
                "surface": "/login",
                "riskArea": "auth",
                "outcome": "no_issue_found",
                "evidence": "auth tested; shell finding reported",
                "agent": "root",
                "createdAt": "2026-01-01T00:00:00.000Z",
                "updatedAt": "2026-01-01T00:00:01.000Z",
                "history": [{
                    "outcome": "needs_follow_up",
                    "evidence": "shell proof filed as note, report pending",
                    "at": "2026-01-01T00:00:00.000Z",
                    "agent": "root",
                }],
            }
            delta, reason = self.tool("write", {"path": type(self).scan_dir + "/coverage/cov-login-auth.json", "content": json.dumps(coverage, indent=2)})
        elif stage == 8:
            if "error" in last.lower() or "permission denied" in last.lower():
                type(self).failure = f"resolved coverage write failed: {last[:300]}"
            def specialist_args(label):
                return {
                    "prompt": f"Recon target.example branch {label}. Scan dir: {type(self).scan_dir}",
                    "description": f"Map attack surface {label}",
                    "role": "@pentest-recon",
                    "tool": ["bash", "read", "write", "edit", "grep", "find", "web_search", "todo", "codemode"],
                    "run_in_background": False,
                }
            one = json.dumps(specialist_args("one"), separators=(",", ":"))
            two = json.dumps(specialist_args("two"), separators=(",", ":"))
            script = "const [one,two] = await Promise.all([tools.new_subagent(" + one + "),tools.new_subagent(" + two + ")]); return one + '\\n' + two;"
            delta, reason = self.codemode(script)
        elif stage == 9:
            type(self).specialist_result = last[:800]
            if last.count("RECON_SPECIALIST_OK") < 2:
                type(self).failure = f"parallel specialist results missing: {last[:400]}"
            delta, reason = {"role": "assistant", "content": "ZORO_SMOKE_FIRST_TURN_OK"}, "stop"
        else:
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

    def codemode(self, code):
        return self.tool("codemode", {"code": code})


def main():
    binary = pathlib.Path(sys.argv[1]).resolve()
    zoro_bin = pathlib.Path(sys.argv[2]).resolve()
    manifest = extension_manifest(binary, zoro_bin)
    ZORO_TOOLS.update(manifest.get("tools", []))
    if len(ZORO_TOOLS) != 0:
        raise RuntimeError(f"expected zero zoro extension tools from validation, got {len(ZORO_TOOLS)}")
    if "session_start" in manifest.get("handlers", []):
        raise RuntimeError("zoro must not register a session_start handler")
    if "before_agent_start" in manifest.get("handlers", []):
        raise RuntimeError("zoro must rely on ompig-slim's native prompt customization")
    if manifest.get("commands"):
        raise RuntimeError(f"zoro must not register slash commands, got {manifest.get('commands')}")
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
                {"quietStartup": True, "enableInstallTelemetry": False, "extensionsAutoUpgrade": False, "defaultProvider": "zoro-smoke", "defaultModel": "zoro-smoke"}))
            env = {k: v for k, v in os.environ.items() if not k.endswith(("_API_KEY", "_AUTH_TOKEN", "_OAUTH_TOKEN"))}
            helper_path = ""
            runtime = pathlib.Path(__file__).with_name("zoro_runtime.py").resolve()
            if runtime.exists():
                helper_dir = root / "bin"
                helper_dir.mkdir()
                helper = helper_dir / "zoro-tool"
                helper.write_text(f'#!/bin/sh\nexec {sys.executable} {runtime} "$@"\n')
                helper.chmod(0o755)
                helper_path = str(helper_dir) + os.pathsep
            env.update(HOME=str(root), PIG_HOME=str(root / "library"),
                       OMPIG_SLIM_CODING_AGENT_DIR=str(agent_dir),
                       PATH=helper_path + env.get("PATH", ""),
                       PI_OFFLINE="1", PI_TELEMETRY="0", PI_SKIP_VERSION_CHECK="1")
            asset_script = pathlib.Path(__file__).with_name("agent_assets.py").resolve()
            asset_root = pathlib.Path(__file__).resolve().parent.parent / "internal" / "prompt" / "assets"
            if not asset_script.exists():
                asset_script = pathlib.Path("/opt/zoro/agent-assets.py")
                asset_root = pathlib.Path("/opt/zoro/assets")
            overlay = asset_root / "overlay.md"
            install = subprocess.run(
                [sys.executable, str(asset_script), "--asset-root", str(asset_root), "--agent-dir", str(agent_dir)],
                env=env, capture_output=True, text=True)
            if install.returncode != 0:
                raise RuntimeError("zoro asset installation failed: " + install.stderr[-1000:])
            ModelServer.scan_dir = str(root)
            proc = subprocess.Popen(
                [str(binary), "--provider", "zoro-smoke", "--model", "zoro-smoke",
                 "--extension", str(zoro_bin), "--mode", "rpc", "--offline",
                 "--append-system-prompt", str(overlay),
                 "--no-context-files", "--no-prompt-templates", "--no-themes"],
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
            send({"type": "get_commands", "id": "smoke-commands"})
            command_lines = wait_for(lambda l: "get_commands" in l, 60, "get_commands")
            if "skill:zoro-pentest" not in "".join(command_lines):
                raise RuntimeError("installed zoro-pentest skill was not discovered natively: " + "".join(command_lines)[-2000:])

            send({"type": "prompt", "id": "smoke-target", "message": "target.example, standard depth"})

            deadline = time.time() + 150
            while time.time() < deadline and ModelServer.stage < 10:
                time.sleep(0.25)
            if ModelServer.stage < 10:
                raise TimeoutError(f"model stages incomplete: stage={ModelServer.stage} failure={ModelServer.failure}")
            rolling_deadline = time.time() + 5
            rolling_finals = []
            while time.time() < rolling_deadline:
                rolling_finals = list(root.glob("final-report.json"))
                if rolling_finals:
                    break
                time.sleep(0.1)
            if len(rolling_finals) != 1:
                raise RuntimeError(f"rolling final-report.json missing before second turn: {rolling_finals}")
            send({"type": "prompt", "id": "smoke-refresh", "message": "continue"})
            second_deadline = time.time() + 45
            while time.time() < second_deadline and ModelServer.stage < 11:
                time.sleep(0.25)
            if ModelServer.stage < 11:
                raise TimeoutError(f"automatic report refresh turn incomplete: stage={ModelServer.stage} failure={ModelServer.failure}")
            child_deadline = time.time() + 30
            while time.time() < child_deadline and not ModelServer.specialist_seen:
                time.sleep(0.25)
            expected_child_native = {"bash", "read", "write", "edit", "grep", "find", "web_search", "todo", "codemode"}
            actual_child_zoro = ModelServer.specialist_tools & ZORO_TOOLS
            if ModelServer.specialist_count != 2:
                ModelServer.failure = f"expected 2 pentest-recon children, got {ModelServer.specialist_count}; result=" + ModelServer.specialist_result
            elif not ModelServer.specialist_seen:
                ModelServer.failure = "pentest-recon native role child never reached the model; result=" + ModelServer.specialist_result
            elif actual_child_zoro or ModelServer.specialist_tools != expected_child_native or not ModelServer.specialist_has_skill:
                ModelServer.failure = f"specialist loadout/skill mismatch: tools={sorted(ModelServer.specialist_tools)} zoro={sorted(actual_child_zoro)} skill={ModelServer.specialist_has_skill}"
            elif "zoro-tool terminal" not in ModelServer.specialist_prompt or "`zoro-tool` CLI commands" not in ModelServer.specialist_prompt:
                ModelServer.failure = "pentest role system prompt was not applied"
            elif not ModelServer.failure and sorted(k for k, v in ModelServer.specialist_probe_state.items() if v is True) != ["one", "two"]:
                ModelServer.failure = f"zoro-tool terminal probe incomplete: {ModelServer.specialist_probe_state}"

            ok = not ModelServer.failure
            if not ok:
                print(f"SMOKE FAIL failure={ModelServer.failure}", file=sys.stderr)
            final_deadline = time.time() + 15
            finals = []
            while time.time() < final_deadline:
                finals = list(root.glob("final-report.json"))
                if finals:
                    break
                time.sleep(0.25)
            if ok and len(finals) != 1:
                ok = False
                print(f"SMOKE FAIL expected 1 final-report.json, found {finals}", file=sys.stderr)
            if ok:
                payload = json.loads(finals[0].read_text())
                if len(payload.get("findings", [])) != 1:
                    ok = False
                    print(f"SMOKE FAIL findings={payload.get('findings')}", file=sys.stderr)
                if "scan_id" in payload or any(p.name != "final-report.json" for p in root.glob("*.json")):
                    ok = False
                    print("SMOKE FAIL scan metadata leaked into workspace/report", file=sys.stderr)
                if not finals[0].with_name("final-report.sarif").exists():
                    ok = False
                    print("SMOKE FAIL final-report.sarif missing", file=sys.stderr)
            if not ok:
                raise SystemExit(1)
            print(
                "zoro smoke: native prompt overlay, direct workspace files, native tool retention, "
                "egress guard, zoro-tool CLI helpers, native workspace-state/report files, interactive terminal CLI, native parallel specialist roles, automatic final report: OK "
                f"(system_prompt={ModelServer.prompt_chars} chars, direct_tools={ModelServer.offered_count}, "
                f"zoro_direct={ModelServer.zoro_direct_count})"
            )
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
