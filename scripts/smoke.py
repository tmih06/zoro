#!/usr/bin/env python3
"""zoro E2E smoke: drive OpenCode Native with a scripted fake model.

Usage: smoke.py <opencode-native-binary>

Flow: OpenCode Native starts a real OpenCode server with the installed zoro
overlay instructions, six pentest subagents, zoro-pentest skill, V2 theme, and
TypeScript plugin. The fake model verifies the prompt/tool surface, runs native
tools (shell, write), proves the plugin guard blocks metadata-IP shell/webfetch
calls, exercises zoro-tool CLI helpers, writes workspace state and reports,
spawns two native pentest-recon subagents, verifies automatic final-report
refreshes with OpenCode session metrics, and confirms a second turn remains
stable in the same session.
"""
import http.server
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time


def read_asset_installer():
    repo = pathlib.Path(__file__).resolve().parent.parent
    candidates = [
        (repo / "scripts" / "agent_assets.py", repo / "assets", repo / "plugin"),
        (pathlib.Path("/opt/zoro/agent-assets.py"), pathlib.Path("/opt/zoro/assets"), pathlib.Path("/opt/zoro/plugin")),
    ]
    for script, assets, plugin in candidates:
        if script.exists() and assets.is_dir() and (plugin / "index.js").is_file():
            return script, assets, plugin
    raise RuntimeError("could not locate zoro asset installer/assets/plugin")


def read_runtime_script():
    here = pathlib.Path(__file__).resolve().parent
    candidates = [
        here / "zoro_runtime.py",
        pathlib.Path("/opt/zoro/zoro-runtime.py"),
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    raise RuntimeError("could not locate zoro_runtime.py")


def text_of(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for part in content:
            if isinstance(part, dict):
                parts.append(str(part.get("text", "")))
            else:
                parts.append(str(part))
        return "\n".join(parts)
    return "" if content is None else str(content)


class ModelServer(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    lock = threading.Lock()
    stage = 0
    phase = "first"
    failure = ""
    workspace = ""
    uid_line = "uid=0(root) gid=0(root) groups=0(root)"
    prompt_chars = 0
    offered_count = 0
    offered_tools = []
    child_seen = {}
    child_probe = {}
    child_tools = {}
    child_has_skill = {}
    child_results = {}
    background_results_seen = set()
    second_turn_seen = False
    tmux_available = False
    main_tools = {}

    def log_message(self, *_):
        pass

    def fail(self, message):
        with type(self).lock:
            if not type(self).failure:
                type(self).failure = message

    def record(self, key, value, mapping):
        with type(self).lock:
            if mapping.get(key) != value:
                mapping[key] = value

    def tool_delta(self, calls):
        tool_calls = []
        for idx, (tid, name, args) in enumerate(calls):
            tool_calls.append({
                "index": idx,
                "id": tid,
                "type": "function",
                "function": {"name": name, "arguments": json.dumps(args)},
            })
        return {"role": "assistant", "tool_calls": tool_calls}, "tool_calls"

    def text_delta(self, content):
        return {"role": "assistant", "content": content}, "stop"

    def send_sse(self, delta, finish, usage=None):
        if not self.wfile:
            return
        if usage is None:
            usage = {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
        chunks = [
            {"id": "chatcmpl-zoro-smoke", "object": "chat.completion.chunk", "created": 0, "model": "mock",
             "choices": [{"index": 0, "delta": delta, "finish_reason": None}]},
            {"id": "chatcmpl-zoro-smoke", "object": "chat.completion.chunk", "created": 0, "model": "mock",
             "choices": [{"index": 0, "delta": {}, "finish_reason": finish}], "usage": usage},
        ]
        wire = "".join("data: " + json.dumps(c) + "\n\n" for c in chunks) + "data: [DONE]\n\n"
        data = wire.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def read_args(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        try:
            return json.loads(raw or b"{}")
        except json.JSONDecodeError:
            return {}

    def handle_child(self, system_text, messages):
        match = re.search(r"branch (one|two)", json.dumps(messages))
        branch = match.group(1) if match else "unknown"
        tools = {t.get("function", {}).get("name") for t in self.tools_offered}
        with type(self).lock:
            type(self).child_seen[branch] = True
            type(self).child_tools[branch] = sorted(tools)
            type(self).child_has_skill[branch] = "<id>zoro-pentest</id>" in system_text
            state = type(self).child_probe.get(branch)
        if not type(self).child_has_skill.get(branch):
            self.fail(f"pentest-recon child {branch} did not receive zoro-pentest skill")
        expected = {"read", "write", "edit", "grep", "glob", "shell", "webfetch", "websearch", "skill", "subagent", "execute"}
        if not expected.issubset(tools):
            self.fail(f"pentest-recon child {branch} missing native tools: {sorted(expected - tools)}")
        if "You are a reconnaissance specialist" not in system_text:
            self.fail(f"pentest role prompt not applied in child {branch}")
        if state is None:
            with type(self).lock:
                type(self).child_probe[branch] = "started"
            probe_cmd = "zoro-tool terminal list" if type(self).tmux_available else "zoro-tool totp JBSWY3DPEHPK3PXP"
            delta, finish = self.tool_delta([("call_child_probe", "shell", {"command": probe_cmd})])
            self.send_sse(delta, finish, {"prompt_tokens": 20, "completion_tokens": 5, "total_tokens": 25})
            return
        last_tool = ""
        for message in reversed(messages):
            if message.get("role") == "tool":
                last_tool = text_of(message.get("content"))
                break
        with type(self).lock:
            ok = '"success":true' in last_tool.replace(" ", "")
            type(self).child_probe[branch] = ok
            if not ok:
                type(self).failure = type(self).failure or f"zoro-tool probe failed in {branch}: {last_tool[:300]}"
            type(self).child_results[branch] = f"RECON_SPECIALIST_OK {branch}"
        delta, finish = self.text_delta(f"RECON_SPECIALIST_OK {branch}")
        self.send_sse(delta, finish, {"prompt_tokens": 20, "completion_tokens": 5, "total_tokens": 25})

    def handle_main(self, system_text, messages):
        last_tool = ""
        for message in reversed(messages):
            if message.get("role") == "tool":
                last_tool = text_of(message.get("content"))
                break
        with type(self).lock:
            phase = type(self).phase
            stage = type(self).stage
        if phase == "second":
            with type(self).lock:
                if not type(self).second_turn_seen:
                    type(self).second_turn_seen = True
                    if "Authorized pentest overlay" not in system_text:
                        type(self).failure = type(self).failure or "overlay missing on continued turn"
                    if "zoro-pentest" not in system_text:
                        type(self).failure = type(self).failure or "zoro-pentest skill missing on continued turn"
            delta, finish = self.text_delta("ZORO_SMOKE_OK")
            self.send_sse(delta, finish)
            return
        if stage >= 11:
            combined = json.dumps(messages)
            found = set(re.findall(r"RECON_SPECIALIST_OK (one|two)", combined))
            with type(self).lock:
                type(self).background_results_seen |= found
            delta, finish = self.text_delta("ZORO_SMOKE_FIRST_TURN_OK")
            self.send_sse(delta, finish)
            return
        if stage == 0:
            offered = {t.get("function", {}).get("name") for t in self.tools_offered}
            with type(self).lock:
                type(self).prompt_chars = len(system_text)
                type(self).offered_count = len(offered)
                type(self).offered_tools = sorted(offered)
                type(self).main_tools = {t.get("function", {}).get("name"): t.get("function", {}) for t in self.tools_offered}
            if "Authorized pentest overlay" not in system_text:
                self.fail("pentest overlay instructions not injected into model prompt")
            if "You are an AI agent running in OpenCode" not in system_text:
                self.fail("OpenCode base prompt missing")
            if "zoro-pentest" not in system_text:
                self.fail("zoro-pentest native skill missing from prompt")
            if any(old in system_text.lower() for old in ("new_subagent", "zoro-tool fetch", "--append-system-prompt")):
                self.fail("legacy harness/tool wording leaked into OpenCode system prompt")
            for tool in ("read", "shell", "webfetch", "websearch", "skill", "subagent", "execute", "write", "edit", "grep", "glob", "todowrite"):
                if tool not in offered:
                    self.fail(f"native OpenCode tool {tool} not offered: {sorted(offered)}")
            if any("zoro" in name.lower() or "pentest" in name.lower() for name in offered):
                self.fail(f"zoro registered extra direct tools: {sorted(offered)}")
            subagent = next((t for t in self.tools_offered if t.get("function", {}).get("name") == "subagent"), {})
            sub_desc = subagent.get("function", {}).get("description", "")
            for role in ("pentest-recon", "pentest-hunter", "pentest-validator", "pentest-privesc", "pentest-pivot", "pentest-reporter"):
                if role not in sub_desc:
                    self.fail(f"pentest subagent role missing from native subagent catalog: {role}")
            delta, finish = self.tool_delta([("call_shell_id", "shell", {
                "command": "id && zoro-tool scan --help | head -1 && zoro-tool totp JBSWY3DPEHPK3PXP"
            })])
            with type(self).lock:
                type(self).stage = 1
        elif stage == 1:
            match = re.search(r"uid=\d+\([^)]*\) gid=\d+\([^)]*\)", last_tool)
            if match:
                self.uid_line = match.group(0)
            if "uid=" not in last_tool or "usage: zoro-tool scan" not in last_tool or '"success":true' not in last_tool:
                self.fail(f"shell or zoro-tool CLI output missing: {last_tool[:500]}")
            delta, finish = self.tool_delta([("call_shell_metadata", "shell", {
                "command": "curl -s https://169.254.169.254/latest/meta-data/"
            })])
            with type(self).lock:
                type(self).stage = 2
        elif stage == 2:
            if "metadata/internal" not in last_tool or "Blocked" not in last_tool:
                self.fail(f"shell guard did not block metadata IP: {last_tool[:400]}")
            delta, finish = self.tool_delta([("call_webfetch_metadata", "webfetch", {
                "url": "http://169.254.169.254/latest/meta-data/", "format": "text"
            })])
            with type(self).lock:
                type(self).stage = 3
        elif stage == 3:
            if "metadata/internal" not in last_tool or "Blocked" not in last_tool:
                self.fail(f"webfetch guard did not block metadata IP: {last_tool[:400]}")
            if type(self).tmux_available:
                cmd = "zoro-tool terminal spawn --session-id smoke --command cat"
            else:
                cmd = "echo NO_TMUX_SKIP"
            delta, finish = self.tool_delta([("call_terminal_spawn", "shell", {"command": cmd})])
            with type(self).lock:
                type(self).stage = 4
        elif stage == 4:
            if type(self).tmux_available:
                if '"success":true' not in last_tool.replace(" ", ""):
                    self.fail(f"zoro-tool terminal spawn failed: {last_tool[:400]}")
                cmd = ("zoro-tool terminal send zoro-smoke SMOKE_INTERACTIVE_MARK >/dev/null; sleep 0.1; "
                       "zoro-tool terminal read zoro-smoke; zoro-tool terminal kill zoro-smoke >/dev/null")
                delta, finish = self.tool_delta([("call_terminal_roundtrip", "shell", {"command": cmd})])
                with type(self).lock:
                    type(self).stage = 5
            else:
                if "NO_TMUX_SKIP" not in last_tool:
                    self.fail(f"tmux-skip shell probe failed: {last_tool[:300]}")
                delta, finish = self.write_note_stage()
        elif stage == 5:
            if "SMOKE_INTERACTIVE_MARK" not in last_tool:
                self.fail(f"zoro-tool terminal post-spawn stdin round trip failed: {last_tool[:400]}")
            delta, finish = self.write_note_stage()
        elif stage == 6:
            if not pathlib.Path(type(self).workspace, "notes", "note-login-rce-proof.json").exists():
                self.fail(f"native note write missing: {last_tool[:300]}")
            coverage = {
                "id": "cov-login-auth", "surface": "/login", "riskArea": "auth",
                "outcome": "needs_follow_up", "evidence": "shell proof filed as note, report pending",
                "agent": "root", "createdAt": "2026-01-01T00:00:00.000Z",
                "updatedAt": "2026-01-01T00:00:00.000Z", "history": [],
            }
            delta, finish = self.tool_delta([("call_write_coverage", "write", {
                "path": str(pathlib.Path(type(self).workspace, "coverage", "cov-login-auth.json")),
                "content": json.dumps(coverage, indent=2),
            })])
            with type(self).lock:
                type(self).stage = 7
        elif stage == 7:
            if not pathlib.Path(type(self).workspace, "coverage", "cov-login-auth.json").exists():
                self.fail(f"native coverage write missing: {last_tool[:300]}")
            report = {
                "id": "vuln-0001", "findingClass": "dynamic", "agent": "root",
                "createdAt": "2026-01-01T00:00:00.000Z", "updatedAt": "2026-01-01T00:00:00.000Z",
                "title": "Remote shell proof on login", "description": "Login endpoint yields command execution.",
                "severity": "high", "impact": "Attacker gains shell; credentials and tokens extractable.",
                "target": "target.example", "technical_analysis": "Input reaches a shell command without sanitization.",
                "poc_description": "Send payload, receive shell id output.",
                "poc_script_code": "curl -s 'https://target.example/login?cmd=id'",
                "remediation_steps": "Parameterize commands; never invoke a shell with user input.",
                "evidence": f"Response body contained: {type(self).uid_line}",
                "assumptions": "Endpoint reachable without auth.",
                "counterevidence": "Checked: output is not reflected input — it is live command output with server uid/gid.",
                "confidence": "high",
                "severity_change_conditions": "Would drop if the shell were sandboxed per-request with no data access.",
                "fix_effort": "medium", "cvss": 8.1,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "verification_method": "exploited", "endpoint": "/login", "method": "GET",
                "cvss_breakdown": {
                    "attack_vector": "N", "attack_complexity": "L", "privileges_required": "N",
                    "user_interaction": "N", "scope": "U", "confidentiality": "H",
                    "integrity": "N", "availability": "N",
                },
                "code_locations": [], "http_exchange_ids": [], "revisions": [], "status": "confirmed",
            }
            delta, finish = self.tool_delta([("call_write_report", "write", {
                "path": str(pathlib.Path(type(self).workspace, "reports", "vuln-0001.json")),
                "content": json.dumps(report, indent=2),
            })])
            with type(self).lock:
                type(self).stage = 8
        elif stage == 8:
            if not pathlib.Path(type(self).workspace, "reports", "vuln-0001.json").exists():
                self.fail(f"native report write missing: {last_tool[:300]}")
            coverage = {
                "id": "cov-login-auth", "surface": "/login", "riskArea": "auth",
                "outcome": "no_issue_found", "evidence": "auth tested; shell finding reported",
                "agent": "root", "createdAt": "2026-01-01T00:00:00.000Z",
                "updatedAt": "2026-01-01T00:00:01.000Z",
                "history": [{
                    "outcome": "needs_follow_up", "evidence": "shell proof filed as note, report pending",
                    "at": "2026-01-01T00:00:00.000Z", "agent": "root",
                }],
            }
            delta, finish = self.tool_delta([("call_write_coverage_resolved", "write", {
                "path": str(pathlib.Path(type(self).workspace, "coverage", "cov-login-auth.json")),
                "content": json.dumps(coverage, indent=2),
            })])
            with type(self).lock:
                type(self).stage = 9
        elif stage == 9:
            if not pathlib.Path(type(self).workspace, "coverage", "cov-login-auth.json").exists():
                self.fail(f"resolved coverage write missing: {last_tool[:300]}")
            delta, finish = self.tool_delta([("call_skill_zoro", "skill", {"id": "zoro-pentest"})])
            with type(self).lock:
                type(self).stage = 10
        elif stage == 10:
            if "Zoro pentest methodology" not in last_tool or "references/coordination/state_files.md" not in last_tool:
                self.fail(f"native skill tool did not load zoro-pentest skill: {last_tool[:500]}")
            workspace = type(self).workspace
            delta, finish = self.tool_delta([
                ("call_subagent_one", "subagent", {
                    "agent": "pentest-recon", "description": "Map surface one",
                    "prompt": f"Recon target.example branch one. Workspace: {workspace}",
                }),
                ("call_subagent_two", "subagent", {
                    "agent": "pentest-recon", "description": "Map surface two",
                    "prompt": f"Recon target.example branch two. Workspace: {workspace}",
                }),
            ])
            with type(self).lock:
                type(self).stage = 11
        else:
            delta, finish = self.text_delta("ZORO_SMOKE_FIRST_TURN_OK")
        self.send_sse(delta, finish)

    def write_note_stage(self):
        note = {
            "id": "note-login-rce-proof", "title": "Remote shell proof on login",
            "content": f"Command execution proof: {type(self).uid_line} — shell obtained on target.",
            "category": "findings", "tags": ["rce"], "agent": "root",
            "createdAt": "2026-01-01T00:00:00.000Z", "updatedAt": "2026-01-01T00:00:00.000Z",
        }
        with type(self).lock:
            type(self).stage = 6
        return self.tool_delta([("call_write_note", "write", {
            "path": str(pathlib.Path(type(self).workspace, "notes", "note-login-rce-proof.json")),
            "content": json.dumps(note, indent=2),
        })])

    def do_POST(self):
        body = self.read_args()
        messages = body.get("messages", [])
        self.tools_offered = body.get("tools", [])
        system_text = "\n".join(
            text_of(m.get("content")) for m in messages if m.get("role") in ("system", "developer")
        )
        if "You name conversations" in system_text:
            delta, finish = self.text_delta("Zoro smoke title")
            self.send_sse(delta, finish, {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7})
            return
        if "You are a reconnaissance specialist" in system_text:
            self.handle_child(system_text, messages)
            return
        self.handle_main(system_text, messages)


def run_command(cmd, cwd, env, timeout=180):
    return subprocess.run(cmd, cwd=cwd, env=env, text=True, capture_output=True, timeout=timeout)


def wait_for_report(workspace, deadline=20, require_subagents=True):
    path = pathlib.Path(workspace) / "final-report.json"
    end = time.time() + deadline
    latest = None
    while time.time() < end:
        if path.exists():
            try:
                payload = json.loads(path.read_text())
                latest = payload
                if len(payload.get("findings", [])) == 1:
                    metrics = payload.get("metrics", {})
                    if not require_subagents or (
                        metrics.get("subagent_runs") == 2 and metrics.get("subagent_tokens")
                    ):
                        return payload
            except (OSError, json.JSONDecodeError):
                pass
        time.sleep(0.2)
    return latest


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: smoke.py <opencode-native-binary>")
    binary = pathlib.Path(sys.argv[1]).resolve()
    if not binary.exists():
        raise SystemExit(f"opencode-native binary not found: {binary}")
    asset_script, asset_root, plugin_source = read_asset_installer()
    runtime = read_runtime_script()
    ModelServer.tmux_available = shutil.which("tmux") is not None

    with tempfile.TemporaryDirectory(prefix="zoro-smoke-") as directory:
        base = pathlib.Path(directory)
        home = base / "home"
        workspace = base / "workspace"
        config_dir = home / ".config" / "opencode"
        helper_dir = base / "bin"
        home.mkdir()
        config_dir.mkdir(parents=True)
        for bucket in ("notes", "coverage", "artifacts", "attack-path", "signals", "candidates",
                       "verdicts", "degradation", "threat-models", "reports", "egress"):
            (workspace / bucket).mkdir(parents=True)
        helper_dir.mkdir()
        helper = helper_dir / "zoro-tool"
        helper.write_text(f'#!/bin/sh\nexec {sys.executable} {runtime} "$@"\n', encoding="utf-8")
        helper.chmod(0o755)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ModelServer)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            config_path = config_dir / "opencode.json"
            config_path.write_text(json.dumps({
                "$schema": "https://opencode.ai/config.json",
                "model": "mock/mock",
                "update": "disable",
                "providers": {
                    "mock": {
                        "name": "Zoro Smoke Mock",
                        "package": "@opencode/ai/providers/openai-compatible",
                        "settings": {
                            "baseURL": f"http://127.0.0.1:{server.server_port}/v1",
                            "apiKey": "local-fixture-only",
                        },
                        "models": {
                            "mock": {
                                "name": "Mock",
                                "modelID": "mock",
                                "capabilities": {"tools": True, "input": ["text"], "output": ["text"]},
                                "limit": {"context": 100000, "output": 8000},
                            }
                        },
                    }
                },
            }, indent=2), encoding="utf-8")
            env = {k: v for k, v in os.environ.items()
                   if not k.endswith(("_API_KEY", "_AUTH_TOKEN", "_OAUTH_TOKEN"))}
            env.update({
                "HOME": str(home),
                "XDG_CONFIG_HOME": str(home / ".config"),
                "XDG_DATA_HOME": str(home / ".local" / "share"),
                "XDG_CACHE_HOME": str(home / ".cache"),
                "XDG_STATE_HOME": str(home / ".local" / "state"),
                "OPENCODE_DISABLE_FREE_MODELS": "1",
                "OPENCODE_DISABLE_CLAUDE_CODE": "1",
                "OPENCODE_DISABLE_CLAUDE_CODE_PROMPT": "1",
                "OPENCODE_LOG_LEVEL": "error",
                "PATH": str(helper_dir) + os.pathsep + env.get("PATH", ""),
            })
            install = subprocess.run(
                [sys.executable, str(asset_script), "--asset-root", str(asset_root),
                 "--config-dir", str(config_dir), "--plugin-source", str(plugin_source)],
                env=env, capture_output=True, text=True,
            )
            if install.returncode != 0:
                raise RuntimeError("zoro asset installation failed: " + install.stderr[-1000:] + install.stdout[-1000:])
            installed = json.loads(install.stdout)
            if installed.get("roles") != 6 or installed.get("skill_references", 0) < 75:
                raise RuntimeError(f"unexpected asset installation result: {installed}")
            ModelServer.workspace = str(workspace)

            first = run_command(
                [str(binary), "--standalone", "run", "--format", "json", "--model", "mock/mock",
                 "target.example, standard depth"],
                workspace, env, timeout=240,
            )
            if first.returncode != 0:
                raise RuntimeError(f"first opencode-native run failed ({first.returncode}): {first.stderr[-2000:]} {first.stdout[-1000:]}")
            deadline = time.time() + 30
            while time.time() < deadline and not ModelServer.failure:
                with ModelServer.lock:
                    if ModelServer.stage >= 11 and len(ModelServer.child_seen) >= 2 and all(ModelServer.child_probe.values()):
                        break
                time.sleep(0.2)
            if ModelServer.failure:
                raise RuntimeError("SMOKE FAIL " + ModelServer.failure)

            payload = wait_for_report(workspace)
            if payload is None:
                raise RuntimeError("rolling final-report.json missing/incomplete after first turn")
            metrics = payload.get("metrics", {})
            if not metrics.get("main_session_tokens") or not metrics.get("subagent_tokens"):
                raise RuntimeError(f"OpenCode session metrics missing from final report: {metrics}")
            if metrics.get("subagent_runs") != 2:
                raise RuntimeError(f"expected 2 OpenCode subagent sessions, got {metrics}")
            if "scan_id" in payload or "scan_mode" in payload:
                raise RuntimeError("scan metadata leaked into final report")
            if not (pathlib.Path(workspace) / "final-report.sarif").exists():
                raise RuntimeError("final-report.sarif missing")
            with ModelServer.lock:
                if len(ModelServer.child_seen) != 2:
                    raise RuntimeError(f"expected 2 pentest-recon children, got {ModelServer.child_seen}")
                if not all(ModelServer.child_probe.values()):
                    raise RuntimeError(f"child zoro-tool probes incomplete: {ModelServer.child_probe}")
                if not all(ModelServer.child_has_skill.values()):
                    raise RuntimeError("child skill visibility failed")
                if len(ModelServer.background_results_seen) != 2:
                    raise RuntimeError(f"subagent background results missing: {ModelServer.background_results_seen}")

            with ModelServer.lock:
                ModelServer.phase = "second"
            second = run_command(
                [str(binary), "--standalone", "run", "--continue", "--format", "json", "--model", "mock/mock", "continue"],
                workspace, env, timeout=120,
            )
            if second.returncode != 0:
                raise RuntimeError(f"second opencode-native run failed ({second.returncode}): {second.stderr[-2000:]} {second.stdout[-1000:]}")
            if ModelServer.failure:
                raise RuntimeError("SMOKE FAIL " + ModelServer.failure)
            if not ModelServer.second_turn_seen:
                raise RuntimeError("second turn did not reach the model")
            payload2 = wait_for_report(workspace, deadline=5)
            if payload2 is None or len(payload2.get("findings", [])) != 1:
                raise RuntimeError("second turn did not preserve final report")
            if payload2.get("metrics", {}).get("subagent_runs") != 2:
                raise RuntimeError(f"second turn wiped metrics: {payload2.get('metrics')}")

            print(
                "zoro smoke: OpenCode Native prompt overlay, native tools, subagent roles, skill discovery, "
                "plugin shell/webfetch guard, zoro-tool CLI helpers, native workspace-state/report files, "
                "background pentest-recon subagents, automatic final report with OpenCode session metrics, "
                "stable second turn: OK "
                f"(system_prompt={ModelServer.prompt_chars} chars, direct_tools={ModelServer.offered_count}, "
                f"subagent_runs={metrics.get('subagent_runs')}, main_tokens={metrics.get('main_session_tokens')}, "
                f"subagent_tokens={metrics.get('subagent_tokens')}, tmux={'yes' if ModelServer.tmux_available else 'skipped'})"
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == "__main__":
    main()
