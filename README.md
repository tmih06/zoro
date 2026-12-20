# zoro

Adversarial security-testing overlay for [OpenCode Native](https://github.com/anomalyco/opencode/releases/tag/cli-rs-v0.1.0-preview.6) (`opencode-native` + its bundled OpenCode server), packaged as an OpenCode plugin and a container-first pentest harness.

Loading zoro keeps OpenCode's normal back-and-forth chat harness and adds an authorized-testing prompt overlay, one on-demand methodology skill, native specialist subagents with custom system prompts, a single `.zoro/` workspace mounted at `/workspace`, automatic reporting, CLI verification helpers, and safety guardrails.

> **Authorized use only.** Zoro runs real offensive tooling (nmap, sqlmap, nuclei, hydra, …) against the target you name. Point it at systems you own or have written permission to test.

## Architecture

The harness lives inside the container; the host only starts it.

```
host                                  zoro:latest container
────                                  ─────────────────────
./run.sh  ──docker run -it──►  opencode-native (v0.1.0-preview.6, baked)
  creates $PWD/.zoro/           └─ bundled opencode server (v2.5.1)
  mounts it at /workspace       OpenCode global config/agents/skills/plugin
  ~/.config/opencode volume     pentest toolchain (nmap, nuclei, …)
  ~/.local/share/opencode vol   .zoro workspace as the working directory
```

The image contains:

- the checksum-verified OpenCode Native release bundle (`OPENCODE_NATIVE_REF`, default `cli-rs-v0.1.0-preview.6`) installed together under `/opt/opencode/native` — the Rust `opencode-native` TUI and its matching bundled `opencode` server (v2.5.1),
- the zoro OpenCode plugin (plain ESM JavaScript, installed under `~/.config/opencode/plugins/zoro/` and loaded by OpenCode's native plugin system),
- the pentest toolchain (ProjectDiscovery suite, sqlmap, ffuf, hydra, impacket, NetExec, semgrep, trivy, …),
- the native OpenCode customizations: global overlay via `instructions`, six `pentest-*` subagent definitions, the `zoro-pentest` skill bundle, the V2 `pentest-red` theme selected in `cli.json`, `experimental.todo`, and the guard/report plugin,
- `zoro-tool` and `zoro-install-assets` as normal container commands.

### OpenCode-native feature mapping

Zoro deliberately reuses OpenCode's built-in systems instead of adding custom tools or reimplementing them:

| Zoro feature | OpenCode mechanism |
| --- | --- |
| Chat harness / TUI | `opencode-native` with its bundled OpenCode v2.5.1 server |
| Prompt overlay | Global `instructions` entry pointing at `/opt/zoro/assets/overlay.md` |
| Specialist roles | File-based OpenCode agents in `~/.config/opencode/agents/pentest-*.md` (`mode: subagent`) |
| Specialist orchestration | Native `subagent` tool (background child sessions, available on the tool catalog) |
| Methodology bundle | Native skill discovery: `~/.config/opencode/skills/zoro-pentest/SKILL.md` + `references/` |
| Shell, files, search, web | Native `shell` (with `background`), `read`, `write`, `edit`, `patch`, `glob`, `grep`, `webfetch`, `websearch` |
| Scripting / parallel calls | Native Code Mode `execute` tool |
| Todo planning | Native experimental `todowrite` tool (`experimental.todo: true`) |
| Theme | V2 theme `~/.config/opencode/themes/pentest-red.json` selected in `cli.json` |
| Session sidebar | TUI plugin adds a compact animated **Tools** section counting root + subagent tool calls (shell commands parsed into `nmap`, `nuclei`, `ffuf`, …) with active spinner, live flash highlights, and root/sub breakdown |
| Guardrails | OpenCode plugin `execute.before` hooks + workspace egress JSON scope |
| Rolling report refresh | OpenCode plugin `execute.after` / execution events calling `zoro-tool report` with OpenCode session metrics |
| Persistence | OpenCode config dir + data dir (`sessions`, DB, auth) in named Docker volumes |

### Token-saving contract

- Zoro registers no provider-visible extension tool schemas.
- Native `read`, `write`, `edit`, `patch`, `glob`, `grep`, `shell`, `webfetch`, `websearch`, `subagent`, `skill`, `todowrite`, and `execute` remain available.
- Scan state and reports are plain JSON/Markdown edited with native file tools.
- Runtime helpers are normal CLI commands executed through native `shell`.
- Methodology is one indexed skill; agents load only the reference needed for the current task.
- Measured first-turn shape from the smoke E2E is **12,292 system-prompt chars** and **13 native tools** with zero zoro-added tool schemas.

## Run it

```bash
./run.sh                 # pull image if needed, enter OpenCode Native in the container
./run.sh --build         # force rebuild
./run.sh shell           # plain bash inside the container
cd /path/to/work && /path/to/zoro/run.sh
```

`run.sh` immediately creates `.zoro/` in the current directory and bind-mounts that folder at `/workspace`, so the container's working directory and every artifact (`notes/`, `coverage/`, `reports/`, `final-report.*`, …) live directly under your host `.zoro/` folder; use `/tmp/zoro-scratch` only for disposable scratch work. OpenCode config/settings/login state persists in the `zoro-opencode-config` Docker volume (`~/.config/opencode`), and sessions/auth data persists in `zoro-opencode-data` (`~/.local/share/opencode`); override with `ZORO_CONFIG_VOL` / `ZORO_DATA_VOL`. Provider API keys present on the host are forwarded into the container.

If a newer GHCR image exists, `run.sh` compares digests and asks before pulling. Set `ZORO_NO_UPDATE_CHECK=1` to skip the check.

When OpenCode Native opens, chat normally and name the target plus depth:

```text
target.example, standard depth
```

Depth selects the matching `scan_modes` reference: `quick`, `standard` (default), `deep`, or `diff` (white-box, scoped to a change). The workspace is the mounted `.zoro/` folder itself; resuming or restarting in the same folder reuses the same workspace files. Zoro refreshes `final-report.json/.md/.sarif` automatically when workspace state exists and uses `executive-summary.md` when the agent writes one. Connect providers/accounts inside OpenCode with `/connect` (or `/models`); credentials and sessions persist across runs.

## CLI helpers

Native `shell` covers ordinary commands, and `background: true` covers managed non-blocking jobs. `zoro-tool terminal` uses tmux for persistent interactive processes that need input after spawn, such as SSH, exploit shells, debuggers, msfconsole, or password prompts. OpenCode's native `webfetch` handles external web content (guarded against metadata/internal URLs by the zoro plugin), so there is no separate fetch helper.

| Surface | Purpose |
| --- | --- |
| `zoro-tool terminal` | Persistent interactive sessions: spawn/send/read/kill/list |
| `zoro-tool scan` | Structured nmap/nuclei/recon-sweep wrapper with parsed output |
| `zoro-tool verify-sqli` / `verify-ssti` / `verify-path-traversal` / `verify-timing` / `diff-probe` | Controlled exploit verification using baseline-vs-probe differentials |
| `zoro-tool totp` | Generate MFA tokens |
| `zoro-tool report` | Rolling final-report assembler invoked by the OpenCode plugin lifecycle |
| `zoro-install-assets` | Install OpenCode agents, skill references, plugin, theme, and merged global config |
| `$SCAN_DIR/egress/*.json` | Native state declarations for approved public third-party egress endpoints |

`notes/`, `coverage/`, `artifacts/`, `attack-path/`, `signals/`, `candidates/`, `verdicts/`, `degradation/`, `threat-models/`, `egress/`, reports, report revisions/disprovals, and `plan.json` are ordinary JSON/Markdown under the scan directory. `references/coordination/state_files.md` documents their schemas just-in-time, including exact vulnerability and dependency report formats.

## Native roles and custom system prompts

`zoro-install-assets` writes each role as a file-based OpenCode subagent in `~/.config/opencode/agents/`:

```md
---
description: "Use this agent when the root agent needs reconnaissance, ..."
mode: subagent
color: "#ef4444"
---

You are a reconnaissance specialist on the penetration-testing team ...
```

Existing unrelated OpenCode config, custom agents, existing `instructions`, experimental flags, and user-chosen pentest agent model overrides under `agents.*` are preserved. `opencode.json(c)` is merged at the global config path (`~/.config/opencode`).

| Agent | Purpose |
| --- | --- |
| `pentest-recon` | Enumeration and attack-surface mapping |
| `pentest-hunter` | Active vulnerability discovery and exploit proof |
| `pentest-validator` | Independent proof or rejection of hunter candidates |
| `pentest-privesc` | Privilege escalation after initial foothold |
| `pentest-pivot` | Lateral movement and internal-network pivoting |
| `pentest-reporter` | Report authoring, including inline fixes for white-box findings |

Minimal specialist invocation uses OpenCode's native `subagent` tool directly (the model calls `subagent` with these fields):

```json
{
  "agent": "pentest-recon",
  "description": "Map attack surface",
  "prompt": "Recon target.example. Workspace: /workspace"
}
```

Subagents always run in background child sessions and report back to the parent automatically; launch independent branches together and let their results arrive. Role prompts use native tools plus `zoro-tool` CLI commands; per-role boundaries are prompt-guided rather than a hard runtime sandbox.

## Skill bundle

81 methodology references live under `assets/skills/`: scan modes, reconnaissance, vulnerability classes, analysis, coordination, custom workflows, frameworks, protocols, technologies, cloud, and tooling.

At runtime `zoro-install-assets` materializes them as one native OpenCode skill, discovered through OpenCode's normal skills system and inherited by child agents:

```text
~/.config/opencode/skills/zoro-pentest/SKILL.md
~/.config/opencode/skills/zoro-pentest/references/<category>/<name>.md
```

`SKILL.md` is an index and operating discipline. Agents load it with the native `skill` tool and read only the reference matching the immediate scan mode, vulnerability class, protocol, framework, tool, or state file.

## Workspace files and reports

The workspace is the host `.zoro/` folder itself, mounted at `/workspace` in the container. There is no nested session/scan directory or metadata file: every bucket lives directly at the workspace root.

```text
notes/ coverage/ egress/ artifacts/ signals/ candidates/ verdicts/
attack-path/ degradation/ threat-models/ reports/ plan.json
executive-summary.md         -> optional agent-written summary source
final-report.json            -> rolling report payload (+ .md, .sarif, metrics)
```

The final report embeds main-session tokens/cost and accumulated subagent usage collected by the plugin from OpenCode's session API (including child sessions), refreshed after workspace mutations and turn completion.

## Guardrails

The zoro OpenCode plugin hooks `execute.before` and blocks destructive shell commands, restricted metadata/internal hosts, unsafe URL requests through `read`/`webfetch`, and out-of-scope shell egress once a structured `zoro-tool scan` target is seen in the workspace, alongside public egress infrastructure declared in `egress/`; normal native file, search, edit, shell, and web workflows remain available. The plugin also hooks `execute.after` and session execution events to refresh rolling report artifacts with OpenCode session metrics.

## Layout

```text
run.sh                    host entrypoint: pull image, docker run, attach
Dockerfile                multi-stage bake: OpenCode Native + zoro + pentest tools
docker/                   zoro-entrypoint.sh
sandbox/                  tools-apt.txt / tools-pip.txt / tempmail.py
assets/                   overlay.md + role/skill/theme assets installed into OpenCode
plugin/                   OpenCode V2 plugin (guardrails, scope, metrics, report refresh)
scripts/smoke.py          fake-model E2E for native client, plugin, roles, workspace, reporting
scripts/zoro_runtime.py   dependency-free zoro-tool CLI and report assembler
scripts/agent_assets.py   baked OpenCode agent/skill/plugin/theme/config installer
scripts/fetch-opencode-release.sh
```

## Development

Requires Node (for plugin tests), Python 3, and an OpenCode Native binary for the smoke E2E. OpenCode Native bundles its matching OpenCode server binary beside it.

```sh
make test       # Node plugin tests + Python helper/entrypoint tests
make fetch-opencode   # download pinned native bundle -> bin/opencode-native/
make smoke      # fake-model E2E against ./bin/opencode-native/opencode-native or OPENCODE_NATIVE_BIN
make image      # docker build -t zoro:latest .
make run        # ./run.sh
```

`OPENCODE_NATIVE_BIN=/path/to/opencode-native make smoke` points at a specific bundle. `scripts/fetch-opencode-release.sh cli-rs-v0.1.0-preview.6 arm64 ./bin/opencode-native` downloads and checksum-verifies the same native release bundle the image uses (including its bundled `opencode` server).

## Releases

Zoro pins OpenCode Native through `OPENCODE_NATIVE_REF` in [`Dockerfile`](Dockerfile) and [`.github/workflows/ci.yml`](.github/workflows/ci.yml). The release workflow verifies the tag matches `VERSION` in `scripts/zoro_runtime.py` and attaches a source tarball; the multi-arch image is published to `ghcr.io/tmih06/zoro`.

## Design notes

- Execution is direct inside the container created by `run.sh`.
- OpenCode Native owns the terminal UI, session loop, native tools, skill system, subagent system, shell/file/web workflows, permissions, and config/theme systems.
- `run.sh` creates the host `.zoro/` workspace and mounts it at `/workspace`; scratch is `/tmp/zoro-scratch`.
- OpenCode owns prompt overlay injection (`instructions`), native skill/agent discovery, `experimental.todo`, and theme selection; the zoro plugin only handles guardrails and rolling reports/metrics.
- Metrics come from OpenCode's session API via the zoro plugin (main + descendant subagent sessions).
- Image `PATH` order puts `/usr/local/bin` before `/opt/venv/bin`, so ProjectDiscovery's `httpx` wins over the pip `httpx` console script.
- `zoro-install-assets` refreshes agents/skill/plugin/theme/config before startup, including persistent OpenCode config volumes.

## License

Apache-2.0 (same as OpenCode). Pentest toolchain components retain their own licenses.
