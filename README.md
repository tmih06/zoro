# zoro

Adversarial security-testing overlay for [ompig-slim](https://github.com/tmih06/ompig-slim), packaged as a Go-native PiG extension and a container-first pentest harness.

Loading zoro keeps ompig-slim's normal back-and-forth chat harness and adds a compact authorized-testing prompt overlay, one on-demand methodology skill, native specialist roles with custom system prompts, a single `.zoro/` workspace mounted at `/workspace`, automatic reporting, CLI verification helpers, and safety guardrails.

> **Authorized use only.** Zoro runs real offensive tooling (nmap, sqlmap, nuclei, hydra, …) against the target you name. Point it at systems you own or have written permission to test.

## Architecture

The harness lives inside the container; the host only starts it.

```
host                                  zoro:latest container
────                                  ─────────────────────
./run.sh  ──docker run -it──►  ompig-slim (pinned v0.3.3-beta.776, baked)
  creates $PWD/.zoro/           zoro plugin (Go, pre-installed)
  mounts it at /workspace       pentest toolchain (nmap, nuclei, …)
  ~/.pi in zoro-home volume     .zoro workspace as the working directory
```

The image contains:

- the checksum-verified ompig-slim release binary for `OMPIG_SLIM_REF` (default `v0.3.3-beta.776`),
- the minimal zoro guardrail/report extension binary built against the SDK staged by that release,
- the pentest toolchain (ProjectDiscovery suite, sqlmap, ffuf, hydra, impacket, NetExec, semgrep, trivy, …),
- the native ompig-slim customizations: `--append-system-prompt` overlay, `pentest-*` role prompts, `modelTags`/`modelRoles`/`defaultTools` settings, the `zoro-pentest` skill bundle, subagent enablement, and the `pentest-red` theme,
- `zoro-tool` and `zoro-install-assets` as normal container commands.

### Token-saving contract

- Zoro registers no provider-visible extension tool schemas.
- Native `read`, `bash`, `grep`, `find`, `edit`, `write`, `web_search`, `todo`, `new_subagent`, and `codemode` remain available.
- Scan state and reports are plain JSON/Markdown edited with native file tools.
- Runtime helpers are normal CLI commands executed through native `bash`.
- Methodology is one indexed skill; agents load only the reference needed for the current task.
- Measured first-turn shape is **14,108 system-prompt chars** and **15 native/orchestration tools**.

## Run it

```bash
./run.sh                 # pull image if needed, enter ompig-slim in the container
./run.sh --build         # force rebuild
./run.sh shell           # plain bash inside the container
cd /path/to/work && /path/to/zoro/run.sh
```

`run.sh` immediately creates `.zoro/` in the current directory and bind-mounts that folder at `/workspace`, so the container's working directory and every artifact (`notes/`, `coverage/`, `reports/`, `final-report.*`, …) live directly under your host `.zoro/` folder; use `/tmp/zoro-scratch` only for disposable scratch work. Login state, sessions, and settings persist in the `zoro-home` Docker volume (`~/.pi`); override with `ZORO_HOME_VOL`. Provider API keys present on the host are forwarded into the container.

If a newer GHCR image exists, `run.sh` compares digests and asks before pulling. Set `ZORO_NO_UPDATE_CHECK=1` to skip the check.

When ompig-slim opens, chat normally and name the target plus depth:

```text
target.example, standard depth
```

Depth selects the matching `scan_modes` reference: `quick`, `standard` (default), `deep`, or `diff` (white-box, scoped to a change). The workspace is the mounted `.zoro/` folder itself: the agent records the target/depth in `active.json`, and resuming or restarting in the same folder reuses the same workspace state. Zoro refreshes `final-report.json/.md/.sarif` automatically when workspace state exists and uses `executive-summary.md` when the agent writes one.

## CLI helpers

Native `bash` covers ordinary commands, and `run_in_background: true` covers managed non-blocking jobs. `zoro-tool terminal` uses tmux for persistent interactive processes that need input after spawn, such as SSH, exploit shells, debuggers, msfconsole, or password prompts.

| Surface | Purpose |
| --- | --- |
| `zoro-tool terminal` | Persistent interactive sessions: spawn/send/read/kill/list |
| `zoro-tool scan` | Structured nmap/nuclei/recon-sweep wrapper with parsed output |
| `zoro-tool fetch` | SSRF-guarded external-intel fetch; no redirects, injection-sanitized |
| `zoro-tool verify-sqli` / `verify-ssti` / `verify-path-traversal` / `verify-timing` / `diff-probe` | Controlled exploit verification using baseline-vs-probe differentials |
| `zoro-tool totp` | Generate MFA tokens |
| `zoro-tool report` | Rolling final-report assembler invoked by the extension lifecycle |
| `zoro-install-assets` | Install role prompts, skill references, theme, subagent config, and role settings |
| `$SCAN_DIR/egress/*.json` | Native state declarations for approved public third-party egress endpoints |

`notes/`, `coverage/`, `artifacts/`, `attack-path/`, `signals/`, `candidates/`, `verdicts/`, `degradation/`, `threat-models/`, `egress/`, reports, report revisions/disprovals, and `plan.json` are ordinary JSON/Markdown under the scan directory. `references/coordination/state_files.md` documents their schemas just-in-time, including exact vulnerability and dependency report formats.

## Native roles and custom system prompts

Zoro uses ompig-slim's native dynamic-role system. `zoro-install-assets` copies each role prompt to `~/.pi/agent/prompts/` and merges entries like this into `settings.json`:

```json
{
  "modelRoles": {
    "pentest-recon": "@default"
  },
  "modelTags": {
    "pentest-recon": {
      "name": "Pentest Recon",
      "color": "error",
      "subagent": true,
      "systemPrompt": "/home/agent/.pi/agent/prompts/pentest-recon.md"
    }
  }
}
```

Existing unrelated settings, custom roles, and user-chosen pentest role model assignments are preserved.

| Role | Purpose |
| --- | --- |
| `pentest-recon` | Enumeration and attack-surface mapping |
| `pentest-hunter` | Active vulnerability discovery and exploit proof |
| `pentest-validator` | Independent proof or rejection of hunter candidates |
| `pentest-privesc` | Privilege escalation after initial foothold |
| `pentest-pivot` | Lateral movement and internal-network pivoting |
| `pentest-reporter` | Report authoring, including inline fixes for white-box findings |

Minimal specialist invocation uses `new_subagent` directly:

```js
return await tools.new_subagent({
  prompt: "Recon target.example",
  description: "Map attack surface",
  role: "@pentest-recon",
  tool: ["bash", "read", "write", "edit", "grep", "find", "web_search", "todo", "codemode"],
  run_in_background: false,
});
```

For independent branches, use codemode fan-out/fan-in: `await Promise.all([tools.new_subagent(...), tools.new_subagent(...)])`. Each branch returns the specialist's exact result. Role prompts use native tools plus `zoro-tool` CLI commands; per-role boundaries are prompt-guided rather than a hard runtime sandbox.

## Skill bundle

81 methodology references live under `internal/prompt/assets/skills/`: scan modes, reconnaissance, vulnerability classes, analysis, coordination, custom workflows, frameworks, protocols, technologies, cloud, and tooling.

At runtime `zoro-install-assets` materializes them as one native ompig-slim skill, discovered through ompig-slim's normal skills system and inherited by child agents:

```text
~/.pi/agent/skills/zoro-pentest/SKILL.md
~/.pi/agent/skills/zoro-pentest/references/<category>/<name>.md
```

`SKILL.md` is an index and operating discipline. Agents read only the reference matching the immediate scan mode, vulnerability class, protocol, framework, tool, or state file.

## Scan state and reports

The workspace is the host `.zoro/` folder itself, mounted at `/workspace` in the container. There is no nested session/scan directory: every bucket lives directly at the workspace root with `0700` directories, atomic writes, and symlink refusals.

```text
active.json                  -> { scanId, target, scanMode, startedAt }
notes/ coverage/ egress/ artifacts/ signals/ candidates/ verdicts/
attack-path/ degradation/ threat-models/ reports/ plan.json
executive-summary.md         -> optional agent-written summary source
final-report.json            -> rolling report payload (+ .md, .sarif, metrics)
```

The final report embeds duration, main-session tokens/cost, and accumulated subagent usage parsed from session transcripts. Agents quote reproducible evidence accurately in the guided report files.

## Guardrails

Zoro blocks destructive shell commands and the unsafe native `read` URL branch. Once `active.json` carries the operator-named target (or the first `zoro-tool scan` binds it), it also blocks out-of-scope egress while preserving normal native file, search, edit, shell, and web workflows.

## Layout

```text
run.sh                    host entrypoint: pull image, docker run, attach
Dockerfile                multi-stage bake: ompig-slim + zoro + pentest tools
docker/                   zoro-entrypoint.sh
sandbox/                  tools-apt.txt / tools-pip.txt / tempmail.py
cmd/zoro/                 standalone extension binary
zoro/                     plugin assembly and host adapter
internal/
  store/                  direct workspace state store and bound scan handle
  scope/                  host-scope policy module
  prompt/assets/          overlay.md + role/skill/theme assets installed into ompig-slim
scripts/smoke.py          fake-model E2E for overlay, roles, workspace, reporting
scripts/zoro_runtime.py   dependency-free zoro-tool CLI and report assembler
scripts/agent_assets.py   baked role/skill/theme/settings installer
scripts/fetch-ompig-release.sh
```

## Development

Requires Go and a staged PiG SDK. `make` targets wire in the SDK through a temporary `replace` and remove it afterwards.

```sh
make test       # go vet + Go/Python unit tests
make build      # -> bin/zoro
make validate   # ompig-slim install --validate-only
make smoke      # fake-model E2E against ./bin/ompig-slim or OMPIG_SLIM_BIN
make image      # docker build -t zoro:latest .
make run        # ./run.sh
```

`OMPIG_SLIM_BIN=/path/to/ompig-slim make smoke` points at a specific release binary. `scripts/fetch-ompig-release.sh "$(scripts/bump-ompig.sh --current)" amd64 ./bin/ompig-slim "$HOME/.pi"` downloads and checksum-verifies the same artifact the image uses and stages the SDK.

## Releases and ompig-slim sync

Zoro tracks ompig-slim releases through [`.github/workflows/sync-ompig.yml`](.github/workflows/sync-ompig.yml). It polls stable releases every 6 hours and supports manual runs or `repository_dispatch`.

Every stable ompig-slim version uses a mirror+suffix zoro release:

| ompig-slim | zoro release |
| --- | --- |
| `v0.3.1` | `v0.3.1-zoro.1` |
| `v0.4.0` | `v0.4.0-zoro.1` |
| `v0.4.0` zoro-only rebuild | `v0.4.0-zoro.2` |

The workflow rewrites pins and the plugin version, stages the SDK from the checksum-verified release artifact, verifies unit tests, validation, smoke E2E, amd64 image build, and in-image checks, then commits, tags, re-verifies, publishes the multi-arch image to GHCR, and creates the GitHub release.

```sh
gh workflow run sync-ompig.yml --ref master -f dry_run=true
gh workflow run sync-ompig.yml --ref master -f ompig_ref=v0.4.0
scripts/bump-ompig.sh --current
scripts/bump-ompig.sh v0.4.0 0.4.0-zoro.1
```

## Design notes

- Execution is direct inside the container created by `run.sh`.
- ompig-slim owns the base prompt, native tools, skill system, role system, shell, file, and web workflows.
- `run.sh` creates the host `.zoro/` workspace and mounts it at `/workspace`; scratch is `/tmp/zoro-scratch`.
- ompig-slim owns prompt overlay injection (`--append-system-prompt`), native skill/theme discovery, role settings, and tool defaults; the zoro extension only handles guardrails and rolling reports.
- Metrics come from parsing ompig-slim JSONL transcripts.
- Image `PATH` order puts `/usr/local/bin` before `/opt/venv/bin`, so ProjectDiscovery's `httpx` wins over the pip `httpx` console script.
- `zoro-install-assets` refreshes role prompts/settings and the skill before startup, including persistent `zoro-home` volumes.

## License

Apache-2.0 (same as ompig-slim). Pentest toolchain components retain their own licenses.
