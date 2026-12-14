# zoro

Adversarial security-testing overlay for [ompig-slim](https://github.com/tmih06/ompig-slim) — a Go-native PiG extension plugin, container-first.

Loading zoro keeps ompig-slim's normal back-and-forth chat harness while adding an authorized-pentest overlay — there is no slash command, mode switch, or scan startup trigger. Native ompig-slim tools stay available; zoro adds a compact prompt overlay, one on-demand methodology skill, native specialist roles, an implicit shared scan workspace, automatic reporting, CLI verification helpers, and safety guardrails.

> **Authorized use only.** This plugin runs real offensive tooling (nmap, sqlmap, nuclei, hydra, …) against the target you name. Point it at systems you own or have written permission to test.

## Architecture: thin overlay, not a parallel agent runtime

Zoro is container-first: **the harness itself lives in the container**, so no host-side routing layer ever touches a pentest command.

```
host                                  zoro:latest container
────                                  ─────────────────────
./run.sh  ──docker run -it──►  ompig-slim (pinned v0.3.3-beta.776, baked)
  mounts $PWD at /workspace      zoro plugin (Go, pre-installed)
  ~/.pi in zoro-home volume      pentest toolchain (nmap, nuclei, …)
                                 implicit per-session scan workspace
```

The image is baked with:

- the **official checksum-verified ompig-slim release binary** for the pinned ref (`OMPIG_SLIM_REF`, default **`v0.3.3-beta.776`**),
- the **zoro plugin binary** built against the SDK staged by that exact release binary,
- the **full pentest toolchain** (ProjectDiscovery suite, sqlmap, ffuf, hydra, impacket, NetExec, semgrep, trivy, …),
- managed agent config: refreshed `pentest-*` role prompts and `modelTags`/`modelRoles` settings, the `zoro-pentest` skill bundle, subagents enabled, and the `pentest-red` theme.

### Token-saving contract

The remastered extension follows ompig-slim's tool-selection model instead of shadowing it:

- **0 zoro tools are directly declared** when the extension loads. The previous design exposed 47 zoro tools at once.
- Only **3** zoro tools remain, all deferred in a `zoro` namespace: two validated report constructors and one persistent terminal runtime. They are callable through `codemode` and discoverable through `tool_search` when a model wants a narrow direct loadout. Scan, fetch, verification, and MFA helpers moved to the dependency-free `zoro-tool` CLI executed through native `bash`; egress is scan-state JSON.
- Scan state is plain JSON under the implicit scan workspace shown in the prompt. Notes, coverage, artifacts, attack paths, signals, candidates, verdicts, degradations, threat models, egress declarations, and report revisions use native `read`/`write`/`edit` instead of zoro CRUD tools.
- Native `read`, `bash`, `grep`, `find`, `edit`, `write`, `web_search`, `todo`, `new_subagent`, and `codemode` remain active. Zoro no longer disables them or duplicates them.
- Measured first-turn system prompt fell from **102,333 chars to 14,233 chars**; the zoro overlay itself is ~5 KB because methodology moved behind the skill index.
- Measured declared tools fell from **52 to 15**, and all 15 are native/orchestration tools; zoro-specific direct declarations fell from 47 to 0.
- Specialist delegation now uses ompig-slim v0.3.3 built-ins directly: dynamic `pentest-*` `modelTags` roles, per-role system prompts, `new_subagent`, and `codemode`/`Promise.all` fan-in. Role children receive ompig-slim's narrow native role loadout directly; zoro tools auto-activated by ompig-slim are hidden from provider declarations by the SDK's `PrepareLoadout` hook while remaining callable through `codemode`.
- Methodology is still embedded and complete, but it is installed as one native `zoro-pentest` skill with per-topic references loaded just-in-time (including scan-state JSON schemas).

The trade-off is intentional: runtime/security actions use one extra `codemode` hop, while all ordinary state CRUD stays on ompig-slim's cheaper native file tools and the prompt stays small.

## Run it

```bash
./run.sh                 # pull image if needed, enter ompig-slim in the container
./run.sh --build         # force rebuild
./run.sh shell           # plain bash inside the container
cd /path/to/target && /path/to/zoro/run.sh
```

Your current directory is bind-mounted at `/workspace` — treat it as the read-only target checkout (agents copy to `/tmp/zoro-scratch` to patch/verify). Logins, sessions, and settings persist in the `zoro-home` Docker volume (`~/.pi`); override with `ZORO_HOME_VOL`. Provider API keys present on the host are forwarded into the container.

If a newer image has been published to GHCR since you last pulled, `run.sh` compares digests at startup and asks before pulling it. Set `ZORO_NO_UPDATE_CHECK=1` to skip the check, or `./run.sh --build` to force a local build from this checkout.

When ompig-slim opens, chat normally. There is no scan-start command or mode switch: zoro creates one implicit JSON scan workspace per session and conservatively binds the first operator-named target as scope. Name the target and depth when you want testing to begin:

```
target.example, standard depth
```

Scan depth selects the matching `scan_modes` reference: `quick`, `standard` (default), `deep`, or `diff` (white-box, scoped to a change). Each turn receives zoro's compact prompt section and the native `zoro-pentest` skill entry; no theme, session name, tool loadout, slash command, or scan lifecycle is forced. The same ompig conversation is the scan workspace, and resuming it reuses the same scan state. Zoro writes rolling `final-report.json/.md/.sarif` artifacts automatically when scan state exists and uses the agent-written `executive-summary.md` when present; there is no finish ceremony.

## Deferred zoro tools (3) + native CLI helpers

Only capabilities that genuinely need host extension state remain tools: validated report construction and persistent interactive terminals. They are intentionally **not** direct declarations; call them from `codemode` or load a small subset with `tool_search`. Scanning, external fetches, verification differentials, and TOTP are dependency-free Python subcommands exposed as the normal container CLI `zoro-tool`, so they cost no extension schema or search surface.

| Surface | Purpose |
| --- | --- |
| `create_vulnerability_report` / `create_dependency_report` | File findings with validation, evidence grounding, CVSS scoring, dedupe, and JSON/Markdown rendering |
| `terminal` | Persistent interactive shell for stateful tools |
| `zoro-tool scan` | Structured nmap/nuclei/recon-sweep wrapper with parsed output |
| `zoro-tool fetch` | SSRF-guarded external-intel fetch; no redirects, injection-sanitized |
| `zoro-tool verify-sqli` / `verify-ssti` / `verify-path-traversal` / `verify-timing` / `diff-probe` | Controlled exploit verification using baseline-vs-probe differentials |
| `zoro-tool totp` | Generate MFA tokens |
| `$SCAN_DIR/egress/*.json` | Native state declarations for approved public third-party egress endpoints |

Everything else is native file state: `notes/`, `coverage/`, `artifacts/`, `attack-path/`, `signals/`, `candidates/`, `verdicts/`, `degradation/`, `threat-models/`, `egress/`, report revisions/disprovals, and `plan.json` are ordinary JSON under the scan directory and are handled with `read`/`write`/`edit`. `references/coordination/state_files.md` documents the schemas just-in-time.

Removed duplicates/dead weight: `think`, `thought`, `load_skill`, `python`, `login_and_save_session`, the `/zoro` command, the activation/mode lifecycle, and all file/state CRUD wrappers. Native reasoning, skills, shell execution, file edits, and login-via-curl already cover those paths. `zoro-tool fetch` replaces the old fetch extension because it can enforce the same no-redirect SSRF policy without costing a tool schema; zoro still blocks the unsafe native `read` URL branch.

## Agents

Native ompig-slim v0.3.3 dynamic subagent roles, all sharing the scan-state store:

| Role | Purpose |
| --- | --- |
| `pentest-recon` | Enumeration and attack-surface mapping |
| `pentest-hunter` | Active vulnerability discovery — proves exploitability, doesn't file |
| `pentest-validator` | Independent PoC proof / rejection of hunter candidates |
| `pentest-privesc` | Privilege escalation after initial foothold |
| `pentest-pivot` | Lateral movement / internal-network pivoting |
| `pentest-reporter` | Files reports, including inline fixes for white-box findings |

`zoro --install-assets` writes each role's system prompt under `~/.pi/agent/prompts/` and merges zoro-owned `modelTags.<role>` entries (`subagent: true`, prompt path, display metadata) plus default `modelRoles.<role> = "@default"` assignments into `settings.json`. Existing unrelated settings, custom roles, and user-chosen pentest role model assignments are preserved.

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

For independent branches, use ompig-slim v0.3.3's codemode fan-out/fan-in shape: `await Promise.all([tools.new_subagent(...), tools.new_subagent(...)])`. Each branch returns the specialist's exact result.

The role prompt declares the small role-specific zoro tool set. ompig-slim currently auto-activates extension tools in role children, and runtime `new_subagent` `tool` entries cannot hard-select extension tools. Zoro therefore uses the SDK's built-in `PrepareLoadout` extension point as a thin override: once a mass child activation would declare most zoro tools, those declarations are hidden from the provider while staying active and callable through `codemode`. This preserves the small child prompt and native role runtime; the per-role zoro boundary is prompt-guided rather than a hard runtime sandbox.

## Skills

81 methodology references remain embedded under `assets/skills/`: scan modes, reconnaissance, vulnerability classes, analysis, coordination, custom workflows, frameworks, protocols, technologies, cloud, and tooling.

At runtime they are materialized as one ompig-slim-native skill and contributed through ompig-slim's `resources_discover` extension point (so child agents inherit the same skill entry):

```
~/.pi/agent/skills/zoro-pentest/SKILL.md
~/.pi/agent/skills/zoro-pentest/references/<category>/<name>.md
```

`SKILL.md` is only an index and operating discipline. Agents read just the reference matching the immediate scan mode, vulnerability class, protocol, framework, tool, or state file. This preserves the methodology corpus without putting it in every prompt.

## Scan state & reports

Per-scan state lives under `<workspace>/.zoro/sessions/<session-key>/` (key derived from the ompig-slim transcript identity; resuming the same session reuses its interrupted scan). State directories are `0700` with atomic writes and symlink refusals:

```
active.json                  -> { scanId, dir, target, scanMode, sandboxed, startedAt }
scans/<scanId>/
  notes/ coverage/ egress/ artifacts/ signals/ candidates/ verdicts/
  attack-path/ degradation/ plan.json
  threat-models/<slug>.json
  reports/vuln-NNNN.json     -> filed report (+ vuln-NNNN.md sibling; CVSS v3.1 computed)
  executive-summary.md       -> optional agent-written summary source
  final-report.json          -> automatic rolling report payload (+ .md, .sarif; includes metrics)
```

The automatic final report embeds duration, main-session tokens/cost, and accumulated subagent usage parsed from session transcripts. Evidence grounding is fed by a `tool_result` hook that captures recent bash/scan/terminal output into `raw-output/` — filed evidence must quote it verbatim.

## Guardrails

Zoro always blocks destructive shell commands and the unsafe native `read` URL branch; once the operator-named target is bound, it also blocks out-of-scope egress. Unlike the old design, it does **not** block native ompig-slim file/search/edit/web tools generally; zoro is an overlay over the host harness, not a replacement for it.

## Layout

```
run.sh                  host entrypoint: pull image, docker run, attach
Dockerfile              multi-stage bake: ompig-slim@v0.3.3-beta.776 + zoro + pentest tools
docker/                 zoro-entrypoint.sh
sandbox/                tools-apt.txt / tools-pip.txt / tempmail.py
cmd/zoro/               standalone extension binary
zoro/                   plugin assembly: Extension factory and host adapter
internal/
  tools/                3 deferred runtime/report handlers over the dispatch seam
  store/                .zoro scan-workspace store + bound Scan handle
  report/               typed report module, validation, transitions, renderers, CVSS/CWE
  scope/                host-scope policy module
  evidence/             evidence capture/retention/grounding
  executor/             persistent terminal pool
  session/              per-session scoping + agent-dir resolution
  prompt/               compact overlay builder + embedded skill/role/theme assets
  params/               leaf helpers
scripts/smoke.py        fake-model E2E for overlay/deferred tools/native roles/workspace/reporting
scripts/zoro_runtime.py dependency-free zoro-tool CLI implementation
scripts/fetch-ompig-release.sh
```

## Development

Requires Go and a staged PiG SDK (any ompig-slim run stages one under `~/.pi/state/pigsdk/`; `make` targets wire it in via a temporary `replace` and remove it afterwards):

```sh
make test       # go vet + unit tests
make build      # -> bin/zoro
make validate   # ompig-slim install --validate-only
make smoke      # fake-model E2E against ./bin/ompig-slim or OMPIG_SLIM_BIN
make image      # docker build -t zoro:latest .
make run        # ./run.sh
```

`OMPIG_SLIM_BIN=/path/to/ompig-slim make smoke` points at a specific release binary. `scripts/fetch-ompig-release.sh "$(scripts/bump-ompig.sh --current)" amd64 ./bin/ompig-slim "$HOME/.pi"` downloads and checksum-verifies the same artifact the image uses and stages the SDK.

## Releases & ompig-slim sync automation

Zoro tracks ompig-slim releases automatically via [`.github/workflows/sync-ompig.yml`](.github/workflows/sync-ompig.yml). It polls the latest stable ompig-slim release every 6 hours; manual runs and an optional `repository_dispatch` trigger are also supported.

Every new stable ompig-slim version cuts a matching zoro release using a mirror+suffix scheme:

| ompig-slim | zoro release |
| --- | --- |
| `v0.3.1` | `v0.3.1-zoro.1` |
| `v0.4.0` | `v0.4.0-zoro.1` |
| `v0.4.0` (zoro-only rebuild) | `v0.4.0-zoro.2` |

On a new version the workflow rewrites every pin and the plugin version, stages the SDK from the checksum-verified release artifact, verifies the result (unit tests, validate, smoke E2E, amd64 image build + in-image checks), then commits, tags, re-verifies the tagged commit, publishes the multi-arch image to GHCR, and creates the GitHub release.

```sh
gh workflow run sync-ompig.yml --ref master -f dry_run=true
gh workflow run sync-ompig.yml --ref master -f ompig_ref=v0.4.0
scripts/bump-ompig.sh --current
scripts/bump-ompig.sh v0.4.0 0.4.0-zoro.1
```

## Design notes

- **No Docker routing layer.** Execution is direct; the container created by `run.sh` is the boundary.
- **ompig-slim remains the tool owner.** Zoro customizes behavior through extension points rather than replacing the base prompt, native tools, native skill system, or ordinary shell/file/web workflows.
- **State root `.zoro/`**, scratch `/tmp/zoro-scratch`, target mount `/workspace`.
- **No scan lifecycle ceremony.** There is no start/finish scan tool; the session owns one scan workspace, shutdown closes zoro terminals, and final-report artifacts are refreshed automatically.
- **Metrics** come from parsing ompig-slim JSONL transcripts.
- **`NormalizePath`** applies UUID/OID segment rules before the numeric rule.
- **Image `PATH` order** puts `/usr/local/bin` before `/opt/venv/bin`, so ProjectDiscovery's `httpx` wins over the pip `httpx` console script.
- The extension self-installs native role prompts/settings and the `zoro-pentest` skill before startup; obsolete zoro-owned typed-agent files are removed rather than preserved as duplicate definitions.

## License

Apache-2.0 (same as ompig-slim). Pentest toolchain components retain their own licenses.
