# zoro

Adversarial security-testing mode for [ompig-slim](https://github.com/tmih06/ompig-slim) — a Go-native PiG extension plugin, container-first.

`/zoro` toggles a full autonomous pentest session inside the harness: a dedicated root-agent system prompt, 47 scan tools, 80 methodology skills, and specialist subagents for recon, hunting, validation, privesc, pivoting, and reporting — sharing one file-backed scan-state store.

> **Authorized use only.** This plugin runs real offensive tooling (nmap, sqlmap, nuclei, hydra, …) against the target you name. Point it at systems you own or have written permission to test.

## Architecture: one container, everything inside

Zoro is container-first by design: **the harness itself lives in the container**, so no host-side routing layer ever touches a pentest command.

```
host                                  zoro:latest container
────                                  ─────────────────────
./run.sh  ──docker run -it──►  ompig-slim (pinned v0.3.2, baked)
  mounts $PWD at /workspace      zoro plugin (Go, pre-installed)
  ~/.pi in zoro-home volume      pentest toolchain (nmap, nuclei, …)
                                 /zoro <target>  →  scan starts here
```

The image is baked at build time with, in one place:

- the **official checksum-verified ompig-slim release binary** for the pinned ref (`OMPIG_SLIM_REF`, default **`v0.3.2`** — the latest ompig-slim release; bump the build-arg to move),
- the **zoro plugin binary** built against the SDK staged by that exact release binary and pre-installed (`ompig-slim install /opt/zoro/zoro` at image build),
- the **full pentest toolchain** (ProjectDiscovery suite, sqlmap, ffuf, hydra, impacket, NetExec, semgrep, trivy, …; data-driven via `sandbox/tools-apt.txt` + `sandbox/tools-pip.txt`),
- baked agent config: `pentest-*` specialist definitions, subagents enabled, the `pentest-red` theme.

Inside the container there is no docker hop: `bash`/`terminal`/`python` execute directly, exactly like a local harness. The mode guardrails port over as a `tool_call` hook (allowlisted tools only while pentest mode is on, `pentest-*` agents only, destructive-command blocks, egress-scope checks).

## Run it

```bash
./run.sh                 # pull image if needed, enter ompig-slim in the container
./run.sh --build         # force rebuild
./run.sh shell           # plain bash inside the container
cd /path/to/target && /path/to/zoro/run.sh
```

Your current directory is bind-mounted at `/workspace` — treat it as the read-only target checkout (agents copy to `/tmp/zoro-scratch` to patch/verify). Logins, sessions, and settings persist in the `zoro-home` Docker volume (`~/.pi`); override with `ZORO_HOME_VOL`. Provider API keys present on the host are forwarded into the container.

If a newer image has been published to GHCR since you last pulled, `run.sh` compares digests at startup and **asks** (`Pull update now? [y/N]`, default no) before pulling it; answering no uses your existing local image. Set `ZORO_NO_UPDATE_CHECK=1` to skip the check entirely, or `./run.sh --build` to force a local build from this checkout instead.

Then, inside ompig-slim:

```
/zoro <target> [depth]   # start scanning immediately
/zoro                    # toggle on — target named in next message
/zoro                    # toggle off
```

Scan depth selects a `scan_modes` skill: `quick`, `standard` (default), `deep`, `diff` (white-box, scoped to a change).

On activation zoro: installs the pentest system prompt (root-agent orchestration; the root delegates all target-touching work), activates the 47 scan tools, switches to the `pentest-red` theme, shows a `◆ ZORO v<version>` status segment (with cumulative token total), and names the session `pentest: <target>`. The first prompt after activation becomes the scan target; an interrupted scan (active record without `ended.json`) resumes in place.

## Tools (47, inactive until pentest mode is on)

| Tool | Purpose |
| --- | --- |
| `think` / `thought` | Structured reasoning scratchpad |
| `load_skill` | Pull a skill's body inline |
| `create_note` / `list_notes` / `get_note` / `update_note` / `delete_note` | Shared scan scratchpad |
| `record_coverage` / `update_coverage` / `list_coverage` | Coverage ledger — what was assessed and how it closed |
| `record_degradation` / `list_degradation` | Track partial/failed coverage with reason codes |
| `get_threat_model` / `save_threat_model` / `amend_threat_model` | Shared threat model per target |
| `create_vulnerability_report` / `create_dependency_report` | File findings (dynamic PoC / pinned-CVE) with claim-consistency gates |
| `update_vulnerability_report` / `list_reports` / `get_report` / `disprove_report` | Revise, review, retire filed findings |
| `record_candidate` / `submit_verdict` | Hunter→validator handoff — candidates and PoC verdicts |
| `record_signal` / `list_signals` / `ack_signal` | Cross-agent signal bus |
| `record_artifact` / `list_artifacts` | Evidence ledger — credentials, tokens, object refs |
| `record_attack_hop` / `get_attack_path` | Attack-path graph for chained exploits |
| `update_plan` / `get_plan` | Shared scan task decomposition (scope-validated) |
| `scan` | Structured nmap/nuclei/recon-sweep wrapper with parsed output |
| `terminal` / `python` | Persistent interactive shell + scripting (in-container) |
| `fetch_url` | SSRF-guarded, injection-sanitized web fetch (no redirects) |
| `register_egress` / `list_egress` | Declare third-party infra endpoints (proxies, list sources, OOB validators) the bash scope guard allows |
| `login_and_save_session` / `totp` | Login capture is a fail-closed stub (no browser in image — use bash + curl); `totp` generates MFA tokens |
| `verify_sqli` / `verify_ssti` / `verify_path_traversal` / `verify_timing` / `diff_probe` | Class-specific exploit verifiers (baseline-vs-probe differentials) |
| `finish_scan` | Close the scan, write `final-report.json/.md/.sarif` (gated on open follow-ups / unfiled proof unless `force`) |

## Agents

Native ompig-slim subagent types (Markdown in `~/.pi/agent/agents/`, baked into the image; the plugin also installs them on activation if missing), spawned via the `Agent` tool with `subagent_type`, all sharing the scan state store:

| Agent | Role |
| --- | --- |
| `pentest-recon` | Enumeration and attack-surface mapping |
| `pentest-hunter` | Active vulnerability discovery — proves exploitability, doesn't file |
| `pentest-validator` | Independent PoC proof / rejection of hunter candidates (baseline controls mandatory) |
| `pentest-privesc` | Privilege escalation after initial foothold |
| `pentest-pivot` | Lateral movement / internal-network pivoting |
| `pentest-reporter` | Files the report (with inline fix for white-box) |

The root agent orchestrates only — it delegates all target-touching work to subagents and tracks coverage. Subagents are enabled by the baked `subagents.json`; specialist sessions resolve to the owner's scan store via transcript ancestry, so parallel ompig-slim sessions never cross-contaminate.

## Skills

80 methodology skills under `assets/skills/`, embedded in the plugin binary and loaded on demand via `load_skill`: `scan_modes` (quick/standard/deep/diff), `reconnaissance`, 32 `vulnerabilities` classes, `analysis`, `coordination`, `custom`, `frameworks` (django/fastapi/nestjs/nextjs), `protocols` (graphql/oauth), `technologies`, `cloud` (kubernetes), and `tooling` (nmap, nuclei, sqlmap, ffuf, httpx, katana, semgrep, subfinder, naabu, hurl, hypothesis, agent browser, proxies, tempmail, tool recovery).

## Scan state & reports

Per-scan state lives under `<workspace>/.zoro/sessions/<session-key>/` (key derived from the ompig-slim transcript identity; resuming the same session reuses its interrupted scan). State directories are `0700` with atomic writes and symlink refusals:

```
active.json                  -> { scanId, dir, target, scanMode, sandboxed, startedAt }
scans/<scanId>/
  notes/ coverage/ egress/ artifacts/ signals/ candidates/ verdicts/
  attack-path/ degradation/ plan.json
  threat-models/<slug>.json
  reports/vuln-NNNN.json     -> filed report (+ vuln-NNNN.md sibling; CVSS v3.1 computed)
  final-report.json          -> finish_scan payload (+ .md, .sarif; includes metrics)
```

`finish_scan` embeds duration, main-session tokens/cost, and accumulated subagent usage parsed from session transcripts. Evidence grounding for reports is fed by a `tool_result` hook that captures recent bash/scan/python/terminal output into `raw-output/` — filed evidence must quote it verbatim.

## Layout

```
run.sh                  host entrypoint: pull image, docker run, attach
Dockerfile              multi-stage bake: ompig-slim@v0.3.2 + zoro + pentest tools
docker/                 zoro-entrypoint.sh
sandbox/                tools-apt.txt / tools-pip.txt / tempmail.py (pentest toolchain)
cmd/zoro/               standalone extension binary (main)
zoro/                   plugin assembly: Extension factory, /zoro toggle, host adapter
internal/
  mode/                 activation lifecycle module (one registry: activate/prompt/guard)
  tools/                47 tool handlers over the dispatch seam (Call/registrar) + totp
  store/                .zoro store lifecycle + bound Scan handle (invariants inside)
  report/               typed report module (shape, validation, transitions, renderers, CVSS/CWE)
  scope/                host-scope policy module (extraction + classification + verdicts)
  evidence/             evidence module: capture/retention/grounding + proof vocabulary
  executor/             execution module: Executor interface, real adapter, terminal pool
  session/              per-session scoping (transcript ancestry) + BindScope
  prompt/               system-prompt builder + embedded skills/agents/theme assets
  params/               leaf helpers (param accessors, timestamps, truncation)
assets live in internal/prompt/assets/ (skills/, agents/, themes/, prompt_template.txt)
scripts/smoke.py        fake-model E2E (activation → guard → gate → report → finish)
scripts/fetch-ompig-release.sh
                         checksum-verified release-artifact downloader + SDK stager
```

## Development

Requires Go and a staged PiG SDK (any ompig-slim run stages one under `~/.pi/state/pigsdk/`; `make` targets wire it in via a temporary `replace` and remove it afterwards, like ompig-slim's own `extensions/herdr`):

```sh
make test       # go vet + unit tests (CVSS vectors, guards, store, prompt)
make build      # -> bin/zoro (standalone extension binary)
make validate   # ompig-slim install --validate-only (source + binary)
make smoke      # fake-model E2E against OMPIG_SLIM_BIN (default ./bin/ompig-slim or PATH)
make image      # docker build -t zoro:latest .
make run        # ./run.sh
```

`OMPIG_SLIM_BIN=/path/to/ompig-slim make smoke` — point it at the pinned v0.3.2 release binary. `scripts/fetch-ompig-release.sh "$(scripts/bump-ompig.sh --current)" amd64 ./bin/ompig-slim` downloads and checksum-verifies the same artifact the image uses; pass `arm64` on ARM Linux. Add a fourth argument such as `$HOME/.pi` when you also need the script to stage the PiG SDK.

## Releases & ompig-slim sync automation

Zoro tracks ompig-slim releases automatically via [`.github/workflows/sync-ompig.yml`](.github/workflows/sync-ompig.yml). It polls the latest **stable** ompig-slim release every 6 hours (prereleases like `v0.3.1-beta.*` are ignored); manual runs and an optional `repository_dispatch` trigger from ompig-slim's own automation are also supported.

Every new stable ompig-slim version — major, minor, **or patch** — cuts a matching zoro release, using a mirror+suffix scheme:

| ompig-slim | zoro release |
| --- | --- |
| `v0.3.1` | `v0.3.1-zoro.1` |
| `v0.4.0` | `v0.4.0-zoro.1` |
| `v0.4.0` (zoro-only rebuild) | `v0.4.0-zoro.2` |

On a new version the workflow rewrites every pin (Dockerfile `OMPIG_SLIM_REF`, CI env, docs) and the plugin `Version` via `scripts/bump-ompig.sh`, downloads the checksum-verified release artifact and uses it to stage the SDK, verifies the result (unit tests, validate, smoke E2E, amd64 image build + in-image checks — nothing is published if any of these fail), then commits, tags, re-verifies the tagged commit with the full CI workflow, publishes the multi-arch image to GHCR (`:latest` + `:<version>`), and creates the GitHub release. Each poll considers only the newest stable release, and if a run ever dies after tagging, the next scheduled run detects the missing image/release and re-dispatches just those pieces.

```sh
# manual sync check / forced sync
gh workflow run sync-ompig.yml --ref master -f dry_run=true          # detect + verify only
gh workflow run sync-ompig.yml --ref master -f ompig_ref=v0.4.0      # sync to a specific ref
scripts/bump-ompig.sh --current                                      # prints the pinned ref
scripts/bump-ompig.sh v0.4.0 0.4.0-zoro.1                            # local pin+version bump
```

## Design notes

Complete port: all 47 tools, 6 agents, 80 skills, prompt template, state store, CVSS/CWE/TOTP, report+SARIF renderers, and the guardrails, with these deliberate deltas:

- **No Docker routing layer.** Execution is direct (`exec.go`); the container created by `run.sh` on the host is the boundary.
- **State root `.scan/` → `.zoro/`**, scratch `/scratch` → `/tmp/zoro-scratch`, target mount `/workspace` is the operator's checkout bind-mounted from wherever you ran `run.sh`.
- **Theme restore on deactivate is dropped** (the SDK exposes no current-theme getter); status line is a plain `setStatus` segment (`◆ ZORO …`) instead of omp's segment surgery.
- **Metrics** come from parsing ompig-slim JSONL transcripts (same usage shapes as omp) instead of omp's `getUsageStatistics`.
- **`NormalizePath`** applies UUID/OID segment rules before the numeric rule (the TS numeric-first order mangled UUIDs starting with digits).
- **`BoundOutput`** keeps the TS timeout/binary rules; the minified-JS dense-preview branch is not ported.
- **Image `PATH` order** puts `/usr/local/bin` before `/opt/venv/bin`, so ProjectDiscovery's `httpx` wins over the pip `httpx` console script of the same name (the reverse order shadows it with the pip build; venv-only tools like `semgrep` still resolve).
- **Host disk:** building/loading this ~3 GB image needs roughly 10 GB free on the partition holding Docker's containerd content store (`/var/lib/containerd` by default) — export unpacks layers there. On the original dev host that 46 GB `/` was full, so verification used `docker buildx build --output type=tar,dest=~/zoro-image.tar` (streams to the large `/home` partition) plus a user-namespace chroot of the extracted rootfs. If `docker build` fails with `no space left on device` during export, free space on `/` or move containerd's root (`--root` in its config) onto a larger partition, then re-run `./run.sh`.
- The extension also **self-installs its baked assets** (agents, theme, `subagents.json` — only when absent) so it works when installed on a bare ompig-slim without the container.

## License

Apache-2.0 (same as ompig-slim). Pentest toolchain components retain their own licenses.
