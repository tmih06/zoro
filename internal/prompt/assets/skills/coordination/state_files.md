---
name: state_files
description: Scan-state JSON file layout and schemas — use native read/write/edit instead of state-management tools
---

# Scan state files

The workspace root is the current working directory (`/workspace` in the container, backed by the host's `.zoro/` folder); `$SCAN_DIR` refers to that directory. The root agent MUST include `$SCAN_DIR` in every specialist prompt; specialists must use that exact directory and must not infer another workspace.

Use ompig-slim's native `read`, `write`, and `edit` for these files. Keep JSON valid and use ISO UTC timestamps like `2026-01-02T15:04:05.000Z`. Use unique lowercase IDs matching `[a-z0-9][a-z0-9_-]*` (candidate files are the exception: their class prefix is uppercase); include a short random or timestamp suffix when parallel agents may write the same bucket. Before editing an existing entry, read it first and preserve its `history`/revision data.

Zoro pre-creates these directories when the workspace is created:

```text
$SCAN_DIR/
  notes/          observations, hypotheses, findings notes
  coverage/       surface/risk closure ledger
  artifacts/      credentials, tokens, object references
  attack-path/    directed exploit/privilege/path hops
  signals/        reactive discoveries for the root
  candidates/     unproven vulnerability candidates
  verdicts/       validator decisions
  degradation/    honest scan limitations
  threat-models/  shared target models and amendments
  reports/        filed findings, one JSON plus one Markdown per report
  egress/         public third-party proxy/OOB egress declarations
  active.json     workspace metadata: target, scanMode, startedAt, scanId
  executive-summary.md  optional operator-facing final summary source
```

`active.json` carries workspace metadata and is read by the scope guard and rolling reports. Keep `target` and `scanMode` current when the operator names them; omit unknown fields.

## Core rules

1. One fact or object per JSON file. Do not append multiple objects to one file.
2. Set `agent` to your role/session label when known (`root`, `pentest-recon`, `pentest-hunter`, `pentest-validator`, `pentest-privesc`, `pentest-pivot`, or `pentest-reporter`).
3. Prefer editing an existing coverage/report/candidate entry over writing a duplicate.
4. Every `needs_follow_up`, `ruled_out`, or `not_applicable` coverage closure needs concrete evidence.
5. Zoro automatically parses these files into rolling `final-report.*` artifacts. Invalid JSON is ignored, so validate mentally before writing and reread important files afterward. If `executive-summary.md` exists in the scan root, its text becomes the final report executive summary.
6. Use native file tools only for data. Runtime helpers are container commands: `zoro-tool scan|fetch|terminal|verify-sqli|verify-ssti|verify-path-traversal|verify-timing|diff-probe|totp`; zoro invokes `zoro-tool report` automatically. Reports are also native files. Use `bash` with `run_in_background: true` for ordinary non-blocking jobs and `zoro-tool terminal` only for post-spawn interactive stdin.

## Notes — `notes/<note-id>.json`

```json
{
  "id": "note-login-rce-proof",
  "title": "Remote shell proof on login",
  "content": "Command execution proof: uid=33(www-data) ...",
  "category": "findings",
  "tags": ["rce", "login"],
  "agent": "pentest-hunter",
  "createdAt": "2026-01-02T15:04:05.000Z",
  "updatedAt": "2026-01-02T15:04:05.000Z"
}
```

`category`: `general`, `findings`, `methodology`, `questions`, or `assets`. A `findings` note containing concrete proof must eventually have a matching report; otherwise it remains disclosed as an unfinished gap in the rolling final report.

## Coverage — `coverage/<coverage-id>.json`

```json
{
  "id": "cov-post-login-sqli",
  "surface": "POST /login",
  "riskArea": "sqli",
  "outcome": "no_issue_found",
  "evidence": "Baseline and tautology probes matched; no SQL error or extracted data.",
  "agent": "pentest-hunter",
  "createdAt": "2026-01-02T15:04:05.000Z",
  "updatedAt": "2026-01-02T15:04:05.000Z",
  "history": []
}
```

`outcome`: `reported`, `no_issue_found`, `ruled_out`, `not_applicable`, or `needs_follow_up`. When updating an entry, append the prior `{outcome,evidence,at,agent}` object to `history` before replacing the current outcome/evidence.

## Artifacts — `artifacts/<artifact-id>.json`

```json
{
  "id": "art-user-alice-id",
  "kind": "object_ref",
  "value": "12345",
  "source": "GET /api/me response",
  "scope": "alice user id",
  "agent": "pentest-recon",
  "createdAt": "2026-01-02T15:04:05.000Z"
}
```

`kind`: `credential`, `object_ref`, `session`, `token`, `key`, or `other`. Use these for credentials, session material, tenant/user IDs, and object references that other agents should replay. Do not write secrets into notes when an artifact entry is the precise shared reference.

## Attack path — `attack-path/<hop-id>.json`

```json
{
  "id": "hop-login-rce-to-www-data",
  "from": "POST /login command injection",
  "to": "www-data shell",
  "via": "exploit",
  "evidence": "uid=33(www-data) in note-login-rce-proof",
  "agent": "pentest-privesc",
  "createdAt": "2026-01-02T15:04:05.000Z"
}
```

Use one file per directed transition. Chain initial access, credentials, privilege, pivot, and objective impact.

## Signals — `signals/<signal-id>.json`

```json
{
  "id": "sig-admin-upload",
  "kind": "new_endpoint",
  "detail": "POST /admin/upload accepts multipart form data",
  "suggested_action": "Dispatch hunter for file-upload bypass",
  "acked": false,
  "agent": "pentest-recon",
  "createdAt": "2026-01-02T15:04:05.000Z"
}
```

`kind`: `new_endpoint`, `new_param`, `auth_required`, `error`, or `info`. The root reads unacked signals and edits `acked` to `true` after dispatching or dismissing them.

## Candidates — `candidates/<CLASS>-NN.json`

```json
{
  "id": "XSS-01",
  "class": "XSS",
  "status": "pending",
  "witness": {
    "render_context": "html body",
    "encoding_observed": "none",
    "witness_payload": "<script>alert(1)</script>"
  },
  "evidence_refs": ["note-search-reflection"],
  "created_by": "pentest-hunter",
  "createdAt": "2026-01-02T15:04:05.000Z",
  "updatedAt": "2026-01-02T15:04:05.000Z"
}
```

`class`: `INJECTION`, `XSS`, `AUTH`, `AUTHZ`, `SSRF`, or `MISC`. Required witness fields:

- `INJECTION`: `slot_type`, `sanitization_observed`, `concat_occurrences`, `witness_payload`, `mismatch_reason`
- `XSS`: `render_context`, `encoding_observed`, `witness_payload`
- `AUTH`: `source_endpoint`, `vulnerable_code_location`, `missing_defense`, `exploitation_hypothesis`, `suggested_exploit_technique`
- `AUTHZ`: `role_context`, `guard_evidence`, `side_effect`, `minimal_witness`
- `SSRF`: `target_url`, `callback_received`, `redirect_chain`, `server_side_proof`
- `MISC`: `observed_behavior`, `expected_behavior`, `impact`

`status`: `pending`, `exploited`, `blocked`, or `false_positive`. The validator edits the candidate status when writing the verdict.

## Verdicts — `verdicts/<verdict-id>.json`

```json
{
  "id": "verdict-XSS-01",
  "candidate_id": "XSS-01",
  "verdict": "confirmed",
  "poe_level": 3,
  "baseline_control": "Benign input rendered as inert text with no script execution.",
  "what_we_tried": "",
  "agent": "pentest-validator",
  "createdAt": "2026-01-02T15:04:05.000Z"
}
```

`verdict`: `confirmed`, `rejected`, or `inconclusive`. Confirmed requires `poe_level` 3-4 and a baseline control. Rejected or inconclusive requires `what_we_tried`.

## Degradation — `degradation/<degradation-id>.json`

```json
{
  "id": "deg-nuclei-rate-limit",
  "reason": "rate_limited",
  "detail": "Nuclei template coverage stopped after repeated 429 responses.",
  "agent": "pentest-recon",
  "createdAt": "2026-01-02T15:04:05.000Z"
}
```

`reason`: `agent_timeout`, `tool_error`, `endpoint_unreachable`, `auth_failed`, `rate_limited`, `scope_excluded`, `sast_failed`, `reconciliation_failed`, or `report_omitted`.

## Threat models — `threat-models/<slug>.json`

The slug is lowercase alphanumeric plus dashes; for example `https://example.com/login` becomes `example-com-login`.

```json
{
  "target": "https://example.com/login",
  "model": "# Threat model\n\nAssets, actors, trust boundaries, abuse paths...",
  "agent": "pentest-recon",
  "updatedAt": "2026-01-02T15:04:05.000Z",
  "amendments": []
}
```

To amend rather than replace, edit the file and append:

```json
{"agent":"pentest-hunter","at":"2026-01-02T15:04:05.000Z","text":"Correction with concrete evidence."}
```

## Egress — `egress/<egress-id>.json`

Declare only public third-party infrastructure that the scan may contact for proxying or out-of-band validation. This is never target scope. Malformed, internal, loopback, private, or metadata hosts are ignored by the scope guard even if written here.

```json
{
  "id": "egress-proxy-1",
  "host": "proxy.example.net",
  "purpose": "proxy",
  "agent": "root",
  "createdAt": "2026-01-02T15:04:05.000Z"
}
```

`host` is one hostname or IP, not a URL or comma-separated list. `purpose` should name the concrete use (`proxy`, `proxy_list_source`, or `oob_validator`).

## Reports — `reports/<report-id>.json` and `.md`

File reports with native `write`/`edit`: choose the next unused `vuln-NNNN` or `dep-NNNN` id, write both JSON and a human-readable Markdown sibling, then reread the JSON to catch malformed output. Before filing, read existing reports and revise an existing entry rather than creating a duplicate. You are responsible for honest CVSS v3.1 scoring, evidence quality, dedupe, and schema completeness; no tool validates them for you.

Dynamic report minimum shape:

```json
{
  "id": "vuln-0001",
  "findingClass": "dynamic",
  "agent": "pentest-reporter",
  "createdAt": "2026-01-02T15:04:05.000Z",
  "updatedAt": "2026-01-02T15:04:05.000Z",
  "title": "SQL injection in login",
  "description": "What is vulnerable and where.",
  "severity": "high",
  "impact": "Concrete attacker impact.",
  "target": "example.com",
  "technical_analysis": "Why the exploit works.",
  "poc_description": "Steps to reproduce.",
  "poc_script_code": "curl ...",
  "remediation_steps": "Specific fix.",
  "evidence": "Exact output proving exploitation.",
  "assumptions": "Explicit assumptions.",
  "counterevidence": "Negative/control evidence ruled out.",
  "confidence": "high",
  "confidence_rationale": "Why this confidence is justified.",
  "severity_change_conditions": "What evidence would change the rating.",
  "fix_effort": "low",
  "cvss": 7.5,
  "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
  "cvss_breakdown": {
    "attack_vector": "N", "attack_complexity": "L", "privileges_required": "N",
    "user_interaction": "N", "scope": "U", "confidentiality": "H",
    "integrity": "N", "availability": "N"
  },
  "endpoint": "/login",
  "method": "POST",
  "cve": null,
  "cwe": "CWE-89",
  "verification_method": "baseline versus tautology probe",
  "code_locations": [],
  "http_exchange_ids": [],
  "revisions": [],
  "status": "confirmed"
}
```

`fix_effort`: `trivial`, `low`, `medium`, or `high`. `confidence`: `high`, `medium`, or `low`; non-high confidence requires `confidence_rationale`. CVSS breakdown letters use v3.1 metric abbreviations. Compute the base score/vector from the breakdown yourself and keep `cvss`, `cvss_vector`, and `severity` consistent. `verification_method`: `exploited`, `time_based`, `data_extracted`, `callback_received`, `error_based`, `state_changed`, `reflected`, or `manual_verified`. For white-box findings, populate `code_locations` with objects such as `{ "file": "app/login.go", "start_line": 10, "fix_before": "...", "fix_after": "..." }`; paths must be target-relative.

Evidence discipline that constructors used to enforce, now your responsibility:

- Required dynamic fields are `title`, `description`, `impact`, `target`, `technical_analysis`, `poc_description`, `poc_script_code`, `remediation_steps`, `evidence`, `assumptions`, `counterevidence`, `severity_change_conditions`, `confidence`, `fix_effort`, and the complete 8-metric `cvss_breakdown`.
- Evidence must be demonstrated, not simulated, hypothetical, mocked, or merely likely to work. Hypotheses belong in notes/candidates.
- `reflected` alone cannot prove SSRF, command/code injection, SQLi, authz, path traversal, deserialization, or other server-side-effect classes; use data returned, state change, callback, or differential timing.
- `confidentiality:H` requires extracted sensitive data or proven RCE/SQLi; `integrity:H` requires demonstrated state change; `availability:H` requires demonstrated crash/outage/resource exhaustion/code execution.
- SQLi needs SQL-native proof (SQL error, UNION/select output, database metadata, sqlmap evidence), not merely generic shell output caused by another bug.
- Any `fix_after` requires `fix_verification` covering security closure, bypass review, preserved behavior, and whether each check was executed or only reasoned.

Dependency reports use the same core identity/severity/target/evidence fields but omit dynamic PoC fields. Add or change these fields:

```json
{
  "id": "dep-0001",
  "findingClass": "dependency_cve",
  "cve": "CVE-2021-23337",
  "dependency_metadata": {
    "package_name": "lodash",
    "installed_version": "4.17.20",
    "advisory_cvss": 7.2,
    "package_ecosystem": "npm",
    "manifest_path": "package-lock.json",
    "contextual_cvss_breakdown": {
      "attack_vector": "N", "attack_complexity": "L", "privileges_required": "N",
      "user_interaction": "N", "scope": "U", "confidentiality": "N",
      "integrity": "H", "availability": "N"
    },
    "contextual_cvss_score": 7.5,
    "contextual_cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
    "contextual_cvss_reasoning": "The vulnerable function is reachable in request parsing because ...",
    "reachability": "reachable_call_path",
    "fixed_version": "4.17.21"
  }
}
```

Dependency CVE reports do not require dynamic exploitation evidence, but they do require title, description, impact, target, technical_analysis, remediation_steps, evidence, assumptions, the verified CVE, manifest path, installed version, advisory evidence, reachability analysis, advisory CVSS, and contextual CVSS breakdown/score/vector/reasoning. Valid `reachability` values are `not_imported`, `imported`, `vulnerable_symbol_used`, `reachable_call_path`, and `unknown`.

To revise a report, edit the JSON and append a revision:

```json
{"at":"2026-01-02T15:04:05.000Z","agent":"pentest-reporter","reason":"title polish","fields":["title"]}
```

To disprove or supersede a report, edit `status` to `disproven` or `superseded`, set `status_reason`, and set `superseded_by` when applicable. Also update the Markdown sibling.
