package tools

// Remaining shared-state tools: artifacts, attack path, plan, signals,
// candidates/verdicts, degradation, egress, thought, totp, login stub.

import (
	"errors"
	"fmt"
	"github.com/tmih06/zoro/internal/params"
	"github.com/tmih06/zoro/internal/store"
	"strings"
)

func regArtifactsPlanSignals(reg registrar) {
	reg.ScanTool("record_artifact", "Record Artifact", `Record a harvested item of value for later replay: a credential, session token, API key, or object reference (user id, tenant id, UUID).

Deduped on kind+value+scope. Hunters replay sibling artifacts for BOLA/IDOR sweeps and low-priv tokens on admin routes — burying them in notes loses them.`,
		objSchema(map[string]any{
			"kind":   enumProp("credential | object_ref | session | token | key | other", "credential", "object_ref", "session", "token", "key", "other"),
			"value":  sProp("The value: password, hash, JWT, cookie, UUID, numeric id, …"),
			"source": sProp("Where it was captured: endpoint, file, response, note id."),
			"scope":  sProp("What it authenticates or identifies: user, role, tenant, endpoint scope."),
		}, "kind", "value", "source", "scope"),
		func(c Call, st *store.Scan) string {
			a, deduped, err := st.RecordArtifact(&store.Artifact{
				Kind: c.Str("kind"), Value: c.Str("value"), Source: c.Str("source"),
				Scope: c.Str("scope"), Agent: c.Caller(),
			})
			if err != nil {
				return c.Fail(err.Error())
			}
			if deduped {
				return c.JSON(map[string]any{"success": true, "artifact_id": a.ID, "deduped": true})
			}
			return c.JSON(map[string]any{"success": true, "artifact_id": a.ID})
		})

	reg.ScanTool("list_artifacts", "List Artifacts", `List harvested artifacts (credentials, object references, session tokens), optionally filtered by kind.`,
		objSchema(map[string]any{"kind": sProp("Filter by kind.")}),
		func(c Call, st *store.Scan) string {
			arts := st.ListArtifacts(strings.TrimSpace(c.Str("kind")))
			rows := make([]map[string]any, 0, len(arts))
			for _, a := range arts {
				rows = append(rows, map[string]any{
					"id": a.ID, "kind": a.Kind, "value": a.Value, "source": a.Source,
					"scope": a.Scope, "agent_name": a.Agent, "created_at": a.CreatedAt,
				})
			}
			return c.JSON(map[string]any{"success": true, "count": len(rows), "artifacts": rows})
		})

	reg.ScanTool("record_attack_hop", "Record Attack Hop", `Record one directed hop of the attack path: from a node to a node, via a technique, with evidence.

Node types: surface | vulnerability | credential | access | objective. Hop types: exploit, auth, pivot, escalate, exfiltrate. Chain hops to show how initial access becomes impact.`,
		objSchema(map[string]any{
			"from":     sProp("Source node (surface, vulnerability, credential, access, objective)."),
			"to":       sProp("Destination node."),
			"via":      sProp("How the hop was made: exploit, auth, pivot, escalate, exfiltrate."),
			"evidence": sProp("Evidence: report id, artifact id, or command output reference."),
		}, "from", "to", "via", "evidence"),
		func(c Call, st *store.Scan) string {
			h, err := st.RecordAttackHop(&store.AttackHop{
				From: c.Str("from"), To: c.Str("to"),
				Via: c.Str("via"), Evidence: c.Str("evidence"), Agent: c.Caller(),
			})
			if err != nil {
				return c.Fail(err.Error())
			}
			return c.JSON(map[string]any{"success": true, "hop_id": h.ID})
		})

	reg.ScanTool("get_attack_path", "Get Attack Path", `Read the full directed attack-path graph recorded so far (every hop, in recording order).`,
		objSchema(map[string]any{}),
		func(c Call, st *store.Scan) string {
			hops := st.ListAttackPath()
			rows := make([]map[string]any, 0, len(hops))
			for _, h := range hops {
				rows = append(rows, map[string]any{
					"id": h.ID, "from": h.From, "to": h.To, "via": h.Via,
					"evidence": h.Evidence, "agent_name": h.Agent, "created_at": h.CreatedAt,
				})
			}
			return c.JSON(map[string]any{"success": true, "count": len(rows), "hops": rows})
		})

	reg.ScanTool("update_plan", "Update Plan", `Replace the scan's structured task plan — the root agent's decomposition of the engagement into ordered work items.

Use this to maintain the scan's task tree: break the target into phases (recon → enumerate → test → exploit → verify), assign each a status, and update as work progresses. The plan is shared across agents and rendered into the system prompt so every agent sees the current decomposition.

Each task: { id, content, status: pending|in_progress|completed|blocked }. Ids are stable — reuse them across updates.`,
		objSchema(map[string]any{
			"tasks": map[string]any{
				"type": "array",
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"id":      map[string]any{"type": "string"},
						"content": map[string]any{"type": "string"},
						"status":  map[string]any{"type": "string", "enum": []any{"pending", "in_progress", "completed", "blocked"}},
					},
					"required": []any{"id", "content", "status"},
				},
				"description": "The full task list — replaces the current plan.",
			},
		}, "tasks"),
		func(c Call, st *store.Scan) string {
			raw, ok := c.Raw("tasks").([]any)
			if !ok {
				return c.Fail("tasks must be an array")
			}
			var rawTasks []store.PlanTask
			for _, item := range raw {
				r, _ := item.(map[string]any)
				if r == nil {
					continue
				}
				rawTasks = append(rawTasks, store.PlanTask{
					ID: params.Str(r, "id"), Content: params.Str(r, "content"), Status: params.Str(r, "status"),
				})
			}
			if err := st.ReplacePlan(rawTasks, c.Caller()); err != nil {
				var pve *store.PlanValidationError
				if errors.As(err, &pve) {
					return c.JSON(map[string]any{"success": false, "error": "Plan validation failed", "errors": pve.Messages})
				}
				return c.Fail(err.Error())
			}
			return c.JSON(map[string]any{"success": true, "task_count": len(rawTasks)})
		})

	reg.ScanTool("get_plan", "Get Plan", `Read the scan's structured task plan — the current decomposition of the engagement into ordered work items with statuses.`,
		objSchema(map[string]any{}),
		func(c Call, st *store.Scan) string {
			return c.JSON(map[string]any{"success": true, "tasks": st.GetPlan()})
		})

	reg.ScanTool("record_signal", "Record Signal", `Record a signal for the root agent — a new endpoint, parameter, auth requirement, or error that needs reactive dispatch.

Signals are the scan's event feed: when you find something that changes the attack surface (a new subdomain, a login form, a 403 that might be bypassable), record it here so the root agent can spawn the right specialist.`,
		objSchema(map[string]any{
			"kind":             enumProp("new_endpoint | new_param | auth_required | error | info", "new_endpoint", "new_param", "auth_required", "error", "info"),
			"detail":           sProp("What was observed."),
			"suggested_action": sProp("What the root agent should do about it."),
		}, "kind", "detail"),
		func(c Call, st *store.Scan) string {
			sig, err := st.RecordSignal(&store.Signal{
				Kind: c.Str("kind"), Detail: c.Str("detail"),
				SuggestedAction: c.Str("suggested_action"),
				Agent:           c.Caller(),
			})
			if err != nil {
				return c.Fail(err.Error())
			}
			return c.JSON(map[string]any{"success": true, "signal_id": sig.ID})
		})

	reg.ScanTool("list_signals", "List Signals", `List signals recorded in this scan — the reactive dispatch feed. Filter by acked status.`,
		objSchema(map[string]any{"acked": boolProp("Filter by acknowledged status.")}),
		func(c Call, st *store.Scan) string {
			var sigs []store.Signal
			if c.Has("acked") {
				want := c.Bool("acked")
				sigs = st.ListSignals(&want)
			} else {
				sigs = st.ListSignals(nil)
			}
			rows := make([]map[string]any, 0, len(sigs))
			for _, s := range sigs {
				rows = append(rows, map[string]any{
					"id": s.ID, "kind": s.Kind, "detail": s.Detail,
					"suggested_action": s.SuggestedAction, "acked": s.Acked,
					"agent_name": s.Agent, "created_at": s.CreatedAt,
				})
			}
			return c.JSON(map[string]any{"success": true, "count": len(rows), "signals": rows})
		})

	reg.ScanTool("ack_signal", "Ack Signal", `Mark a signal as consumed by the root agent.`,
		objSchema(map[string]any{"signal_id": sProp("Signal id from record_signal / list_signals.")}, "signal_id"),
		func(c Call, st *store.Scan) string {
			st.AckSignal(c.Str("signal_id"))
			return c.JSON(map[string]any{"success": true, "signal_id": c.Str("signal_id")})
		})
}

func regCandidates(reg registrar) {
	reg.ScanTool("record_candidate", "Record Candidate", `Record a suspected vulnerability as a candidate in the scan's queue.

Use this when you find a potential vulnerability but haven't proven it yet. The candidate gets a stable {CLASS}-NN id and enters the queue for validation. The validator will pick it up and either confirm it (with PoC) or reject it (with disproof).

Required witness fields per class (see WITNESS_SCHEMAS): INJECTION needs slot_type, sanitization_observed, concat_occurrences, witness_payload, mismatch_reason; XSS needs render_context, encoding_observed, witness_payload; AUTH needs source_endpoint, vulnerable_code_location, missing_defense, exploitation_hypothesis, suggested_exploit_technique; AUTHZ needs role_context, guard_evidence, side_effect, minimal_witness; SSRF needs target_url, callback_received, redirect_chain, server_side_proof; MISC needs observed_behavior, expected_behavior, impact.`,
		objSchema(map[string]any{
			"class":         enumProp("Vulnerability class.", "INJECTION", "XSS", "AUTH", "AUTHZ", "SSRF", "MISC"),
			"witness":       map[string]any{"type": "object", "description": "Witness fields per the class schema."},
			"evidence_refs": strArrProp("Evidence references — note ids, artifact ids, command output."),
		}, "class", "witness"),
		func(c Call, st *store.Scan) string {
			witness, _ := c.Raw("witness").(map[string]any)
			cand, err := st.RecordCandidate(c.Str("class"), witness, c.StrList("evidence_refs"), c.Caller())
			if err != nil {
				return c.Fail(err.Error())
			}
			return c.JSON(map[string]any{"success": true, "candidate_id": cand.ID, "status": "pending"})
		})

	reg.ScanTool("submit_verdict", "Submit Verdict", `Submit a validation verdict on a candidate — confirmed, rejected, or inconclusive.

Use this after testing a candidate from the queue. Confirmed requires a working PoC (PoE level 3+). Rejected requires disproof evidence. Inconclusive means you couldn't prove it either way — the candidate stays open for retry.`,
		objSchema(map[string]any{
			"candidate_id":     sProp("The candidate id from record_candidate."),
			"verdict":          enumProp("confirmed | rejected | inconclusive", "confirmed", "rejected", "inconclusive"),
			"poe_level":        numProp("Proof-of-Exploitation level 1-4 (required for confirmed)."),
			"baseline_control": sProp("What the unmodified request returned — required for confirmed."),
			"what_we_tried":    sProp("What you tried that failed — required for rejected/inconclusive."),
		}, "candidate_id", "verdict"),
		func(c Call, st *store.Scan) string {
			v, status, err := st.SubmitVerdict(store.VerdictInput{
				CandidateID:     strings.TrimSpace(c.Str("candidate_id")),
				Verdict:         c.Str("verdict"),
				PoeLevel:        int(c.Num("poe_level", 0)),
				BaselineControl: c.Str("baseline_control"),
				WhatWeTried:     c.Str("what_we_tried"),
				Agent:           c.Caller(),
			})
			if err != nil {
				return c.Fail(err.Error())
			}
			return c.JSON(map[string]any{"success": true, "verdict_id": v.ID, "candidate_status": status})
		})
}

func regEgressEtc(reg registrar) {
	reg.ScanTool("record_degradation", "Record Degradation", `Record a partial/failed coverage degradation with a closed reason code — so the final report can disclose scan limitations honestly instead of hiding gaps.`,
		objSchema(map[string]any{
			"reason": enumProp("agent_timeout | tool_error | endpoint_unreachable | auth_failed | rate_limited | scope_excluded | sast_failed | reconciliation_failed | report_omitted", store.DegradationReasons...),
			"detail": sProp("What was degraded and why it matters."),
		}, "reason", "detail"),
		func(c Call, st *store.Scan) string {
			d, err := st.RecordDegradation(&store.Degradation{Reason: strings.TrimSpace(c.Str("reason")), Detail: c.Str("detail"), Agent: c.Caller()})
			if err != nil {
				return c.Fail(err.Error())
			}
			return c.JSON(map[string]any{"success": true, "degradation_id": d.ID})
		})

	reg.ScanTool("list_degradation", "List Degradation", `List recorded coverage degradations (partial/failed areas with reason codes).`,
		objSchema(map[string]any{}),
		func(c Call, st *store.Scan) string {
			degs := st.ListDegradation()
			rows := make([]map[string]any, 0, len(degs))
			for _, d := range degs {
				rows = append(rows, map[string]any{
					"id": d.ID, "reason": d.Reason, "detail": d.Detail,
					"agent_name": d.Agent, "created_at": d.CreatedAt,
				})
			}
			return c.JSON(map[string]any{"success": true, "count": len(rows), "degradations": rows})
		})

	reg.ScanTool("register_egress", "Register Egress", `Declare third-party infrastructure endpoints the bash scope guard should allow (proxies, proxy-list sources, OOB validators).

Egress endpoints are infrastructure, never targets: public hosts only — internal/metadata addresses are refused.`,
		objSchema(map[string]any{
			"hosts":   strArrProp("Hosts/IPs to allow as egress infrastructure."),
			"purpose": sProp("Why the scan needs it: proxy, proxy_list_source, oob_validator, …"),
		}, "hosts", "purpose"),
		func(c Call, st *store.Scan) string {
			hosts := c.StrList("hosts")
			purpose := strings.TrimSpace(c.Str("purpose"))
			if len(hosts) == 0 {
				return c.Fail("hosts is required")
			}
			regs, skipped, err := st.RegisterEgress(hosts, purpose, c.Caller())
			if err != nil {
				return c.Fail(err.Error())
			}
			var registered []map[string]any
			for _, r := range regs {
				row := map[string]any{"id": r.Endpoint.ID, "host": r.Endpoint.Host, "purpose": r.Endpoint.Purpose}
				if r.Deduped {
					row["deduped"] = true
				}
				registered = append(registered, row)
			}
			resp := map[string]any{"success": true, "registered": registered}
			if len(skipped) > 0 {
				resp["skipped"] = skipped
				resp["note"] = "Hosts that are not public (internal, metadata, or malformed) are refused."
			}
			return c.JSON(resp)
		})

	reg.ScanTool("list_egress", "List Egress", `List declared egress endpoints (infrastructure hosts the scope guard allows).`,
		objSchema(map[string]any{}),
		func(c Call, st *store.Scan) string {
			eps := st.ListEgress()
			rows := make([]map[string]any, 0, len(eps))
			for _, e := range eps {
				rows = append(rows, map[string]any{
					"id": e.ID, "host": e.Host, "purpose": e.Purpose,
					"agent_name": e.Agent, "created_at": e.CreatedAt,
				})
			}
			return c.JSON(map[string]any{"success": true, "count": len(rows), "egress": rows})
		})

	reg.ScanTool("thought", "Thought", `Record a structured reasoning step — hypothesis, evidence, next action — so the scan's decision trail is auditable.

Use this when you're about to make a non-trivial decision: which vuln class to test next, whether a finding is worth escalating, how to chain two primitives. The thought is persisted to the scan state and shows up in the final report's reasoning trace.`,
		objSchema(map[string]any{
			"hypothesis":  sProp("The hypothesis or decision being reasoned about."),
			"evidence":    sProp("The evidence supporting or refuting it."),
			"next_action": sProp("What you'll do next based on this reasoning."),
		}, "hypothesis", "evidence", "next_action"),
		func(c Call, st *store.Scan) string {
			hypothesis := strings.TrimSpace(c.Str("hypothesis"))
			evidence := strings.TrimSpace(c.Str("evidence"))
			nextAction := strings.TrimSpace(c.Str("next_action"))
			if hypothesis == "" || evidence == "" || nextAction == "" {
				return c.Fail("hypothesis, evidence, and next_action are all required")
			}
			title := "Thought: " + params.TruncateRunes(hypothesis, 60)
			n, err := st.CreateNote(&store.Note{
				Category: "finding", Title: title,
				Content: fmt.Sprintf("**Hypothesis:** %s\n\n**Evidence:** %s\n\n**Next action:** %s", hypothesis, evidence, nextAction),
				Tags:    []string{"thought"}, Agent: c.Caller(),
			})
			if err != nil {
				return c.Fail(err.Error())
			}
			return c.JSON(map[string]any{"success": true, "note_id": n.ID})
		})

	reg.Tool("login_and_save_session", "Login & Save Session", `Authenticate to the target and save the session state for reuse by downstream agents.

UNSUPPORTED: this flow needs a headless browser (playwright), which the zoro image does not ship. The call always fails closed.

Instead: drive the login with bash + curl inside the container, save the cookie jar under /tmp/zoro-scratch, and record it with record_artifact so downstream agents can reuse it.`,
		objSchema(map[string]any{
			"url": sProp("The login URL."), "username": sProp("Username or email."),
			"password": sProp("Password."), "totp_secret": sProp("TOTP secret for MFA (optional)."),
			"success_indicator": sProp("Text or URL pattern that confirms login succeeded (e.g. 'Dashboard', '/dashboard')."),
		}, "url", "username", "password"),
		func(c Call) string {
			// Fail closed: no browser in the image, and
			// scan tools must never execute scripts or network requests
			// outside the container's own tooling.
			return c.JSON(map[string]any{
				"success": false,
				"error":   "login_and_save_session requires a headless browser (playwright) absent from the zoro image; refusing host execution. Use bash + curl in the container, save the cookie jar in /tmp/zoro-scratch, and record it with record_artifact.",
			})
		})

	reg.Tool("totp", "TOTP", `Generate a time-based one-time password (TOTP) from a base32 secret — for MFA-protected target logins.

Uses the current wall clock. Returns the zero-padded numeric code.`,
		objSchema(map[string]any{
			"secret":    sProp("Base32-encoded TOTP secret."),
			"time_step": numProp("Time step in seconds (default 30)."),
			"digits":    numProp("Code length (default 6)."),
		}, "secret"),
		func(c Call) string {
			secret := strings.TrimSpace(c.Str("secret"))
			if secret == "" {
				return c.Fail("secret is required")
			}
			code := GenerateTOTP(secret, int(c.Num("time_step", 30)), int(c.Num("digits", 6)))
			return c.JSON(map[string]any{"success": true, "code": code})
		})
}
