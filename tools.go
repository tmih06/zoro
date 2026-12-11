package zoro

// Scan tools — Go port of omp-strix src/tools.ts. All tools are registered
// DefaultActive:false so they only exist for the model while pentest mode
// is on (/zoro) or inside pentest-* subagents that name them.

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	sdk "github.com/MichaelKinsy/PiG/extensions/sdk"
)

// Version is the zoro plugin version (kept in sync with the repo VERSION file
// by the build; the extension reports it in the status line).
const Version = "0.1.0"

// --- param helpers ----------------------------------------------------------

func pStr(params map[string]any, key string) string {
	v, ok := params[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func pStrOrNull(params map[string]any, key string) *string {
	s := strings.TrimSpace(pStr(params, key))
	if s == "" {
		return nil
	}
	return &s
}

func pStrList(params map[string]any, key string) []string {
	v, ok := params[key]
	if !ok {
		return nil
	}
	switch t := v.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			out = append(out, fmt.Sprint(x))
		}
		return out
	case string:
		if strings.TrimSpace(t) != "" {
			return []string{t}
		}
	case []string:
		return t
	}
	return nil
}

func pNum(params map[string]any, key string, def float64) float64 {
	if v, ok := params[key].(float64); ok {
		return v
	}
	return def
}

func pBool(params map[string]any, key string) bool {
	b, _ := params[key].(bool)
	return b
}

// jstr renders a tool result exactly like the TS json() helper: pretty JSON text.
func jstr(v any) string {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Sprintf("{\"success\":false,\"error\":%q}", err.Error())
	}
	return string(data)
}

func errJSON(msg string) string {
	return jstr(map[string]any{"success": false, "error": msg})
}

func noScan() string {
	return jstr(map[string]any{"success": false, "error": "No active scan. Activate pentest mode first."})
}

func scanStore(ctx sdk.Context) (*Store, bool) {
	sc := ResolveScope(ctx)
	st := sc.Store.ForScan()
	if st.scanPath == "" {
		return st, false
	}
	return st, true
}

// --- schema builders --------------------------------------------------------

func objSchema(props map[string]any, required ...string) sdk.Schema {
	s := sdk.Schema{"type": "object", "properties": props}
	if len(required) > 0 {
		req := make([]any, len(required))
		for i, r := range required {
			req[i] = r
		}
		s["required"] = req
	}
	return s
}

func sProp(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }

func enumProp(desc string, vals ...string) map[string]any {
	items := make([]any, len(vals))
	for i, v := range vals {
		items[i] = v
	}
	return map[string]any{"type": "string", "description": desc, "enum": items}
}

func strArrProp(desc string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
}

func numProp(desc string) map[string]any {
	return map[string]any{"type": "number", "description": desc}
}

func boolProp(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

func falsePtr() *bool { b := false; return &b }

// registerZoroTools registers the full 47-tool set, all default-inactive.
func registerZoroTools(e *sdk.Extension) {
	reg := func(name, label, desc string, schema sdk.Schema, fn sdk.ToolFunc) {
		e.RegisterTool(sdk.ToolDefinition{
			Name: name, Label: label, Description: desc, Parameters: schema,
			DefaultActive: falsePtr(), Execute: fn,
		})
	}
	regThink(reg)
	regLoadSkill(reg)
	regNotes(reg)
	regCoverage(reg)
	regThreatModel(reg)
	regReportTools(reg)
	regArtifactsPlanSignals(reg)
	regExecTools(reg)
	regCandidates(reg)
	regEgressEtc(reg)
}

// ZoroToolNames is every tool this extension registers (order = TS registry
// order, grouped as in tools.ts).
var ZoroToolNames = []string{
	"think", "load_skill",
	"create_note", "list_notes", "get_note", "update_note", "delete_note",
	"record_coverage", "update_coverage", "list_coverage",
	"get_threat_model", "save_threat_model", "amend_threat_model",
	"create_vulnerability_report", "create_dependency_report",
	"update_vulnerability_report", "list_reports", "get_report", "disprove_report",
	"record_artifact", "list_artifacts",
	"record_attack_hop", "get_attack_path",
	"update_plan", "get_plan",
	"fetch_url", "finish_scan",
	"thought", "terminal", "python",
	"verify_sqli", "verify_ssti", "verify_path_traversal", "verify_timing", "diff_probe",
	"scan",
	"record_candidate", "submit_verdict",
	"record_signal", "list_signals", "ack_signal",
	"record_degradation", "list_degradation",
	"register_egress", "list_egress",
	"login_and_save_session", "totp",
}

type regFunc func(name, label, desc string, schema sdk.Schema, fn sdk.ToolFunc)

// --- think / load_skill -----------------------------------------------------

func regThink(reg regFunc) {
	reg("think", "Think", `Record a private chain-of-thought note. No side effects, no new info.

Use think when you need a dedicated space to reason before acting — not as an output channel. It's particularly valuable for tool output analysis, policy-heavy environments (engagement scope, auth boundaries), sequential decision making where mistakes are costly, and multi-step exploit planning.

Structure your thought to be useful: current state, what you've confirmed, your next planned actions, risk assessment. Don't use think to chat — use it to plan.`,
		objSchema(map[string]any{"thought": sProp("The reasoning to record. Must be non-empty.")}, "thought"),
		func(ctx sdk.Context, params map[string]any) (any, error) {
			if strings.TrimSpace(pStr(params, "thought")) == "" {
				return jstr(map[string]any{"success": false, "error": "Thought cannot be empty"}), nil
			}
			return jstr(map[string]any{"success": true, "message": "Thought recorded"}), nil
		})
}

func regLoadSkill(reg regFunc) {
	reg("load_skill", "Load Skill", `Return the markdown body of one or more skills as reference material.

Use this when you need exact syntax / workflow / payload guidance right before acting on a technology that wasn't preloaded for your agent. The skill content lands inline as a tool result — no permanent prompt change, just in-conversation reference.

For permanent skill assignment, name the skills in a specialist's task instructions when spawning it instead.`,
		objSchema(map[string]any{"skills": strArrProp(`Skill names, e.g. ["xss", "sql_injection"]. Max 5.`)}, "skills"),
		func(ctx sdk.Context, params map[string]any) (any, error) {
			requested := pStrList(params, "skills")
			if len(requested) == 0 {
				return "load_skill: no skills requested.", nil
			}
			if len(requested) > 5 {
				return "load_skill: too many skills requested (max 5).", nil
			}
			known := map[string]bool{}
			var bare []string
			for _, s := range ListSkills() {
				known[s.Name] = true
				known[s.Category+"/"+s.Name] = true
				bare = append(bare, s.Name)
			}
			sort.Strings(bare)
			var sections, missing []string
			for _, name := range requested {
				if !known[name] {
					missing = append(missing, name)
					continue
				}
				if body, ok := LoadSkillBody(name); ok {
					sections = append(sections, "## Skill: "+name+"\n\n"+body)
				}
			}
			if len(missing) > 0 {
				return fmt.Sprintf("load_skill: unknown skill(s): %s. Available: %s",
					strings.Join(missing, ", "), strings.Join(bare, ", ")), nil
			}
			if len(sections) == 0 {
				return "load_skill: no content loaded for requested skills.", nil
			}
			return strings.Join(sections, "\n\n---\n\n"), nil
		})
}

// --- notes ------------------------------------------------------------------

var noteCategories = map[string]bool{
	"general": true, "findings": true, "methodology": true, "questions": true, "assets": true, "finding": true,
}

func noteJSON(n *Note, caller string) map[string]any {
	m := map[string]any{
		"id": n.ID, "title": n.Title, "content": n.Content, "category": n.Category,
		"tags": n.Tags, "agent_name": n.Agent, "created_at": n.CreatedAt, "updated_at": n.UpdatedAt,
	}
	if caller != "" && n.Agent == caller {
		m["by_you"] = true
	}
	return m
}

func regNotes(reg regFunc) {
	reg("create_note", "Create Note", `Document an observation, finding, methodology step, or research note.

Notes are visible to every agent in the same scan for the lifetime of the run. Each note records the agent that wrote it, so list_notes / get_note show the author (agent_name) and flag your own notes with by_you.

For actionable tasks, use todo instead — notes are for capturing information, todos are for tracking work.`,
		objSchema(map[string]any{
			"title":    sProp("Short note title."),
			"content":  sProp("The note body (markdown)."),
			"category": enumProp("general | findings | methodology | questions | assets", "general", "findings", "methodology", "questions", "assets"),
			"tags":     strArrProp("Optional tags."),
		}, "title", "content"),
		func(ctx sdk.Context, params map[string]any) (any, error) {
			st, ok := scanStore(ctx)
			if !ok {
				return noScan(), nil
			}
			cat := pStr(params, "category")
			if cat == "" || !noteCategories[cat] {
				cat = "general"
			}
			n, err := st.AddNote(&Note{
				Title: pStr(params, "title"), Content: pStr(params, "content"),
				Category: cat, Tags: pStrList(params, "tags"), Agent: CallerAgent(ctx),
			})
			if err != nil {
				return errJSON(err.Error()), nil
			}
			return jstr(map[string]any{"success": true, "note_id": n.ID}), nil
		})

	reg("list_notes", "List Notes", `List notes in the scan scratchpad, newest last. Optional filters: category, and a free-text search over title/content/tags.`,
		objSchema(map[string]any{
			"category": sProp("Filter by category."),
			"search":   sProp("Free-text search over title, content, and tags."),
		}),
		func(ctx sdk.Context, params map[string]any) (any, error) {
			st, ok := scanStore(ctx)
			if !ok {
				return noScan(), nil
			}
			caller := CallerAgent(ctx)
			cat := strings.TrimSpace(pStr(params, "category"))
			search := strings.ToLower(strings.TrimSpace(pStr(params, "search")))
			var notes []map[string]any
			for _, n := range st.ListNotes() {
				if cat != "" && n.Category != cat {
					continue
				}
				if search != "" {
					hay := strings.ToLower(n.Title + "\n" + n.Content + "\n" + strings.Join(n.Tags, " "))
					if !strings.Contains(hay, search) {
						continue
					}
				}
				notes = append(notes, noteJSON(&n, caller))
			}
			if notes == nil {
				notes = []map[string]any{}
			}
			return jstr(map[string]any{"success": true, "count": len(notes), "notes": notes}), nil
		})

	reg("get_note", "Get Note", `Read one note in full by id.`,
		objSchema(map[string]any{"note_id": sProp("Note id from create_note / list_notes.")}, "note_id"),
		func(ctx sdk.Context, params map[string]any) (any, error) {
			st, ok := scanStore(ctx)
			if !ok {
				return noScan(), nil
			}
			n := st.GetNote(pStr(params, "note_id"))
			if n == nil {
				return errJSON(fmt.Sprintf("Note '%s' not found", pStr(params, "note_id"))), nil
			}
			return jstr(map[string]any{"success": true, "note": noteJSON(n, CallerAgent(ctx))}), nil
		})

	reg("update_note", "Update Note", `Revise an existing note (title, content, tags).`,
		objSchema(map[string]any{
			"note_id": sProp("Note id to revise."),
			"title":   sProp("New title (optional)."),
			"content": sProp("New body (optional)."),
			"tags":    strArrProp("New tags (optional)."),
		}, "note_id"),
		func(ctx sdk.Context, params map[string]any) (any, error) {
			st, ok := scanStore(ctx)
			if !ok {
				return noScan(), nil
			}
			n := st.GetNote(pStr(params, "note_id"))
			if n == nil {
				return errJSON(fmt.Sprintf("Note '%s' not found", pStr(params, "note_id"))), nil
			}
			if v := pStrOrNull(params, "title"); v != nil {
				n.Title = *v
			}
			if v := pStrOrNull(params, "content"); v != nil {
				n.Content = *v
			}
			if tags := pStrList(params, "tags"); tags != nil {
				n.Tags = tags
			}
			n.UpdatedAt = isoNow()
			if err := st.PutNote(n); err != nil {
				return errJSON(err.Error()), nil
			}
			return jstr(map[string]any{"success": true, "note_id": n.ID}), nil
		})

	reg("delete_note", "Delete Note", `Delete a note by id.`,
		objSchema(map[string]any{"note_id": sProp("Note id to delete.")}, "note_id"),
		func(ctx sdk.Context, params map[string]any) (any, error) {
			st, ok := scanStore(ctx)
			if !ok {
				return noScan(), nil
			}
			st.DeleteFile("notes", pStr(params, "note_id"))
			return jstr(map[string]any{"success": true, "note_id": pStr(params, "note_id")}), nil
		})
}

// --- coverage ---------------------------------------------------------------

var coverageOutcomesList = []string{"reported", "no_issue_found", "ruled_out", "not_applicable", "needs_follow_up"}

var coverageOutcomes = map[string]bool{
	"reported": true, "no_issue_found": true, "ruled_out": true,
	"not_applicable": true, "needs_follow_up": true,
}

var evidenceRequiredOutcomes = map[string]bool{
	"ruled_out": true, "not_applicable": true, "needs_follow_up": true,
}

func coverageJSON(c *CoverageEntry) map[string]any {
	return map[string]any{
		"id": c.ID, "surface": c.Surface, "risk_area": c.RiskArea, "outcome": c.Outcome,
		"evidence": c.Evidence, "agent_name": c.Agent, "created_at": c.CreatedAt,
		"updated_at": c.UpdatedAt,
	}
}

func regCoverage(reg regFunc) {
	reg("record_coverage", "Record Coverage", `Record that you reviewed a surface, and how that review closed.

A scan that only reports findings cannot answer the question every client asks: what did you actually check? This tool captures that negative space. Record an entry whenever you finish assessing a surface for a risk — including (especially including) when you found nothing.

Coverage is not append-only bookkeeping: if this surface and risk already have an entry — yours or another agent's — this call is rejected and returns that entry's id, because two rows for one surface leave the report showing a stale conclusion next to its replacement. Call update_coverage on the id instead.`,
		objSchema(map[string]any{
			"surface":   sProp(`The surface assessed, e.g. "POST /api/users" or "auth/session.py".`),
			"risk_area": sProp(`The risk assessed, e.g. "idor", "sqli", "secrets".`),
			"outcome":   enumProp("One of: "+strings.Join(coverageOutcomesList, ", "), coverageOutcomesList...),
			"evidence":  sProp("Evidence — required for ruled_out / not_applicable / needs_follow_up."),
		}, "surface", "risk_area", "outcome"),
		func(ctx sdk.Context, params map[string]any) (any, error) {
			st, ok := scanStore(ctx)
			if !ok {
				return noScan(), nil
			}
			surface := strings.TrimSpace(pStr(params, "surface"))
			risk := strings.TrimSpace(pStr(params, "risk_area"))
			outcome := strings.TrimSpace(pStr(params, "outcome"))
			evidence := strings.TrimSpace(pStr(params, "evidence"))
			if surface == "" || risk == "" || outcome == "" {
				return errJSON("surface, risk_area and outcome are required"), nil
			}
			if !coverageOutcomes[outcome] {
				return errJSON(fmt.Sprintf("outcome must be one of %s", strings.Join(coverageOutcomesList, ", "))), nil
			}
			if evidenceRequiredOutcomes[outcome] && evidence == "" {
				return errJSON(fmt.Sprintf("evidence is required for outcome=%s", outcome)), nil
			}
			if existing := st.FindCoverage(surface, risk); existing != nil {
				return jstr(map[string]any{
					"success":     false,
					"error":       "An entry for this surface+risk already exists. Call update_coverage on the existing id instead.",
					"coverage_id": existing.ID, "existing_outcome": existing.Outcome,
				}), nil
			}
			c, err := st.AddCoverage(&CoverageEntry{Surface: surface, RiskArea: risk, Outcome: outcome, Evidence: evidence, Agent: CallerAgent(ctx)})
			if err != nil {
				return errJSON(err.Error()), nil
			}
			return jstr(map[string]any{"success": true, "coverage_id": c.ID}), nil
		})

	reg("update_coverage", "Update Coverage", `Change how an already-recorded surface closed.

The ledger is shared and mutable: when you resolve a surface another agent left open — or find that a closed one is not — move that entry with update_coverage instead of recording a second one for the same surface. The previous state is kept as history.`,
		objSchema(map[string]any{
			"coverage_id": sProp("Entry id from record_coverage / list_coverage."),
			"outcome":     enumProp("New outcome.", coverageOutcomesList...),
			"evidence":    sProp("What changed — required for ruled_out / not_applicable / needs_follow_up."),
		}, "coverage_id", "outcome"),
		func(ctx sdk.Context, params map[string]any) (any, error) {
			st, ok := scanStore(ctx)
			if !ok {
				return noScan(), nil
			}
			id := pStr(params, "coverage_id")
			outcome := strings.TrimSpace(pStr(params, "outcome"))
			evidence := strings.TrimSpace(pStr(params, "evidence"))
			if !coverageOutcomes[outcome] {
				return errJSON(fmt.Sprintf("outcome must be one of %s", strings.Join(coverageOutcomesList, ", "))), nil
			}
			if evidenceRequiredOutcomes[outcome] && evidence == "" {
				return errJSON(fmt.Sprintf("evidence is required for outcome=%s", outcome)), nil
			}
			var target *CoverageEntry
			for _, c := range st.ListCoverage() {
				if c.ID == id {
					cc := c
					target = &cc
					break
				}
			}
			if target == nil {
				return errJSON(fmt.Sprintf("Coverage entry %s not found", id)), nil
			}
			target.History = append(target.History, CoverageHistoryEntry{
				Outcome: target.Outcome, Evidence: target.Evidence, At: target.UpdatedAt, Agent: target.Agent,
			})
			target.Outcome = outcome
			if evidence != "" {
				target.Evidence = evidence
			}
			target.Agent = CallerAgent(ctx)
			target.UpdatedAt = isoNow()
			if err := st.PutCoverage(target); err != nil {
				return errJSON(err.Error()), nil
			}
			return jstr(map[string]any{"success": true, "coverage_id": id, "outcome": outcome}), nil
		})

	reg("list_coverage", "List Coverage", `List coverage entries recorded so far in this scan.

Returns each entry's id, surface, risk_area, outcome, evidence preview, and the agent that recorded it, plus outcome_counts across the whole scan. Filter on needs_follow_up before finishing the scan to see what is still open.`,
		objSchema(map[string]any{
			"outcome": enumProp("Optional outcome filter.", coverageOutcomesList...),
			"surface": sProp("Optional case-insensitive substring filter on the surface name."),
		}),
		func(ctx sdk.Context, params map[string]any) (any, error) {
			st, ok := scanStore(ctx)
			if !ok {
				return noScan(), nil
			}
			outcome := strings.TrimSpace(pStr(params, "outcome"))
			surface := strings.ToLower(strings.TrimSpace(pStr(params, "surface")))
			all := st.ListCoverage()
			counts := map[string]int{}
			for _, c := range all {
				counts[c.Outcome]++
			}
			var entries []map[string]any
			for _, c := range all {
				if outcome != "" && c.Outcome != outcome {
					continue
				}
				if surface != "" && !strings.Contains(strings.ToLower(c.Surface), surface) {
					continue
				}
				ev := c.Evidence
				if len(ev) > 240 {
					ev = truncateRunes(ev, 240)
				}
				entries = append(entries, map[string]any{
					"coverage_id": c.ID, "surface": c.Surface, "risk_area": c.RiskArea,
					"outcome": c.Outcome, "evidence": ev, "agent_name": c.Agent,
				})
			}
			if entries == nil {
				entries = []map[string]any{}
			}
			return jstr(map[string]any{"success": true, "count": len(entries), "outcome_counts": counts, "entries": entries}), nil
		})
}

// --- threat model -----------------------------------------------------------

func regThreatModel(reg regFunc) {
	reg("get_threat_model", "Get Threat Model", `Read the shared threat model for a target. Falls back to listing known models when none exists for the target.`,
		objSchema(map[string]any{"target": sProp("Host, URL, or repository path.")}, "target"),
		func(ctx sdk.Context, params map[string]any) (any, error) {
			st, ok := scanStore(ctx)
			if !ok {
				return noScan(), nil
			}
			target := strings.TrimSpace(pStr(params, "target"))
			if m := st.GetThreatModel(target); m != nil {
				return jstr(map[string]any{"success": true, "threat_model": m}), nil
			}
			var models []ThreatModel
			for _, m := range st.ListThreatModels() {
				mm := m
				models = append(models, mm)
			}
			return jstr(map[string]any{"success": true, "found": false, "known_models": models}), nil
		})

	reg("save_threat_model", "Save Threat Model", `Save (replace) the shared threat model for a target.`,
		objSchema(map[string]any{
			"target": sProp("Host, URL, or repository path the model describes."),
			"model":  sProp("The threat model (markdown): assets, trust boundaries, actors, abuse paths."),
		}, "target", "model"),
		func(ctx sdk.Context, params map[string]any) (any, error) {
			st, ok := scanStore(ctx)
			if !ok {
				return noScan(), nil
			}
			target := strings.TrimSpace(pStr(params, "target"))
			m := &ThreatModel{
				Target: target, Model: pStr(params, "model"), Agent: CallerAgent(ctx),
				UpdatedAt: isoNow(), Amendments: []ThreatAmendment{},
			}
			if existing := st.GetThreatModel(target); existing != nil {
				m.Amendments = existing.Amendments
			}
			if err := st.PutThreatModel(m); err != nil {
				return errJSON(err.Error()), nil
			}
			return jstr(map[string]any{"success": true, "target": target}), nil
		})

	reg("amend_threat_model", "Amend Threat Model", `Append an attributed correction to a target's threat model.

Use when your testing disproves the shared model — a boundary it calls trusted turns out to be attacker-reachable, a role it did not know about, a host or endpoint it never listed. The amendment is appended, not merged.`,
		objSchema(map[string]any{
			"target":   sProp("The same host, URL, or repository path the model describes."),
			"addendum": sProp("The correction, in Markdown, with the endpoint/host/file/control that proves it."),
		}, "target", "addendum"),
		func(ctx sdk.Context, params map[string]any) (any, error) {
			st, ok := scanStore(ctx)
			if !ok {
				return noScan(), nil
			}
			target := strings.TrimSpace(pStr(params, "target"))
			addendum := strings.TrimSpace(pStr(params, "addendum"))
			if target == "" || addendum == "" {
				return errJSON("target and addendum are required"), nil
			}
			m := st.GetThreatModel(target)
			if m == nil {
				m = &ThreatModel{Target: target, Model: "", Agent: CallerAgent(ctx), Amendments: []ThreatAmendment{}}
			}
			m.Amendments = append(m.Amendments, ThreatAmendment{Agent: CallerAgent(ctx), At: isoNow(), Text: addendum})
			m.UpdatedAt = isoNow()
			if err := st.PutThreatModel(m); err != nil {
				return errJSON(err.Error()), nil
			}
			return jstr(map[string]any{"success": true, "target": target, "amendment_count": len(m.Amendments)}), nil
		})
}
