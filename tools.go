package zoro

// Scan tools. All tools are registered
// DefaultActive:false so they only exist for the model while pentest mode
// is on (/zoro) or inside pentest-* subagents that name them.

import (
	"encoding/json"
	"errors"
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
func registerZoroTools(e *sdk.Extension, ex Executor) {
	registerAll(extRegistrar{e: e}, ex)
}

// registerAll wires every tool through the registrar seam.
func registerAll(r registrar, ex Executor) {
	regThink(r)
	regLoadSkill(r)
	regNotes(r)
	regCoverage(r)
	regThreatModel(r)
	regReportTools(r)
	regArtifactsPlanSignals(r)
	regExecTools(r, ex)
	regCandidates(r)
	regEgressEtc(r)
}

// ZoroToolNames lists every tool this extension registers, in registration order.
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
	"record_signal", "list_signals", "ack_signal",
	"fetch_url", "finish_scan",
	"terminal", "python",
	"verify_sqli", "verify_ssti", "verify_path_traversal", "verify_timing", "diff_probe",
	"scan",
	"record_candidate", "submit_verdict",
	"record_degradation", "list_degradation",
	"register_egress", "list_egress",
	"thought", "login_and_save_session", "totp",
}

// --- think / load_skill -----------------------------------------------------

func regThink(reg registrar) {
	reg.Tool("think", "Think", `Record a private chain-of-thought note. No side effects, no new info.

Use think when you need a dedicated space to reason before acting — not as an output channel. It's particularly valuable for tool output analysis, policy-heavy environments (engagement scope, auth boundaries), sequential decision making where mistakes are costly, and multi-step exploit planning.

Structure your thought to be useful: current state, what you've confirmed, your next planned actions, risk assessment. Don't use think to chat — use it to plan.`,
		objSchema(map[string]any{"thought": sProp("The reasoning to record. Must be non-empty.")}, "thought"),
		func(c Call) string {
			if strings.TrimSpace(c.Str("thought")) == "" {
				return c.JSON(map[string]any{"success": false, "error": "Thought cannot be empty"})
			}
			return c.JSON(map[string]any{"success": true, "message": "Thought recorded"})
		})
}

func regLoadSkill(reg registrar) {
	reg.Tool("load_skill", "Load Skill", `Return the markdown body of one or more skills as reference material.

Use this when you need exact syntax / workflow / payload guidance right before acting on a technology that wasn't preloaded for your agent. The skill content lands inline as a tool result — no permanent prompt change, just in-conversation reference.

For permanent skill assignment, name the skills in a specialist's task instructions when spawning it instead.`,
		objSchema(map[string]any{"skills": strArrProp(`Skill names, e.g. ["xss", "sql_injection"]. Max 5.`)}, "skills"),
		func(c Call) string {
			requested := c.StrList("skills")
			if len(requested) == 0 {
				return "load_skill: no skills requested."
			}
			if len(requested) > 5 {
				return "load_skill: too many skills requested (max 5)."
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
					strings.Join(missing, ", "), strings.Join(bare, ", "))
			}
			if len(sections) == 0 {
				return "load_skill: no content loaded for requested skills."
			}
			return strings.Join(sections, "\n\n---\n\n")
		})
}

// --- notes ------------------------------------------------------------------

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

func regNotes(reg registrar) {
	reg.ScanTool("create_note", "Create Note", `Document an observation, finding, methodology step, or research note.

Notes are visible to every agent in the same scan for the lifetime of the run. Each note records the agent that wrote it, so list_notes / get_note show the author (agent_name) and flag your own notes with by_you.

For actionable tasks, use todo instead — notes are for capturing information, todos are for tracking work.`,
		objSchema(map[string]any{
			"title":    sProp("Short note title."),
			"content":  sProp("The note body (markdown)."),
			"category": enumProp("general | findings | methodology | questions | assets", "general", "findings", "methodology", "questions", "assets"),
			"tags":     strArrProp("Optional tags."),
		}, "title", "content"),
		func(c Call, st *Scan) string {
			n, err := st.CreateNote(&Note{
				Title: c.Str("title"), Content: c.Str("content"),
				Category: c.Str("category"), Tags: c.StrList("tags"), Agent: c.Caller(),
			})
			if err != nil {
				return c.Fail(err.Error())
			}
			return c.JSON(map[string]any{"success": true, "note_id": n.ID})
		})

	reg.ScanTool("list_notes", "List Notes", `List notes in the scan scratchpad, newest last. Optional filters: category, and a free-text search over title/content/tags.`,
		objSchema(map[string]any{
			"category": sProp("Filter by category."),
			"search":   sProp("Free-text search over title, content, and tags."),
		}),
		func(c Call, st *Scan) string {
			caller := c.Caller()
			cat := strings.TrimSpace(c.Str("category"))
			search := strings.ToLower(strings.TrimSpace(c.Str("search")))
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
			return c.JSON(map[string]any{"success": true, "count": len(notes), "notes": notes})
		})

	reg.ScanTool("get_note", "Get Note", `Read one note in full by id.`,
		objSchema(map[string]any{"note_id": sProp("Note id from create_note / list_notes.")}, "note_id"),
		func(c Call, st *Scan) string {
			n := st.GetNote(c.Str("note_id"))
			if n == nil {
				return c.Fail(fmt.Sprintf("Note '%s' not found", c.Str("note_id")))
			}
			return c.JSON(map[string]any{"success": true, "note": noteJSON(n, c.Caller())})
		})

	reg.ScanTool("update_note", "Update Note", `Revise an existing note (title, content, tags).`,
		objSchema(map[string]any{
			"note_id": sProp("Note id to revise."),
			"title":   sProp("New title (optional)."),
			"content": sProp("New body (optional)."),
			"tags":    strArrProp("New tags (optional)."),
		}, "note_id"),
		func(c Call, st *Scan) string {
			n, err := st.UpdateNote(c.Str("note_id"), NotePatch{
				Title: c.StrOrNil("title"), Content: c.StrOrNil("content"),
				Tags: c.StrList("tags"),
			})
			if err != nil {
				return c.Fail(err.Error())
			}
			return c.JSON(map[string]any{"success": true, "note_id": n.ID})
		})

	reg.ScanTool("delete_note", "Delete Note", `Delete a note by id.`,
		objSchema(map[string]any{"note_id": sProp("Note id to delete.")}, "note_id"),
		func(c Call, st *Scan) string {
			st.DeleteNote(c.Str("note_id"))
			return c.JSON(map[string]any{"success": true, "note_id": c.Str("note_id")})
		})
}

// --- coverage ---------------------------------------------------------------

func coverageJSON(c *CoverageEntry) map[string]any {
	return map[string]any{
		"id": c.ID, "surface": c.Surface, "risk_area": c.RiskArea, "outcome": c.Outcome,
		"evidence": c.Evidence, "agent_name": c.Agent, "created_at": c.CreatedAt,
		"updated_at": c.UpdatedAt,
	}
}

func regCoverage(reg registrar) {
	reg.ScanTool("record_coverage", "Record Coverage", `Record that you reviewed a surface, and how that review closed.

A scan that only reports findings cannot answer the question every client asks: what did you actually check? This tool captures that negative space. Record an entry whenever you finish assessing a surface for a risk — including (especially including) when you found nothing.

Coverage is not append-only bookkeeping: if this surface and risk already have an entry — yours or another agent's — this call is rejected and returns that entry's id, because two rows for one surface leave the report showing a stale conclusion next to its replacement. Call update_coverage on the id instead.`,
		objSchema(map[string]any{
			"surface":   sProp(`The surface assessed, e.g. "POST /api/users" or "auth/session.py".`),
			"risk_area": sProp(`The risk assessed, e.g. "idor", "sqli", "secrets".`),
			"outcome":   enumProp("One of: "+strings.Join(coverageOutcomesList, ", "), coverageOutcomesList...),
			"evidence":  sProp("Evidence — required for ruled_out / not_applicable / needs_follow_up."),
		}, "surface", "risk_area", "outcome"),
		func(c Call, st *Scan) string {
			entry, err := st.RecordCoverage(CoverageInput{
				Surface: c.Str("surface"), RiskArea: c.Str("risk_area"),
				Outcome: c.Str("outcome"), Evidence: c.Str("evidence"),
				Agent: c.Caller(),
			})
			if err != nil {
				var conflict *CoverageConflictError
				if errors.As(err, &conflict) {
					return c.JSON(map[string]any{
						"success":     false,
						"error":       conflict.Error(),
						"coverage_id": conflict.Existing.ID, "existing_outcome": conflict.Existing.Outcome,
					})
				}
				return c.Fail(err.Error())
			}
			return c.JSON(map[string]any{"success": true, "coverage_id": entry.ID})
		})

	reg.ScanTool("update_coverage", "Update Coverage", `Change how an already-recorded surface closed.

The ledger is shared and mutable: when you resolve a surface another agent left open — or find that a closed one is not — move that entry with update_coverage instead of recording a second one for the same surface. The previous state is kept as history.`,
		objSchema(map[string]any{
			"coverage_id": sProp("Entry id from record_coverage / list_coverage."),
			"outcome":     enumProp("New outcome.", coverageOutcomesList...),
			"evidence":    sProp("What changed — required for ruled_out / not_applicable / needs_follow_up."),
		}, "coverage_id", "outcome"),
		func(c Call, st *Scan) string {
			updated, err := st.UpdateCoverage(c.Str("coverage_id"), c.Str("outcome"), c.Str("evidence"), c.Caller())
			if err != nil {
				return c.Fail(err.Error())
			}
			return c.JSON(map[string]any{"success": true, "coverage_id": updated.ID, "outcome": updated.Outcome})
		})

	reg.ScanTool("list_coverage", "List Coverage", `List coverage entries recorded so far in this scan.

Returns each entry's id, surface, risk_area, outcome, evidence preview, and the agent that recorded it, plus outcome_counts across the whole scan. Filter on needs_follow_up before finishing the scan to see what is still open.`,
		objSchema(map[string]any{
			"outcome": enumProp("Optional outcome filter.", coverageOutcomesList...),
			"surface": sProp("Optional case-insensitive substring filter on the surface name."),
		}),
		func(c Call, st *Scan) string {
			outcome := strings.TrimSpace(c.Str("outcome"))
			surface := strings.ToLower(strings.TrimSpace(c.Str("surface")))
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
			return c.JSON(map[string]any{"success": true, "count": len(entries), "outcome_counts": counts, "entries": entries})
		})
}

// --- threat model -----------------------------------------------------------

func regThreatModel(reg registrar) {
	reg.ScanTool("get_threat_model", "Get Threat Model", `Read the shared threat model for a target. Falls back to listing known models when none exists for the target.`,
		objSchema(map[string]any{"target": sProp("Host, URL, or repository path.")}, "target"),
		func(c Call, st *Scan) string {
			target := strings.TrimSpace(c.Str("target"))
			if m := st.GetThreatModel(target); m != nil {
				return c.JSON(map[string]any{"success": true, "threat_model": m})
			}
			var models []ThreatModel
			for _, m := range st.ListThreatModels() {
				mm := m
				models = append(models, mm)
			}
			return c.JSON(map[string]any{"success": true, "found": false, "known_models": models})
		})

	reg.ScanTool("save_threat_model", "Save Threat Model", `Save (replace) the shared threat model for a target.`,
		objSchema(map[string]any{
			"target": sProp("Host, URL, or repository path the model describes."),
			"model":  sProp("The threat model (markdown): assets, trust boundaries, actors, abuse paths."),
		}, "target", "model"),
		func(c Call, st *Scan) string {
			target := strings.TrimSpace(c.Str("target"))
			if err := st.SaveThreatModel(target, c.Str("model"), c.Caller()); err != nil {
				return c.Fail(err.Error())
			}
			return c.JSON(map[string]any{"success": true, "target": target})
		})

	reg.ScanTool("amend_threat_model", "Amend Threat Model", `Append an attributed correction to a target's threat model.

Use when your testing disproves the shared model — a boundary it calls trusted turns out to be attacker-reachable, a role it did not know about, a host or endpoint it never listed. The amendment is appended, not merged.`,
		objSchema(map[string]any{
			"target":   sProp("The same host, URL, or repository path the model describes."),
			"addendum": sProp("The correction, in Markdown, with the endpoint/host/file/control that proves it."),
		}, "target", "addendum"),
		func(c Call, st *Scan) string {
			target := strings.TrimSpace(c.Str("target"))
			count, err := st.AmendThreatModel(target, c.Str("addendum"), c.Caller())
			if err != nil {
				return c.Fail(err.Error())
			}
			return c.JSON(map[string]any{"success": true, "target": target, "amendment_count": count})
		})
}
