package tools

// Runtime glue that ompig-slim does not already provide: automatic rolling
// final reports and a persistent interactive terminal. Scan, fetch,
// verification, egress, and TOTP helpers live in scripts/zoro_runtime.py.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tmih06/zoro/internal/evidence"
	"github.com/tmih06/zoro/internal/executor"
	"github.com/tmih06/zoro/internal/params"
	"github.com/tmih06/zoro/internal/report"
	"github.com/tmih06/zoro/internal/store"
)

// --- automatic final report ---------------------------------------------------

// WriteFinalReport assembles the current session scan state into
// final-report.json/.md/.sarif. There is no closeout tool: the conversation
// is the scan lifecycle, so zoro refreshes this artifact automatically instead
// of making the model perform a closeout ceremony. Unresolved coverage and
// proof notes are disclosed in the incomplete section instead of blocking output.
func WriteFinalReport(st *store.Scan, sessionFile, executiveSummary string) error {
	scan := st.Record()
	allReports := st.ListReports()
	reports, disproven := report.SplitReportsByStatus(allReports)
	coverage := st.ListCoverage()
	var open []store.CoverageEntry
	for _, e := range coverage {
		if e.Outcome == "needs_follow_up" {
			open = append(open, e)
		}
	}
	reportTitles := map[string]bool{}
	for _, r := range reports {
		reportTitles[report.NormalizeTitle(r.Title)] = true
	}
	var unfiled []store.Note
	for _, n := range st.ListNotes() {
		if n.Category == "findings" && evidence.HasProofMarker(n.Title+"\n"+n.Content) &&
			!reportTitles[report.NormalizeTitle(n.Title)] {
			unfiled = append(unfiled, n)
		}
	}
	var forcedGaps *report.IncompleteGaps
	if len(open) > 0 || len(unfiled) > 0 {
		forcedGaps = &report.IncompleteGaps{
			Forced:                true,
			OpenFollowUps:         openFollowUpRows(open),
			UnfiledProvenFindings: unfiledRows(unfiled),
		}
	}
	mainUsage := store.MainSessionUsage(sessionFile)
	sub := store.CollectSubagentMetrics(sessionFile)
	var scanID, target, scanMode, startedAt *string
	var duration *int64
	if scan != nil {
		scanID = &scan.ScanID
		target = &scan.Target
		scanMode = &scan.ScanMode
		startedAt = &scan.StartedAt
		if tt, err := time.Parse("2006-01-02T15:04:05.000Z", scan.StartedAt); err == nil {
			di := int64(time.Since(tt).Seconds() + 0.5)
			duration = &di
		}
	}
	var disprovenRows []report.DisprovenFindingRow
	for _, r := range disproven {
		disprovenRows = append(disprovenRows, report.DisprovenFindingRow{
			ID: r.ID, Title: r.Title, Status: r.Status, Reason: r.StatusReason,
		})
	}
	findings := reports
	if findings == nil {
		findings = []report.Report{}
	}
	coverageRows := make([]report.CoverageRow, 0, len(coverage))
	for _, e := range coverage {
		coverageRows = append(coverageRows, coverageRowFromEntry(e))
	}
	openRows := make([]report.CoverageRow, 0, len(open))
	for _, e := range open {
		openRows = append(openRows, coverageRowFromEntry(e))
	}
	degradationRows := make([]report.DegradationRow, 0)
	for _, d := range st.ListDegradation() {
		degradationRows = append(degradationRows, degradationRowFromEntry(d))
	}
	summary := strings.TrimSpace(executiveSummary)
	for _, name := range []string{"executive-summary.md", "executive-summary.txt"} {
		if data, err := os.ReadFile(filepath.Join(st.Dir(), name)); err == nil && strings.TrimSpace(string(data)) != "" {
			summary = strings.TrimSpace(string(data))
			break
		}
	}
	payload := report.FinalReport{
		ScanID:           scanID,
		Target:           target,
		ScanMode:         scanMode,
		StartedAt:        startedAt,
		FinishedAt:       params.IsoNow(),
		ExecutiveSummary: summary,
		Metrics: report.FinalMetrics{
			DurationSeconds:    duration,
			MainSessionTokens:  int64PtrOrNil(mainUsage.TotalTokens),
			MainSessionCost:    floatPtrOrNil(mainUsage.CostTotal),
			SubagentTokens:     int64PtrOrNil(sub.SubagentUsage.TotalTokens),
			SubagentCost:       floatPtrOrNil(sub.SubagentUsage.CostTotal),
			SubagentRuns:       sub.SubagentRuns,
			SubagentDurationMs: int64PtrOrNil(sub.SubagentDurationMs),
		},
		Findings:          findings,
		DisprovenFindings: disprovenRows,
		Coverage:          coverageRows,
		OpenFollowUps:     openRows,
		Degradations:      degradationRows,
		Incomplete:        forcedGaps,
	}
	return st.WriteFinalReport(payload)
}

// HasFinalReportInput reports whether the session scan has enough state for a
// useful rolling final report.
func HasFinalReportInput(st *store.Scan) bool {
	return len(st.ListNotes())+len(st.ListReports())+len(st.ListCoverage())+len(st.ListDegradation()) > 0
}

func coverageRowFromEntry(e store.CoverageEntry) report.CoverageRow {
	return report.CoverageRow{
		Agent: e.Agent, CreatedAt: e.CreatedAt, Evidence: e.Evidence, ID: e.ID,
		Outcome: e.Outcome, RiskArea: e.RiskArea, Surface: e.Surface, UpdatedAt: e.UpdatedAt,
	}
}

func degradationRowFromEntry(d store.Degradation) report.DegradationRow {
	return report.DegradationRow{Agent: d.Agent, CreatedAt: d.CreatedAt, Detail: d.Detail, ID: d.ID, Reason: d.Reason}
}

func int64PtrOrNil(v int64) *int64 {
	if v == 0 {
		return nil
	}
	return &v
}

func floatPtrOrNil(v float64) *float64 {
	if v == 0 {
		return nil
	}
	return &v
}

func degradationToAny(degs []store.Degradation) []any {
	out := make([]any, len(degs))
	for i, d := range degs {
		out[i] = map[string]any{
			"id": d.ID, "reason": d.Reason, "detail": d.Detail, "agent": d.Agent, "createdAt": d.CreatedAt,
		}
	}
	return out
}

// --- terminal ------------------------------------------------------------------

// terminalAction implements the terminal tool over an executor.Executor.
func terminalAction(ex executor.Executor, owner, action, sessionID, input, command string) map[string]any {
	if action == "" {
		action = "spawn"
	}
	switch action {
	case "list":
		rows := []map[string]any{}
		for _, info := range ex.ListTerminals(owner) {
			rows = append(rows, map[string]any{
				"id": info.ID, "created_at": info.CreatedAt, "last_used": info.LastUsed, "buffer_size": info.BufferSize,
			})
		}
		return map[string]any{"success": true, "sessions": rows}
	case "spawn":
		if command == "" {
			command = "bash"
		}
		info, err := ex.SpawnTerminal(owner, command)
		if err != nil {
			if errors.Is(err, executor.ErrTerminalLimit) {
				return map[string]any{"success": false, "error": "Terminal limit reached (8). Kill an existing terminal before spawning another."}
			}
			return map[string]any{"success": false, "error": "terminal spawn failed: " + err.Error()}
		}
		return map[string]any{
			"success": true, "session_id": info.ID,
			"message": fmt.Sprintf("Session %s spawned. Use send/read to interact.", info.ID),
		}
	}
	switch action {
	case "send":
		if input == "" {
			return map[string]any{"success": false, "error": "input is required for send"}
		}
		if err := ex.SendTerminal(owner, sessionID, input); err != nil {
			if errors.Is(err, executor.ErrTerminalNotFound) {
				return map[string]any{"success": false, "error": fmt.Sprintf("Session '%s' not found. Use list to see active sessions.", sessionID)}
			}
			return map[string]any{"success": false, "error": err.Error()}
		}
		return map[string]any{"success": true, "session_id": sessionID, "message": "Input sent"}
	case "read":
		out, err := ex.ReadTerminal(owner, sessionID)
		if err != nil {
			return map[string]any{"success": false, "error": fmt.Sprintf("Session '%s' not found. Use list to see active sessions.", sessionID)}
		}
		if out == "" {
			out = "(no output)"
		}
		return map[string]any{"success": true, "session_id": sessionID, "output": out}
	case "kill":
		if err := ex.KillTerminal(owner, sessionID); err != nil {
			return map[string]any{"success": false, "error": fmt.Sprintf("Session '%s' not found. Use list to see active sessions.", sessionID)}
		}
		return map[string]any{"success": true, "session_id": sessionID, "message": "Session killed"}
	}
	return map[string]any{"success": false, "error": fmt.Sprintf("Unknown action '%s'", action)}
}

func openFollowUpRows(open []store.CoverageEntry) []report.OpenFollowUpRow {
	out := make([]report.OpenFollowUpRow, 0, len(open))
	for _, e := range open {
		ev := e.Evidence
		if len(ev) > 200 {
			ev = ev[:200]
		}
		out = append(out, report.OpenFollowUpRow{Evidence: ev, ID: e.ID, RiskArea: e.RiskArea, Surface: e.Surface})
	}
	return out
}

func unfiledRows(notes []store.Note) []report.UnfiledFindingRow {
	out := make([]report.UnfiledFindingRow, 0, len(notes))
	for _, n := range notes {
		out = append(out, report.UnfiledFindingRow{NoteID: n.ID, Title: n.Title})
	}
	return out
}

func regTerminal(reg registrar, ex executor.Executor) {
	reg.Tool("terminal", "Terminal", `Run commands in a persistent interactive shell session — for SSH, nc, msfconsole, python REPLs, and other stateful tools.

Unlike bash (one-shot), terminal keeps a session alive across calls. Use session_id to send input to an existing session, or omit to spawn a new one. Sessions run inside the zoro container.

Actions:
- spawn (default): start a new session, return its id
- send: write input to a session (session_id + input required)
- read: drain the session's output buffer (session_id required)
- kill: terminate a session (session_id required)
- list: show all active sessions`,
		objSchema(map[string]any{
			"action":     enumProp("What to do (default: spawn).", "spawn", "send", "read", "kill", "list"),
			"session_id": sProp("Session id for send/read/kill."),
			"input":      sProp("Input to write for send (newline appended automatically)."),
			"command":    sProp("Command to run for spawn (default: bash)."),
		}),
		func(c Call) string {
			owner := c.RootStore().StateRoot()
			return c.JSON(terminalAction(ex, owner, c.Str("action"), strings.TrimSpace(c.Str("session_id")), c.Str("input"), c.Str("command")))
		})
}
