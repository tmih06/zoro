package tools

// Runtime glue that ompig-slim does not already provide: automatic rolling
// final reports. Scan, fetch, verification, interactive terminal, egress,
// and TOTP helpers live in scripts/zoro_runtime.py or scan-state JSON.

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tmih06/zoro/internal/evidence"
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
