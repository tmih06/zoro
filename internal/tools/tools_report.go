package tools

// Vulnerability + dependency reports, including validation, dedupe, and
// claim-consistency gates.

import (
	"fmt"
	"github.com/tmih06/zoro/internal/params"
	"github.com/tmih06/zoro/internal/report"
	"github.com/tmih06/zoro/internal/store"
	"sort"
	"strings"
)

func cvssBreakdownSchema() map[string]any {
	props := map[string]any{}
	req := []any{}
	keys := make([]string, 0, len(report.CvssValid))
	for k := range report.CvssValid {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		props[k] = map[string]any{"type": "string"}
		req = append(req, k)
	}
	return map[string]any{"type": "object", "properties": props, "required": req}
}

func regReportTools(reg registrar) {
	reg.ScanTool("create_vulnerability_report", "Create Vulnerability Report", `File a confirmed vulnerability as a report.

Call this only for a vulnerability you have actually proven — a working PoC, a concrete request/response, a demonstrated exploit path. Unverified suspicions belong in notes, not here.

Every report needs the full evidence package: description, impact, technical analysis, PoC description AND the actual PoC code, remediation steps, evidence, assumptions, counterevidence, confidence, severity-change conditions, fix effort, and a CVSS v3.1 breakdown (the score and severity are computed from it).

Known-CVE dependency / supply-chain findings that can't be dynamically PoC'd belong in create_dependency_report instead, never here.

If you get a duplicate_of response, do NOT retry — move on to other testing.`,
		objSchema(map[string]any{
			"title": sProp("Short vulnerability title."), "description": sProp("What the vulnerability is."),
			"impact": sProp("What an attacker gains."), "target": sProp("Host, URL, or repository path the finding applies to."),
			"technical_analysis": sProp("Root cause and mechanism."), "poc_description": sProp("What the PoC does."),
			"poc_script_code": sProp("The actual exploit/payload code."), "remediation_steps": sProp("How to fix it."),
			"evidence": sProp("Concrete proof — request/response, output, trace."), "assumptions": sProp("Exploitability prerequisites."),
			"counterevidence":            sProp("The benign explanation you ruled out, or 'none'."),
			"confidence":                 enumProp("high | medium | low", "high", "medium", "low"),
			"confidence_rationale":       sProp("Required when confidence is not 'high'."),
			"severity_change_conditions": sProp("The one concrete piece of evidence that would move the severity."),
			"fix_effort":                 enumProp("trivial | low | medium | high", "trivial", "low", "medium", "high"),
			"cvss_breakdown":             cvssBreakdownSchema(),
			"verification_method":        enumProp("How the finding was proven.", report.VerificationMethods...),
			"endpoint":                   sProp("Affected endpoint, if any."), "method": sProp("HTTP method, if any."),
			"cve": sProp("CVE id, if any."), "cwe": sProp("CWE id, if any."),
			"code_locations":    map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "Optional [{file, start_line, end_line?, snippet?, label?, fix_before?, fix_after?}]."},
			"fix_verification":  sProp("Required when any code_location has fix_after."),
			"fix_pr_body":       sProp("Optional PR body for the fix."),
			"http_exchange_ids": strArrProp("Optional related exchange ids."),
		}, "title", "description", "impact", "target", "technical_analysis", "poc_description", "poc_script_code", "remediation_steps", "evidence", "assumptions", "counterevidence", "confidence", "severity_change_conditions", "fix_effort", "cvss_breakdown"),
		func(c Call, st *store.Scan) string {
			p := c.All()
			rep, errs := report.NewVulnerabilityReport(p, c.Caller())
			if len(errs) > 0 {
				return c.JSON(map[string]any{"success": false, "error": "Validation failed", "errors": errs})
			}
			dup := st.DuplicateReport(rep.Title, rep.Target, &store.DuplicateKey{Endpoint: rep.Endpoint, Method: rep.Method, CWE: rep.CWE})
			if dup != nil {
				return c.JSON(map[string]any{
					"success":      false,
					"error":        fmt.Sprintf("Potential duplicate of '%s' (id=%s) — do not re-report the same vulnerability", dup.Title, dup.ID),
					"duplicate_of": dup.ID, "duplicate_title": dup.Title,
				})
			}
			if !st.EvidenceGrounded(rep.Evidence) {
				return c.JSON(map[string]any{"success": false, "error": "evidence must contain a verbatim excerpt from a real tool output — quote the actual response, not a paraphrase"})
			}
			saved, err := st.AddReport("vuln", &rep)
			if err != nil {
				return c.Fail(err.Error())
			}
			return c.JSON(map[string]any{
				"success": true, "message": fmt.Sprintf("Vulnerability report '%s' created", rep.Title),
				"report_id": saved.ID, "severity": saved.Severity, "cvss_score": *saved.Cvss,
			})
		})

	reg.ScanTool("create_dependency_report", "Create Dependency Report", `File a known-CVE dependency / supply-chain finding.

For vulnerable dependency versions pinned in a manifest or lockfile — the findings a scanner like trivy produces — that cannot be dynamically PoC'd. Never use this for a vulnerability you proved dynamically; that belongs in create_vulnerability_report.

Requires the advisory's published CVSS (advisory_cvss) plus a contextual CVSS breakdown re-rated for this codebase, with reasoning a reader can check. Reachability is a prioritization signal, not proof of exploitability.`,
		objSchema(map[string]any{
			"title": sProp("Short finding title."), "description": sProp("What the advisory is."),
			"target": sProp("Repository path or target the finding applies to."),
			"cve":    sProp("CVE id."), "package_name": sProp("Vulnerable package."),
			"installed_version": sProp("Pinned/installed version."), "package_ecosystem": sProp("npm, pip, maven, go, ..."),
			"impact": sProp("What the vulnerability allows."), "remediation_steps": sProp("Upgrade path / mitigation."),
			"assumptions": sProp("Prerequisites."), "fixed_version": sProp("Version that fixes it, if known."),
			"cwe": sProp("CWE id, if any."), "advisory_cvss": numProp("Published advisory base score 0.0-10.0."),
			"technical_analysis":        sProp("Optional deeper analysis."),
			"fix_effort":                enumProp("trivial | low | medium | high", "trivial", "low", "medium", "high"),
			"introduced_by":             sProp("Direct dependency that pulls this in, if transitive."),
			"dependency_path":           sProp("Dependency chain string."),
			"manifest_path":             sProp("Repo-relative path of the lockfile/manifest where the version was observed."),
			"reachability":              enumProp("not_imported | imported | vulnerable_symbol_used | reachable_call_path | unknown", "not_imported", "imported", "vulnerable_symbol_used", "reachable_call_path", "unknown"),
			"reachability_evidence":     sProp("Evidence for the reachability claim."),
			"contextual_cvss_breakdown": cvssBreakdownSchema(),
			"contextual_cvss_reasoning": sProp("What you observed in this codebase that justifies the contextual rating."),
		}, "title", "description", "target", "cve", "package_name", "installed_version", "package_ecosystem", "impact", "remediation_steps", "assumptions", "advisory_cvss", "fix_effort", "manifest_path", "contextual_cvss_breakdown", "contextual_cvss_reasoning"),
		func(c Call, st *store.Scan) string {
			p := c.All()
			rep, errs := report.NewDependencyReport(p, c.Caller())
			if len(errs) > 0 {
				return c.JSON(map[string]any{"success": false, "error": "Validation failed", "errors": errs})
			}
			if dup := st.DuplicateReport(rep.Title, rep.Target, nil); dup != nil {
				return c.JSON(map[string]any{
					"success":      false,
					"error":        fmt.Sprintf("Potential duplicate (id=%s) — do not re-report the same dependency finding", dup.ID),
					"duplicate_of": dup.ID,
				})
			}
			saved, err := st.AddReport("dep", &rep)
			if err != nil {
				return c.Fail(err.Error())
			}
			return c.JSON(map[string]any{
				"success": true, "message": fmt.Sprintf("Dependency finding '%s' created successfully", rep.Title),
				"report_id": saved.ID, "severity": saved.Severity, "cve": *saved.CVE,
			})
		})

	regUpdateReport(reg)
	regListGetReport(reg)
	regDisprove(reg)
}

func regUpdateReport(reg registrar) {
	props := map[string]any{
		"report_id":      sProp("The report id to revise."),
		"update_reason":  sProp("Why this revision — what new evidence prompted it."),
		"confidence":     enumProp("high | medium | low", "high", "medium", "low"),
		"fix_effort":     enumProp("trivial | low | medium | high", "trivial", "low", "medium", "high"),
		"cvss_breakdown": cvssBreakdownSchema(),
		"cve":            sProp(""), "cwe": sProp(""),
		"code_locations":    map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
		"http_exchange_ids": strArrProp(""),
	}
	for _, f := range report.UpdateTextFields {
		props[f] = sProp("")
	}
	reg.ScanTool("update_vulnerability_report", "Update Vulnerability Report", `Revise a report you (or another agent on this scan) already filed.

This is not deduplication. Use it when new evidence changes the finding — a higher/lower severity, a corrected PoC, a refined fix. A finding keeps its class: a dynamic finding cannot gain dependency metadata, and a dependency finding never carries endpoint/method/PoC — file that proof as its own vulnerability report instead.`,
		objSchema(props, "report_id", "update_reason"),
		func(c Call, st *store.Scan) string {
			p := c.All()
			reportID := params.Str(p, "report_id")
			reason := strings.TrimSpace(params.Str(p, "update_reason"))
			if reason == "" {
				return c.Fail("update_reason is required")
			}
			report := st.GetReport(reportID)
			if report == nil {
				return c.JSON(map[string]any{"success": false, "error": fmt.Sprintf("Report with id '%s' not found", reportID), "report_id": reportID})
			}
			outcome := report.Revise(p, c.Caller(), reason)
			if len(outcome.ValidationErrs) > 0 {
				return c.JSON(map[string]any{"success": false, "error": "Validation failed", "errors": outcome.ValidationErrs, "report_id": reportID})
			}
			if len(outcome.RejectedFields) > 0 {
				return c.JSON(map[string]any{
					"success":   false,
					"error":     fmt.Sprintf("Report '%s' is a %s finding, so it cannot carry %s. File your proof as its own vulnerability report instead of writing it onto this one.", reportID, string(report.Class()), strings.Join(outcome.RejectedFields, ", ")),
					"report_id": reportID, "finding_class": string(report.Class()), "rejected_fields": outcome.RejectedFields,
				})
			}
			if outcome.NeedsContextualReasoning {
				return c.JSON(map[string]any{"success": false, "error": "contextual_cvss_reasoning is required: a dependency finding is re-rated with the cvss_breakdown observed in this codebase together with the reasoning a reader can check", "report_id": reportID})
			}
			if len(outcome.Fields) == 0 {
				return c.JSON(map[string]any{"success": false, "error": fmt.Sprintf("Report '%s' already says this - nothing in your update changes it", reportID), "report_id": reportID})
			}
			if err := st.PutReport(report); err != nil {
				return c.Fail(err.Error())
			}
			var cvssScore any
			if report.Cvss != nil {
				cvssScore = *report.Cvss
			}
			return c.JSON(map[string]any{
				"success": true, "action": "updated",
				"message":        fmt.Sprintf("Report '%s' now carries your revision. Do not file it again.", reportID),
				"report_id":      reportID,
				"updated_fields": outcome.Fields,
				"severity":       report.Severity, "cvss_score": cvssScore,
			})
		})
}

func regListGetReport(reg registrar) {
	reg.ScanTool("list_reports", "List Vulnerability Reports", `List the findings filed so far in this scan — compact rows, not full bodies.

Returns each report's id, title, severity, cvss, confidence, finding_class, cve/cwe, target, endpoint/method, fix_effort, agent, and timestamp.`,
		objSchema(map[string]any{}),
		func(c Call, st *store.Scan) string {
			bySeverity := map[string]int{}
			var rows []map[string]any
			for i := range st.ListReports() {
				r := st.ListReports()[i]
				bySeverity[r.Severity]++
				rows = append(rows, r.ListRow())
			}
			if rows == nil {
				rows = []map[string]any{}
			}
			return c.JSON(map[string]any{"success": true, "count": len(rows), "by_severity": bySeverity, "reports": rows})
		})

	reg.ScanTool("get_report", "Get Report", `Read one filed finding in full by its id.

Returns the complete report body — description, technical analysis, PoC, evidence, remediation, code locations, revision history. Use list_reports first to find the id.`,
		objSchema(map[string]any{"report_id": sProp("Report id from list_reports.")}, "report_id"),
		func(c Call, st *store.Scan) string {
			report := st.GetReport(c.Str("report_id"))
			if report == nil {
				return c.Fail(fmt.Sprintf("Report '%s' not found", c.Str("report_id")))
			}
			return c.JSON(map[string]any{"success": true, "report": report})
		})
}

func regDisprove(reg registrar) {
	reg.ScanTool("disprove_report", "Disprove Report", `Mark a filed vulnerability report as disproven or superseded — the lifecycle counterpart to create_vulnerability_report.

Use when a validator or follow-up testing shows a filed finding is NOT real (by-design behavior, attacker-supplied secret, mislabeled class, non-reproducible) or when a newer report replaces it. Disproven reports stay on file for audit but are excluded from the final report's findings count and flagged in the output.`,
		objSchema(map[string]any{
			"report_id":     sProp("The report id to mark."),
			"status":        enumProp("disproven | superseded", "disproven", "superseded"),
			"reason":        sProp("Why this status — what disproof or replacement evidence showed."),
			"superseded_by": sProp("Report id that replaces this one (for superseded)."),
		}, "report_id", "status", "reason"),
		func(c Call, st *store.Scan) string {
			reportID := c.Str("report_id")
			status := strings.ToLower(strings.TrimSpace(c.Str("status")))
			reason := strings.TrimSpace(c.Str("reason"))
			if status != "disproven" && status != "superseded" {
				return c.Fail(fmt.Sprintf("Invalid status '%s'. Must be one of: disproven, superseded", status))
			}
			if reason == "" {
				return c.Fail("reason is required")
			}
			if status == "superseded" && c.StrOrNil("superseded_by") == nil {
				return c.Fail("superseded_by is required when status=superseded")
			}
			report := st.GetReport(reportID)
			if report == nil {
				return c.JSON(map[string]any{"success": false, "error": fmt.Sprintf("Report with id '%s' not found", reportID), "report_id": reportID})
			}
			if sb := c.StrOrNil("superseded_by"); sb != nil && st.GetReport(*sb) == nil {
				return c.Fail(fmt.Sprintf("Superseding report '%s' not found", *sb))
			}
			report.Disprove(status, reason, c.StrOrNil("superseded_by"), c.Caller())
			if err := st.PutReport(report); err != nil {
				return c.Fail(err.Error())
			}
			return c.JSON(map[string]any{
				"success": true, "report_id": reportID, "status": status,
				"message": fmt.Sprintf("Report '%s' marked %s.", reportID, status),
			})
		})
}
