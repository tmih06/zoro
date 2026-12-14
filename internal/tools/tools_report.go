package tools

// Vulnerability + dependency report creation, including validation, dedupe,
// evidence grounding, CVSS scoring, and Markdown rendering. Report inspection,
// revision, and lifecycle edits intentionally use native file tools.

import (
	"fmt"
	"github.com/tmih06/zoro/internal/report"
	"github.com/tmih06/zoro/internal/store"
	"sort"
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

Call this only for a vulnerability you have actually proven — a working PoC, a concrete request/response, a demonstrated exploit path. Unverified suspicions belong in scan notes JSON, not here.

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

}
