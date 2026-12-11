package zoro

// Vulnerability + dependency reports — Go port of the report section of
// omp-strix src/tools.ts, including its validation, dedupe, and
// claim-consistency gates.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	sdk "github.com/MichaelKinsy/PiG/extensions/sdk"
)

var cvssValid = map[string][]string{
	"attack_vector":       {"N", "A", "L", "P"},
	"attack_complexity":   {"L", "H"},
	"privileges_required": {"N", "L", "H"},
	"user_interaction":    {"N", "R"},
	"scope":               {"U", "C"},
	"confidentiality":     {"N", "L", "H"},
	"integrity":           {"N", "L", "H"},
	"availability":        {"N", "L", "H"},
}

var cvssKeyMap = map[string]string{
	"attack_vector": "AV", "attack_complexity": "AC", "privileges_required": "PR",
	"user_interaction": "UI", "scope": "S", "confidentiality": "C", "integrity": "I", "availability": "A",
}

// ToCvssMetrics maps snake_case tool params to CVSS spec keys.
func ToCvssMetrics(breakdown map[string]any) map[string]string {
	out := map[string]string{}
	for snake, short := range cvssKeyMap {
		if v, ok := breakdown[snake].(string); ok {
			out[short] = v
		}
	}
	return out
}

func cvssBreakdownSchema() map[string]any {
	props := map[string]any{}
	req := []any{}
	keys := make([]string, 0, len(cvssValid))
	for k := range cvssValid {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		props[k] = map[string]any{"type": "string"}
		req = append(req, k)
	}
	return map[string]any{"type": "object", "properties": props, "required": req}
}

var requiredReportFields = map[string]string{
	"title":              "Title cannot be empty",
	"description":        "Description cannot be empty",
	"impact":             "Impact cannot be empty",
	"target":             "Target cannot be empty",
	"technical_analysis": "Technical analysis cannot be empty",
	"poc_description":    "PoC description cannot be empty",
	"poc_script_code":    "PoC script/code is REQUIRED - provide the actual exploit/payload",
	"remediation_steps":  "Remediation steps cannot be empty",
	"evidence":           "Evidence cannot be empty - provide concrete proof of the finding",
	"assumptions":        "Assumptions cannot be empty - state exploitability prerequisites",
}

var (
	validFixEffort    = map[string]bool{"trivial": true, "low": true, "medium": true, "high": true}
	validConfidence   = map[string]bool{"high": true, "medium": true, "low": true}
	validReachability = map[string]bool{
		"not_imported": true, "imported": true, "vulnerable_symbol_used": true,
		"reachable_call_path": true, "unknown": true,
	}
)

const maxContextualReasoning = 2000

var updateTextFields = []string{
	"title", "description", "impact", "target", "technical_analysis",
	"poc_description", "poc_script_code", "remediation_steps", "evidence",
	"assumptions", "counterevidence", "confidence_rationale",
	"severity_change_conditions", "endpoint", "method", "fix_verification",
	"fix_pr_body", "contextual_cvss_reasoning",
}

var dynamicOnlyUpdateFields = map[string]bool{
	"endpoint": true, "method": true, "poc_description": true,
	"poc_script_code": true, "http_exchange_ids": true,
}
var dependencyOnlyUpdateFields = map[string]bool{"contextual_cvss_reasoning": true}

var (
	cveExtractRe = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
	cweExtractRe = regexp.MustCompile(`CWE-\d+`)
	cveValidRe   = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	cweValidRe   = regexp.MustCompile(`^CWE-\d+$`)
)

func extractCVE(raw string) string {
	if m := cveExtractRe.FindString(raw); m != "" {
		return m
	}
	return strings.TrimSpace(raw)
}

func extractCWE(raw string) string {
	if m := cweExtractRe.FindString(raw); m != "" {
		return m
	}
	return strings.TrimSpace(raw)
}

func validateCvssBreakdown(breakdown any) []string {
	b, ok := breakdown.(map[string]any)
	if !ok {
		return []string{"cvss_breakdown is required: all 8 CVSS v3.1 metrics"}
	}
	var errors []string
	keys := make([]string, 0, len(cvssValid))
	for k := range cvssValid {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, name := range keys {
		valid := cvssValid[name]
		v, _ := b[name].(string)
		found := false
		for _, allowed := range valid {
			if v == allowed {
				found = true
			}
		}
		if !found {
			errors = append(errors, fmt.Sprintf("Invalid cvss_breakdown %s: %s. Must be one of: %s", name, fmt.Sprint(b[name]), strings.Join(valid, ", ")))
		}
	}
	return errors
}

func validateIdentifiers(cve, cwe *string) (*string, *string, []string) {
	var errors []string
	var outCve, outCwe *string
	if cve != nil {
		v := extractCVE(*cve)
		outCve = &v
		if !cveValidRe.MatchString(v) {
			errors = append(errors, fmt.Sprintf("invalid CVE format: '%s' (expected 'CVE-YYYY-NNNNN')", v))
		}
	}
	if cwe != nil {
		v := extractCWE(*cwe)
		outCwe = &v
		if !cweValidRe.MatchString(v) {
			errors = append(errors, fmt.Sprintf("invalid CWE format: '%s' (expected 'CWE-NNN')", v))
		}
	}
	return outCve, outCwe, errors
}

func validateAnalysisFields(counterevidence, confidence string, rationale *string, severityChange string) []string {
	var errors []string
	if strings.TrimSpace(counterevidence) == "" {
		errors = append(errors, "counterevidence cannot be empty - name the benign explanation you ruled out, or state explicitly that none exists")
	}
	if strings.TrimSpace(severityChange) == "" {
		errors = append(errors, "severity_change_conditions cannot be empty - state the one concrete piece of evidence that would raise or lower the severity")
	}
	if !validConfidence[confidence] {
		errors = append(errors, fmt.Sprintf("Invalid confidence: '%s'. Must be one of: high, medium, low", confidence))
	} else if confidence != "high" && (rationale == nil || strings.TrimSpace(*rationale) == "") {
		errors = append(errors, "confidence_rationale is required when confidence is not 'high' - name the assumption your rating leans on")
	}
	return errors
}

func validateFixVerification(locations []map[string]any, fixVerification *string) []string {
	hasFix := false
	for _, l := range locations {
		if v, ok := l["fix_after"]; ok && v != nil && fmt.Sprint(v) != "" {
			hasFix = true
		}
	}
	if !hasFix || (fixVerification != nil && strings.TrimSpace(*fixVerification) != "") {
		return nil
	}
	return []string{"fix_verification is REQUIRED when any code_location carries a 'fix_after' - a suggestion a reviewer can click to apply must be verified first. State, in order: (1) security closure - re-trace the source->sink path through the PATCHED code and say why it is now blocked; (2) bypass review - name the equivalent sinks, sibling call sites, and alternate malicious input classes you checked; (3) preserved behavior - the legitimate inputs, APIs, and error semantics that still work; (4) how each was checked (executed vs. reasoned), naming any unrun check as an explicit gap. If you cannot make these statements, drop 'fix_after' and leave the location informational."}
}

func normalizeCodeLocations(raw any) []map[string]any {
	arr, ok := raw.([]any)
	if !ok {
		return nil
	}
	var out []map[string]any
	for _, item := range arr {
		l, ok := item.(map[string]any)
		if !ok {
			continue
		}
		file, ok := l["file"].(string)
		if !ok || strings.TrimSpace(file) == "" {
			continue
		}
		start, ok := l["start_line"].(float64)
		if !ok || start != float64(int(start)) {
			continue
		}
		out = append(out, l)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func validateCodeLocations(locations []map[string]any) []string {
	var errors []string
	for _, loc := range locations {
		file := fmt.Sprint(loc["file"])
		if strings.HasPrefix(file, "/") || strings.Contains(file, "..") {
			errors = append(errors, fmt.Sprintf("code_location file must be a relative path within the target, got '%s'", file))
		}
	}
	return errors
}

func findingClassOf(report Report) string {
	if declared := strings.ToLower(reportStr(report, "findingClass")); declared != "" {
		return declared
	}
	if _, ok := report["dependency_metadata"]; ok {
		return "dependency_cve"
	}
	return "dynamic"
}

func findDuplicate(st *Store, title, target string) Report {
	t := normalizeTitle(title)
	tgt := strings.ToLower(strings.TrimSpace(target))
	for _, r := range st.ListReports() {
		if normalizeTitle(reportStr(r, "title")) == t &&
			strings.ToLower(strings.TrimSpace(reportStr(r, "target"))) == tgt {
			return r
		}
	}
	return nil
}

func findFuzzyDuplicate(st *Store, title, target string, endpoint, method, cwe *string) Report {
	ep := target
	if endpoint != nil {
		ep = *endpoint
	}
	mth := ""
	if method != nil {
		mth = *method
	}
	c := ""
	if cwe != nil {
		c = *cwe
	}
	key := FindingKey(mth, ep, "", c)
	t := normalizeTitle(title)
	for _, r := range st.ListReports() {
		rep := r
		ep2 := reportStr(rep, "endpoint")
		if ep2 == "" {
			ep2 = reportStr(rep, "target")
		}
		rKey := FindingKey(reportStr(rep, "method"), ep2, "", reportStr(rep, "cwe"))
		if key == rKey {
			return rep
		}
		if JaccardSimilarity(t, normalizeTitle(reportStr(rep, "title"))) > 0.7 {
			return rep
		}
	}
	return nil
}

// checkEvidenceGrounding requires a verbatim 20-char excerpt of the evidence
// in a recent raw tool output (dir/raw-output, fed by the tool_result hook).
func checkEvidenceGrounding(st *Store, evidence string) bool {
	rawDir := filepath.Join(st.scanPath, "raw-output")
	entries, err := os.ReadDir(rawDir)
	if err != nil {
		return true // no outputs yet — can't verify
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)
	if len(files) > 20 {
		files = files[len(files)-20:]
	}
	const excerptLen = 20
	for _, name := range files {
		data, err := os.ReadFile(filepath.Join(rawDir, name))
		if err != nil {
			continue
		}
		content := string(data)
		for i := 0; i+excerptLen <= len(evidence); i++ {
			if strings.Contains(content, evidence[i:i+excerptLen]) {
				return true
			}
		}
	}
	return false
}

var verificationMethods = []string{
	"exploited", "time_based", "data_extracted", "callback_received",
	"error_based", "state_changed", "reflected", "manual_verified",
}

var nonReflectableCWEs = map[string]bool{
	"CWE-918": true, "CWE-78": true, "CWE-94": true, "CWE-89": true,
	"CWE-639": true, "CWE-287": true, "CWE-22": true, "CWE-502": true,
}

var fabricationPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bsimulat(ed|ion|e)\b`),
	regexp.MustCompile(`(?i)\bfor demonstration purposes?\b`),
	regexp.MustCompile(`(?i)\bhypothetic(al|ally)\b`),
	regexp.MustCompile(`(?i)\bmock(ed|ing)?\b`),
	regexp.MustCompile(`(?i)\bassuming (we have |already )?(admin|root|authenticated) access\b`),
	regexp.MustCompile(`(?i)\bwould (probably|likely) (work|succeed|execute)\b`),
	regexp.MustCompile(`(?i)\bif this were vulnerable\b`),
}

var (
	impactIntegrityRe = regexp.MustCompile(`(?i)\b(modified|deleted|created|wrote|overwrit|escalat\w*|takeover|password changed|state change|inserted|updated)\b`)
	impactAvailRe     = regexp.MustCompile(`(?i)\b(crash|crashed|outage|shutdown|denial|exhaust\w*|rce|command execution|code execution|unresponsive|oom)\b`)
	impactConfRe      = regexp.MustCompile(`(?i)\b(extract\w*|dump\w*|exfiltrat\w*|/etc/passwd|/etc/shadow|password hash|credential|token|secret|union select|information_schema|@@version|uid=|root:|169\.254\.169\.254|metadata\.google|interactsh|oast|callback received)\b`)
	sqliNativeRe      = regexp.MustCompile(`(?i)\b(sql|union select|information_schema|@@version|select .* from|sqlmap|syntax error|mysql|postgres|sqlite|ora-\d+|odbc|jdbc|query)\b`)
	rceTranscriptRe   = regexp.MustCompile(`(?i)\b(uid=|gid=|/bin/(ba)?sh|uname -a|whoami|id;|command execution|rce)\b`)
	sqlTitleRe        = regexp.MustCompile(`(?i)\bsql\s*injection\b|\bsqli\b`)
)

func claimConsistencyErrors(p map[string]any, cwe *string) []string {
	var errors []string
	corpus := strings.ToLower(strings.Join([]string{
		pStr(p, "evidence"), pStr(p, "poc_script_code"),
		pStr(p, "technical_analysis"), pStr(p, "impact"),
	}, "\n"))
	for _, pat := range fabricationPatterns {
		if pat.MatchString(corpus) {
			errors = append(errors, fmt.Sprintf("Evidence contains simulation/hypothetical language (%s) — file only demonstrated findings; hypotheses belong in notes", pat.String()))
			break
		}
	}
	method := pStrOrNull(p, "verification_method")
	if method != nil {
		valid := false
		for _, m := range verificationMethods {
			if *method == m {
				valid = true
			}
		}
		if !valid {
			errors = append(errors, fmt.Sprintf("Invalid verification_method: '%s'. Must be one of: %s", *method, strings.Join(verificationMethods, ", ")))
		}
		if *method == "reflected" && cwe != nil && nonReflectableCWEs[*cwe] {
			errors = append(errors, fmt.Sprintf("verification_method 'reflected' cannot prove %s — this class requires a server-side effect (data returned, state change, OOB callback, or differential timing)", *cwe))
		}
	}
	b, _ := p["cvss_breakdown"].(map[string]any)
	if b["integrity"] == "H" && !impactIntegrityRe.MatchString(corpus) {
		errors = append(errors, "cvss integrity:H requires demonstrated state change — evidence must show data modified/deleted/created, privilege escalation, or takeover")
	}
	if b["availability"] == "H" && !impactAvailRe.MatchString(corpus) {
		errors = append(errors, "cvss availability:H requires demonstrated service impact — crash, outage, resource exhaustion, or code execution")
	}
	if b["confidentiality"] == "H" && !impactConfRe.MatchString(corpus) {
		errors = append(errors, "cvss confidentiality:H requires extracted sensitive data — credentials, tokens, /etc/passwd, DB rows, or proven RCE/SQLi")
	}
	isSqli := (cwe != nil && *cwe == "CWE-89") || sqlTitleRe.MatchString(pStr(p, "title"))
	if isSqli && rceTranscriptRe.MatchString(corpus) && !sqliNativeRe.MatchString(corpus) {
		errors = append(errors, "SQLi claim lacks SQL-native evidence — proof shows command-execution output only; data dumped via a different RCE bug does not prove SQL injection")
	}
	return errors
}

func codeLocationsAny(locs []map[string]any) []any {
	if locs == nil {
		return nil
	}
	out := make([]any, len(locs))
	for i, l := range locs {
		out[i] = l
	}
	return out
}

func regReportTools(reg regFunc) {
	reg("create_vulnerability_report", "Create Vulnerability Report", `File a confirmed vulnerability as a report.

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
			"verification_method":        enumProp("How the finding was proven.", verificationMethods...),
			"endpoint":                   sProp("Affected endpoint, if any."), "method": sProp("HTTP method, if any."),
			"cve": sProp("CVE id, if any."), "cwe": sProp("CWE id, if any."),
			"code_locations":    map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "Optional [{file, start_line, end_line?, snippet?, label?, fix_before?, fix_after?}]."},
			"fix_verification":  sProp("Required when any code_location has fix_after."),
			"fix_pr_body":       sProp("Optional PR body for the fix."),
			"http_exchange_ids": strArrProp("Optional related exchange ids."),
		}, "title", "description", "impact", "target", "technical_analysis", "poc_description", "poc_script_code", "remediation_steps", "evidence", "assumptions", "counterevidence", "confidence", "severity_change_conditions", "fix_effort", "cvss_breakdown"),
		func(ctx sdk.Context, p map[string]any) (any, error) {
			st, ok := scanStore(ctx)
			if !ok {
				return noScan(), nil
			}
			var errors []string
			keys := make([]string, 0, len(requiredReportFields))
			for k := range requiredReportFields {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, name := range keys {
				if strings.TrimSpace(pStr(p, name)) == "" {
					errors = append(errors, requiredReportFields[name])
				}
			}
			confidence := strings.ToLower(pStr(p, "confidence"))
			errors = append(errors, validateAnalysisFields(pStr(p, "counterevidence"), confidence, pStrOrNull(p, "confidence_rationale"), pStr(p, "severity_change_conditions"))...)
			fixEffort := strings.ToLower(pStr(p, "fix_effort"))
			if !validFixEffort[fixEffort] {
				errors = append(errors, fmt.Sprintf("Invalid fix_effort: '%s'. Must be one of: trivial, low, medium, high", fixEffort))
			}
			errors = append(errors, validateCvssBreakdown(p["cvss_breakdown"])...)
			locations := normalizeCodeLocations(p["code_locations"])
			if locations != nil {
				errors = append(errors, validateCodeLocations(locations)...)
			}
			errors = append(errors, validateFixVerification(locations, pStrOrNull(p, "fix_verification"))...)
			cve, cwe, idErrs := validateIdentifiers(pStrOrNull(p, "cve"), pStrOrNull(p, "cwe"))
			errors = append(errors, idErrs...)
			errors = append(errors, claimConsistencyErrors(p, cwe)...)
			if len(errors) > 0 {
				return jstr(map[string]any{"success": false, "error": "Validation failed", "errors": errors}), nil
			}
			breakdown, _ := p["cvss_breakdown"].(map[string]any)
			cvss, cvssErr := CvssBaseScore(ToCvssMetrics(breakdown))
			if cvssErr != "" {
				return jstr(map[string]any{"success": false, "error": "Validation failed", "errors": []string{cvssErr}}), nil
			}
			title := pStr(p, "title")
			target := pStr(p, "target")
			dup := findDuplicate(st, title, target)
			if dup == nil {
				dup = findFuzzyDuplicate(st, title, target, pStrOrNull(p, "endpoint"), pStrOrNull(p, "method"), cwe)
			}
			if dup != nil {
				return jstr(map[string]any{
					"success":      false,
					"error":        fmt.Sprintf("Potential duplicate of '%s' (id=%s) — do not re-report the same vulnerability", reportStr(dup, "title"), reportStr(dup, "id")),
					"duplicate_of": reportStr(dup, "id"), "duplicate_title": reportStr(dup, "title"),
				}), nil
			}
			if !checkEvidenceGrounding(st, pStr(p, "evidence")) {
				return jstr(map[string]any{"success": false, "error": "evidence must contain a verbatim excerpt from a real tool output — quote the actual response, not a paraphrase"}), nil
			}
			report := Report{
				"findingClass": "dynamic", "agent": CallerAgent(ctx),
				"createdAt": isoNow(), "updatedAt": isoNow(), "revisions": []any{},
				"title": title, "description": pStr(p, "description"),
				"severity": cvss.Severity, "impact": pStr(p, "impact"), "target": target,
				"technical_analysis": pStr(p, "technical_analysis"),
				"poc_description":    pStr(p, "poc_description"), "poc_script_code": pStr(p, "poc_script_code"),
				"remediation_steps": pStr(p, "remediation_steps"), "evidence": pStr(p, "evidence"),
				"assumptions": pStr(p, "assumptions"), "counterevidence": pStr(p, "counterevidence"),
				"confidence": confidence, "confidence_rationale": strPtrOrNil(pStrOrNull(p, "confidence_rationale")),
				"severity_change_conditions": pStr(p, "severity_change_conditions"),
				"fix_effort":                 fixEffort, "cvss": cvss.Score, "cvss_breakdown": p["cvss_breakdown"],
				"endpoint": strPtrOrNil(pStrOrNull(p, "endpoint")), "method": strPtrOrNil(pStrOrNull(p, "method")),
				"cve": strPtrOrNil(cve), "cwe": strPtrOrNil(cwe),
				"verification_method": strPtrOrNil(pStrOrNull(p, "verification_method")),
				"code_locations":      codeLocationsAny(locations),
				"fix_verification":    strPtrOrNil(pStrOrNull(p, "fix_verification")),
				"fix_pr_body":         strPtrOrNil(pStrOrNull(p, "fix_pr_body")),
				"http_exchange_ids":   anyListOrEmpty(pStrList(p, "http_exchange_ids")),
			}
			saved, err := st.AddReport("vuln", report)
			if err != nil {
				return errJSON(err.Error()), nil
			}
			return jstr(map[string]any{
				"success": true, "message": fmt.Sprintf("Vulnerability report '%s' created", title),
				"report_id": saved["id"], "severity": cvss.Severity, "cvss_score": cvss.Score,
			}), nil
		})

	reg("create_dependency_report", "Create Dependency Report", `File a known-CVE dependency / supply-chain finding.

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
		func(ctx sdk.Context, p map[string]any) (any, error) {
			st, ok := scanStore(ctx)
			if !ok {
				return noScan(), nil
			}
			var errors []string
			for _, name := range []string{"title", "description", "target", "package_name", "installed_version", "package_ecosystem", "impact", "remediation_steps", "assumptions"} {
				if strings.TrimSpace(pStr(p, name)) == "" {
					errors = append(errors, name+" cannot be empty")
				}
			}
			cve, cwe, idErrs := validateIdentifiers(pStrOrNull(p, "cve"), pStrOrNull(p, "cwe"))
			errors = append(errors, idErrs...)
			if cve == nil {
				errors = append(errors, "cve is required: the advisory's CVE id (expected 'CVE-YYYY-NNNNN')")
			}
			fixEffort := strings.ToLower(pStr(p, "fix_effort"))
			if !validFixEffort[fixEffort] {
				errors = append(errors, fmt.Sprintf("Invalid fix_effort: '%s'. Must be one of: trivial, low, medium, high", fixEffort))
			}
			manifestPath := strings.TrimSpace(pStr(p, "manifest_path"))
			if manifestPath == "" {
				errors = append(errors, "manifest_path is required: the repo-relative path of the lockfile/manifest where the vulnerable version was observed")
			} else if strings.HasPrefix(manifestPath, "/") || strings.Contains(manifestPath, "\\") || hasBadPathSegment(manifestPath) {
				errors = append(errors, fmt.Sprintf("manifest_path must be a relative path within the repository, got '%s'", manifestPath))
			}
			advisoryCvss, isNum := p["advisory_cvss"].(float64)
			if !isNum || advisoryCvss < 0 || advisoryCvss > 10 {
				errors = append(errors, "advisory_cvss is required: the published advisory base score (0.0-10.0)")
			}
			reachability := pStr(p, "reachability")
			if reachability == "" {
				reachability = "unknown"
			}
			if !validReachability[reachability] {
				errors = append(errors, fmt.Sprintf("Invalid reachability: '%s'", reachability))
			}
			errors = append(errors, validateCvssBreakdown(p["contextual_cvss_breakdown"])...)
			reasoning := strings.TrimSpace(pStr(p, "contextual_cvss_reasoning"))
			if reasoning == "" {
				errors = append(errors, "contextual_cvss_reasoning is required: state what you observed in this codebase that justifies the contextual rating")
			}
			if len(errors) > 0 {
				return jstr(map[string]any{"success": false, "error": "Validation failed", "errors": errors}), nil
			}
			breakdown, _ := p["contextual_cvss_breakdown"].(map[string]any)
			cvss, cvssErr := CvssBaseScore(ToCvssMetrics(breakdown))
			if cvssErr != "" {
				return jstr(map[string]any{"success": false, "error": "Validation failed", "errors": []string{cvssErr}}), nil
			}
			title := pStr(p, "title")
			if dup := findDuplicate(st, title, pStr(p, "target")); dup != nil {
				return jstr(map[string]any{
					"success":      false,
					"error":        fmt.Sprintf("Potential duplicate (id=%s) — do not re-report the same dependency finding", reportStr(dup, "id")),
					"duplicate_of": reportStr(dup, "id"),
				}), nil
			}
			metadata := map[string]any{
				"package_name":              strings.TrimSpace(pStr(p, "package_name")),
				"installed_version":         strings.TrimSpace(pStr(p, "installed_version")),
				"advisory_cvss":             advisoryCvss,
				"package_ecosystem":         strings.TrimSpace(pStr(p, "package_ecosystem")),
				"manifest_path":             manifestPath,
				"contextual_cvss_breakdown": p["contextual_cvss_breakdown"],
				"contextual_cvss_score":     cvss.Score,
				"contextual_cvss_vector":    cvss.Vector,
				"contextual_cvss_reasoning": truncateRunes(reasoning, maxContextualReasoning),
				"reachability":              reachability,
			}
			for _, k := range []string{"fixed_version", "introduced_by", "dependency_path", "reachability_evidence"} {
				if v := pStrOrNull(p, k); v != nil {
					metadata[k] = *v
				}
			}
			evidence := fmt.Sprintf("**Advisory evidence:** `%s` applies to `%s` at installed version `%s`.",
				*cve, metadata["package_name"], metadata["installed_version"])
			if v, ok := metadata["fixed_version"]; ok {
				evidence += fmt.Sprintf(" The advisory is fixed in `%s`.", v)
			}
			if v, ok := metadata["introduced_by"]; ok {
				evidence += fmt.Sprintf("\n\n**Transitive dependency:** introduced by the direct dependency `%s`.", v)
			}
			if v, ok := metadata["dependency_path"]; ok {
				evidence += fmt.Sprintf("\n\n**Dependency chain:** `%s`", v)
			}
			report := Report{
				"findingClass": "dependency_cve", "agent": CallerAgent(ctx),
				"createdAt": isoNow(), "updatedAt": isoNow(), "revisions": []any{},
				"title": title, "description": pStr(p, "description"),
				"severity": cvss.Severity, "impact": pStr(p, "impact"), "target": pStr(p, "target"),
				"technical_analysis": strPtrOrNil(pStrOrNull(p, "technical_analysis")),
				"remediation_steps":  pStr(p, "remediation_steps"), "evidence": evidence,
				"assumptions": pStr(p, "assumptions"), "fix_effort": fixEffort,
				"cvss": cvss.Score, "cve": strPtrOrNil(cve), "cwe": strPtrOrNil(cwe),
				"dependency_metadata": metadata,
			}
			saved, err := st.AddReport("dep", report)
			if err != nil {
				return errJSON(err.Error()), nil
			}
			return jstr(map[string]any{
				"success": true, "message": fmt.Sprintf("Dependency finding '%s' created successfully", title),
				"report_id": saved["id"], "severity": cvss.Severity, "cve": *cve,
			}), nil
		})

	regUpdateReport(reg)
	regListGetReport(reg)
	regDisprove(reg)
}

func hasBadPathSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

func strPtrOrNil(s *string) any {
	if s == nil {
		return nil
	}
	return *s
}

func anyListOrEmpty(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	if out == nil {
		out = []any{}
	}
	return out
}

func regUpdateReport(reg regFunc) {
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
	for _, f := range updateTextFields {
		props[f] = sProp("")
	}
	reg("update_vulnerability_report", "Update Vulnerability Report", `Revise a report you (or another agent on this scan) already filed.

This is not deduplication. Use it when new evidence changes the finding — a higher/lower severity, a corrected PoC, a refined fix. A finding keeps its class: a dynamic finding cannot gain dependency metadata, and a dependency finding never carries endpoint/method/PoC — file that proof as its own vulnerability report instead.`,
		objSchema(props, "report_id", "update_reason"),
		func(ctx sdk.Context, p map[string]any) (any, error) {
			st, ok := scanStore(ctx)
			if !ok {
				return noScan(), nil
			}
			reportID := pStr(p, "report_id")
			reason := strings.TrimSpace(pStr(p, "update_reason"))
			if reason == "" {
				return errJSON("update_reason is required"), nil
			}
			report := st.GetReport(reportID)
			if report == nil {
				return jstr(map[string]any{"success": false, "error": fmt.Sprintf("Report with id '%s' not found", reportID), "report_id": reportID}), nil
			}
			var errors []string
			changes := map[string]any{}
			for _, name := range updateTextFields {
				if v := pStrOrNull(p, name); v != nil {
					changes[name] = *v
				}
			}
			if conf := pStrOrNull(p, "confidence"); conf != nil {
				c := strings.ToLower(*conf)
				if !validConfidence[c] {
					errors = append(errors, fmt.Sprintf("Invalid confidence: '%s'. Must be one of: high, medium, low", c))
				} else {
					changes["confidence"] = c
				}
			}
			if fe := pStrOrNull(p, "fix_effort"); fe != nil {
				f := strings.ToLower(*fe)
				if !validFixEffort[f] {
					errors = append(errors, fmt.Sprintf("Invalid fix_effort: '%s'. Must be one of: trivial, low, medium, high", f))
				} else {
					changes["fix_effort"] = f
				}
			}
			if bd, present := p["cvss_breakdown"]; present && bd != nil {
				cvssErrs := validateCvssBreakdown(bd)
				errors = append(errors, cvssErrs...)
				if len(cvssErrs) == 0 {
					bmap, _ := bd.(map[string]any)
					cvss, cvssErr := CvssBaseScore(ToCvssMetrics(bmap))
					if cvssErr != "" {
						errors = append(errors, cvssErr)
					} else {
						changes["cvss_breakdown"] = bd
						changes["cvss"] = cvss.Score
						changes["severity"] = cvss.Severity
						changes["cvss_vector"] = cvss.Vector
					}
				}
			}
			if cl, present := p["code_locations"]; present && cl != nil {
				locations := normalizeCodeLocations(cl)
				if locations != nil {
					errors = append(errors, validateCodeLocations(locations)...)
					fv := pStrOrNull(p, "fix_verification")
					if fv == nil {
						fv = repStr(report, "fix_verification")
					}
					errors = append(errors, validateFixVerification(locations, fv)...)
					changes["code_locations"] = codeLocationsAny(locations)
				} else {
					errors = append(errors, "code_locations were dropped as unusable - every location needs a relative 'file' and an integer 'start_line'")
				}
			}
			cve, cwe, idErrs := validateIdentifiers(pStrOrNull(p, "cve"), pStrOrNull(p, "cwe"))
			errors = append(errors, idErrs...)
			if cve != nil {
				changes["cve"] = *cve
			}
			if cwe != nil {
				changes["cwe"] = *cwe
			}
			if v, present := p["http_exchange_ids"]; present {
				if arr, ok := v.([]any); ok {
					changes["http_exchange_ids"] = arr
				}
			}
			if len(errors) > 0 {
				return jstr(map[string]any{"success": false, "error": "Validation failed", "errors": errors, "report_id": reportID}), nil
			}
			if len(changes) == 0 {
				return jstr(map[string]any{"success": false, "error": fmt.Sprintf("Report '%s' already says this - nothing in your update changes it", reportID), "report_id": reportID}), nil
			}
			cls := findingClassOf(report)
			foreign := dynamicOnlyUpdateFields
			if cls == "dynamic" {
				foreign = dependencyOnlyUpdateFields
			}
			var offending []string
			for k := range changes {
				if foreign[k] {
					offending = append(offending, k)
				}
			}
			sort.Strings(offending)
			if len(offending) > 0 {
				return jstr(map[string]any{
					"success":   false,
					"error":     fmt.Sprintf("Report '%s' is a %s finding, so it cannot carry %s. File your proof as its own vulnerability report instead of writing it onto this one.", reportID, cls, strings.Join(offending, ", ")),
					"report_id": reportID, "finding_class": cls, "rejected_fields": offending,
				}), nil
			}
			if cls == "dependency_cve" {
				if _, inChanges := changes["cvss_breakdown"]; inChanges {
					reasoning, _ := changes["contextual_cvss_reasoning"].(string)
					if strings.TrimSpace(reasoning) == "" {
						return jstr(map[string]any{"success": false, "error": "contextual_cvss_reasoning is required: a dependency finding is re-rated with the cvss_breakdown observed in this codebase together with the reasoning a reader can check", "report_id": reportID}), nil
					}
					meta, _ := report["dependency_metadata"].(map[string]any)
					if meta == nil {
						meta = map[string]any{}
					}
					meta["contextual_cvss_breakdown"] = changes["cvss_breakdown"]
					meta["contextual_cvss_score"] = changes["cvss"]
					meta["contextual_cvss_reasoning"] = truncateRunes(reasoning, maxContextualReasoning)
					if v, ok := changes["cvss_vector"]; ok {
						meta["contextual_cvss_vector"] = v
					}
					delete(changes, "contextual_cvss_reasoning")
					changes["dependency_metadata"] = meta
				}
			}
			for k, v := range changes {
				report[k] = v
			}
			report["updatedAt"] = isoNow()
			fields := make([]string, 0, len(changes))
			for k := range changes {
				fields = append(fields, k)
			}
			sort.Strings(fields)
			revs, _ := report["revisions"].([]any)
			revs = append(revs, map[string]any{
				"at": report["updatedAt"], "agent": CallerAgent(ctx),
				"reason": reason, "fields": fields,
			})
			report["revisions"] = revs
			if err := st.PutReport(report); err != nil {
				return errJSON(err.Error()), nil
			}
			return jstr(map[string]any{
				"success": true, "action": "updated",
				"message":   fmt.Sprintf("Report '%s' now carries your revision. Do not file it again.", reportID),
				"report_id": reportID, "updated_fields": fields,
				"severity": report["severity"], "cvss_score": report["cvss"],
			}), nil
		})
}

func regListGetReport(reg regFunc) {
	reg("list_reports", "List Vulnerability Reports", `List the findings filed so far in this scan — compact rows, not full bodies.

Returns each report's id, title, severity, cvss, confidence, finding_class, cve/cwe, target, endpoint/method, fix_effort, agent, and timestamp.`,
		objSchema(map[string]any{}),
		func(ctx sdk.Context, params map[string]any) (any, error) {
			st, ok := scanStore(ctx)
			if !ok {
				return noScan(), nil
			}
			bySeverity := map[string]int{}
			var rows []map[string]any
			for _, r := range st.ListReports() {
				sev := reportStr(r, "severity")
				bySeverity[sev]++
				status := reportStr(r, "status")
				if status == "" {
					status = "confirmed"
				}
				rows = append(rows, map[string]any{
					"id": r["id"], "title": r["title"], "severity": r["severity"],
					"cvss": r["cvss"], "confidence": r["confidence"],
					"finding_class": findingClassOf(r), "status": status,
					"status_reason": r["status_reason"], "superseded_by": r["superseded_by"],
					"cve": r["cve"], "cwe": r["cwe"], "target": r["target"],
					"endpoint": r["endpoint"], "method": r["method"],
					"fix_effort": r["fix_effort"], "agent_name": r["agent"], "timestamp": r["createdAt"],
				})
			}
			if rows == nil {
				rows = []map[string]any{}
			}
			return jstr(map[string]any{"success": true, "count": len(rows), "by_severity": bySeverity, "reports": rows}), nil
		})

	reg("get_report", "Get Report", `Read one filed finding in full by its id.

Returns the complete report body — description, technical analysis, PoC, evidence, remediation, code locations, revision history. Use list_reports first to find the id.`,
		objSchema(map[string]any{"report_id": sProp("Report id from list_reports.")}, "report_id"),
		func(ctx sdk.Context, params map[string]any) (any, error) {
			st, ok := scanStore(ctx)
			if !ok {
				return noScan(), nil
			}
			report := st.GetReport(pStr(params, "report_id"))
			if report == nil {
				return errJSON(fmt.Sprintf("Report '%s' not found", pStr(params, "report_id"))), nil
			}
			return jstr(map[string]any{"success": true, "report": report}), nil
		})
}

func regDisprove(reg regFunc) {
	reg("disprove_report", "Disprove Report", `Mark a filed vulnerability report as disproven or superseded — the lifecycle counterpart to create_vulnerability_report.

Use when a validator or follow-up testing shows a filed finding is NOT real (by-design behavior, attacker-supplied secret, mislabeled class, non-reproducible) or when a newer report replaces it. Disproven reports stay on file for audit but are excluded from the final report's findings count and flagged in the output.`,
		objSchema(map[string]any{
			"report_id":     sProp("The report id to mark."),
			"status":        enumProp("disproven | superseded", "disproven", "superseded"),
			"reason":        sProp("Why this status — what disproof or replacement evidence showed."),
			"superseded_by": sProp("Report id that replaces this one (for superseded)."),
		}, "report_id", "status", "reason"),
		func(ctx sdk.Context, params map[string]any) (any, error) {
			st, ok := scanStore(ctx)
			if !ok {
				return noScan(), nil
			}
			reportID := pStr(params, "report_id")
			status := strings.ToLower(strings.TrimSpace(pStr(params, "status")))
			reason := strings.TrimSpace(pStr(params, "reason"))
			if status != "disproven" && status != "superseded" {
				return errJSON(fmt.Sprintf("Invalid status '%s'. Must be one of: disproven, superseded", status)), nil
			}
			if reason == "" {
				return errJSON("reason is required"), nil
			}
			if status == "superseded" && pStrOrNull(params, "superseded_by") == nil {
				return errJSON("superseded_by is required when status=superseded"), nil
			}
			report := st.GetReport(reportID)
			if report == nil {
				return jstr(map[string]any{"success": false, "error": fmt.Sprintf("Report with id '%s' not found", reportID), "report_id": reportID}), nil
			}
			if sb := pStrOrNull(params, "superseded_by"); sb != nil && st.GetReport(*sb) == nil {
				return errJSON(fmt.Sprintf("Superseding report '%s' not found", *sb)), nil
			}
			report["status"] = status
			report["status_reason"] = reason
			if sb := pStrOrNull(params, "superseded_by"); sb != nil {
				report["superseded_by"] = *sb
			}
			report["updatedAt"] = isoNow()
			revs, _ := report["revisions"].([]any)
			revs = append(revs, map[string]any{
				"at": report["updatedAt"], "agent": CallerAgent(ctx),
				"reason": fmt.Sprintf("status→%s: %s", status, reason),
				"fields": []string{"status"},
			})
			report["revisions"] = revs
			if err := st.PutReport(report); err != nil {
				return errJSON(err.Error()), nil
			}
			return jstr(map[string]any{
				"success": true, "report_id": reportID, "status": status,
				"message": fmt.Sprintf("Report '%s' marked %s.", reportID, status),
			}), nil
		})
}
