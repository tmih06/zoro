package zoro

// Markdown + SARIF renderers — Go port of omp-strix src/report.ts.
// JSON under scans/<id>/ is canonical; these produce the human layer:
// a sibling .md next to every report .json, final-report.md/.sarif at
// finish_scan.

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var (
	backtickRunRe = regexp.MustCompile("`+")
	fenceRe       = regexp.MustCompile("(?s)^`{3,}([^\\n`]*)\\n([\\s\\S]*?)\\n?`{3,}\\s*$")
)

func safeFence(content string) string {
	longest := 0
	for _, m := range backtickRunRe.FindAllString(content, -1) {
		if len(m) > longest {
			longest = len(m)
		}
	}
	n := longest + 1
	if n < 3 {
		n = 3
	}
	return strings.Repeat("`", n)
}

func parseFencedCode(raw string) (string, string) {
	m := fenceRe.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil {
		return "", raw
	}
	info := strings.TrimSpace(m[1])
	lang := ""
	if info != "" {
		lang = strings.Fields(info)[0]
	}
	return lang, m[2]
}

func guessLanguageName(code string) string {
	c := strings.TrimLeft(code, " \t")
	switch {
	case regexp.MustCompile(`^#!.*\b(bash|sh|zsh)\b`).MatchString(c):
		return "bash"
	case regexp.MustCompile(`\b(function|const|let|=>|require\(|import\s.*\bfrom\b)`).MatchString(c):
		return "javascript"
	case regexp.MustCompile(`\b(def |import |print\(|if __name__)`).MatchString(c):
		return "python"
	case regexp.MustCompile(`\b(package main|func |fmt\.)`).MatchString(c):
		return "go"
	case regexp.MustCompile(`(?i)^\s*<(html|!doctype|div|script)`).MatchString(c):
		return "html"
	case regexp.MustCompile(`(?im)^\s*(SELECT|INSERT|UPDATE|DELETE)\b`).MatchString(c):
		return "sql"
	case regexp.MustCompile(`^\s*[\[{]`).MatchString(c):
		return "json"
	default:
		return "python"
	}
}

func repStr(r map[string]any, key string) *string {
	if v, ok := r[key].(string); ok && v != "" {
		return &v
	}
	return nil
}

func repNum(r map[string]any, key string) *float64 {
	if v, ok := r[key].(float64); ok {
		return &v
	}
	return nil
}

func repRec(r map[string]any, key string) map[string]any {
	if v, ok := r[key].(map[string]any); ok {
		return v
	}
	return nil
}

func strOr(v *string, fallback string) string {
	if v == nil {
		return fallback
	}
	return *v
}

func titleCasePtr(v *string) *string {
	if v == nil {
		return nil
	}
	s := *v
	if s == "" {
		return &s
	}
	out := strings.ToUpper(s[:1]) + s[1:]
	return &out
}

// RenderReportMarkdown renders one filed report as Markdown.
func RenderReportMarkdown(report Report) string {
	dep := repRec(report, "dependency_metadata")
	lines := []string{
		"# " + strOr(repStr(report, "title"), "Untitled Vulnerability"),
		"",
		"**ID:** " + strOr(repStr(report, "id"), "unknown"),
		"**Severity:** " + strings.ToUpper(strOr(repStr(report, "severity"), "unknown")),
		"**Found:** " + strOr(repStr(report, "createdAt"), "unknown"),
	}
	type metaEntry struct {
		label string
		value any
	}
	var metadata []metaEntry
	add := func(label string, v *string) {
		if v != nil {
			metadata = append(metadata, metaEntry{label, *v})
		}
	}
	add("Target", repStr(report, "target"))
	if dep != nil {
		add("Package", repStr(dep, "package_name"))
		add("Ecosystem", repStr(dep, "package_ecosystem"))
		add("Installed Version", repStr(dep, "installed_version"))
		add("Fixed Version", repStr(dep, "fixed_version"))
		add("Introduced By", repStr(dep, "introduced_by"))
		add("Dependency Chain", repStr(dep, "dependency_path"))
		add("Manifest", repStr(dep, "manifest_path"))
		add("Reachability", repStr(dep, "reachability"))
	}
	add("Endpoint", repStr(report, "endpoint"))
	add("Method", repStr(report, "method"))
	add("CVE", repStr(report, "cve"))
	add("CWE", repStr(report, "cwe"))
	cvss := repNum(report, "cvss")
	if cvss != nil {
		metadata = append(metadata, metaEntry{"CVSS", *cvss})
	}
	if dep != nil {
		if adv := repNum(dep, "advisory_cvss"); adv != nil && (cvss == nil || *adv != *cvss) {
			metadata = append(metadata, metaEntry{"Advisory CVSS", *adv})
		}
		if v := repStr(dep, "contextual_cvss_vector"); v != nil {
			metadata = append(metadata, metaEntry{"Contextual CVSS Vector", *v})
		}
	}
	if conf := titleCasePtr(repStr(report, "confidence")); conf != nil {
		metadata = append(metadata, metaEntry{"Confidence", *conf})
	}
	if fe := titleCasePtr(repStr(report, "fix_effort")); fe != nil {
		metadata = append(metadata, metaEntry{"Fix Effort", *fe})
	}
	for _, m := range metadata {
		lines = append(lines, fmt.Sprintf("**%s:** %v", m.label, m.value))
	}
	lines = append(lines, "", "## Description", "", strOr(repStr(report, "description"), "No description provided."), "")
	section := func(heading, key string, src map[string]any) {
		if v := repStr(src, key); v != nil {
			lines = append(lines, "## "+heading, "", *v, "")
		}
	}
	section("Evidence", "evidence", report)
	section("Impact", "impact", report)
	section("Counterevidence", "counterevidence", report)
	section("Confidence Rationale", "confidence_rationale", report)
	section("What Would Change This Severity", "severity_change_conditions", report)
	section("Technical Analysis", "technical_analysis", report)
	if dep != nil {
		section("Contextual CVSS", "contextual_cvss_reasoning", dep)
	}
	pocDesc := repStr(report, "poc_description")
	pocCode := repStr(report, "poc_script_code")
	if pocDesc != nil || pocCode != nil {
		lines = append(lines, "## Proof of Concept", "")
		if pocDesc != nil {
			lines = append(lines, *pocDesc, "")
		}
		if pocCode != nil {
			lang, code := parseFencedCode(*pocCode)
			if lang == "" {
				lang = guessLanguageName(code)
			}
			fence := safeFence(code)
			lines = append(lines, fence+lang, code, fence, "")
		}
	}
	if locs, ok := report["code_locations"].([]any); ok && len(locs) > 0 {
		lines = append(lines, "## Code Analysis", "")
		for i, raw := range locs {
			loc, _ := raw.(map[string]any)
			if loc == nil {
				loc = map[string]any{}
			}
			file := strOr(repStr(loc, "file"), "unknown")
			lineRef := ""
			if start := repNum(loc, "start_line"); start != nil {
				if end := repNum(loc, "end_line"); end != nil && *end != *start {
					lineRef = fmt.Sprintf(" (lines %d-%d)", int(*start), int(*end))
				} else {
					lineRef = fmt.Sprintf(" (line %d)", int(*start))
				}
			}
			lines = append(lines, fmt.Sprintf("**Location %d:** `%s`%s", i+1, file, lineRef))
			if label := repStr(loc, "label"); label != nil {
				lines = append(lines, "  "+*label)
			}
			if snippet := repStr(loc, "snippet"); snippet != nil {
				fence := safeFence(*snippet)
				lines = append(lines, "  "+fence)
				for _, ln := range strings.Split(*snippet, "\n") {
					lines = append(lines, "  "+ln)
				}
				lines = append(lines, "  "+fence)
			}
			if repStr(loc, "fix_before") != nil || repStr(loc, "fix_after") != nil {
				lines = append(lines, "", "  **Suggested Fix:**", "```diff")
				if v := repStr(loc, "fix_before"); v != nil {
					for _, ln := range strings.Split(*v, "\n") {
						lines = append(lines, "- "+ln)
					}
				}
				if v := repStr(loc, "fix_after"); v != nil {
					for _, ln := range strings.Split(*v, "\n") {
						lines = append(lines, "+ "+ln)
					}
				}
				lines = append(lines, "```")
			}
			lines = append(lines, "")
		}
	}
	section("Remediation", "remediation_steps", report)
	section("Fix Verification", "fix_verification", report)
	section("Assumptions", "assumptions", report)
	if revs, ok := report["revisions"].([]any); ok && len(revs) > 0 {
		lines = append(lines, "## Update History", "")
		for _, raw := range revs {
			entry, _ := raw.(map[string]any)
			if entry == nil {
				entry = map[string]any{}
			}
			author := strOr(repStr(entry, "agent"), "an agent")
			fields := ""
			if fv, ok := entry["fields"].([]any); ok {
				var parts []string
				for _, f := range fv {
					parts = append(parts, fmt.Sprint(f))
				}
				fields = strings.Join(parts, ", ")
			}
			lines = append(lines, fmt.Sprintf("**%s** — %s updated: %s", strOr(repStr(entry, "at"), "unknown"), author, fields))
			if reason := repStr(entry, "reason"); reason != nil {
				lines = append(lines, "  Reason: "+*reason)
			}
			lines = append(lines, "")
		}
	}
	return strings.Join(lines, "\n")
}

// --- final report markdown ---------------------------------------------------

var severityOrder = map[string]int{
	"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "informational": 4,
}

func payloadStr(p map[string]any, key string) string {
	if v, ok := p[key].(string); ok {
		return v
	}
	return "unknown"
}

// RenderFinalReportMarkdown renders the finish_scan payload.
func RenderFinalReportMarkdown(payload map[string]any) string {
	var findings []Report
	if arr, ok := payload["findings"].([]Report); ok {
		findings = arr
	} else if arr, ok := payload["findings"].([]any); ok {
		for _, x := range arr {
			if m, ok := x.(map[string]any); ok {
				findings = append(findings, m)
			}
		}
	}
	sorted := append([]Report{}, findings...)
	sort.SliceStable(sorted, func(i, j int) bool {
		si := severityOrder[strings.ToLower(strOr(repStr(sorted[i], "severity"), ""))]
		sj := severityOrder[strings.ToLower(strOr(repStr(sorted[j], "severity"), ""))]
		oi, okI := severityOrder[strings.ToLower(strOr(repStr(sorted[i], "severity"), ""))]
		if !okI {
			oi = 5
		}
		oj, okJ := severityOrder[strings.ToLower(strOr(repStr(sorted[j], "severity"), ""))]
		if !okJ {
			oj = 5
		}
		_ = si
		_ = sj
		if oi != oj {
			return oi < oj
		}
		return strOr(repStr(sorted[i], "createdAt"), "") < strOr(repStr(sorted[j], "createdAt"), "")
	})
	summary := ""
	if v, ok := payload["executive_summary"].(string); ok {
		summary = v
	}
	lines := []string{
		"# Security Penetration Test Report",
		"",
		"**Target:** " + payloadStr(payload, "target"),
		"**Scan ID:** " + payloadStr(payload, "scan_id"),
		"**Mode:** " + payloadStr(payload, "scan_mode"),
		"**Started:** " + payloadStr(payload, "started_at"),
		"**Finished:** " + payloadStr(payload, "finished_at"),
		"",
		"## Executive Summary",
		"",
		summary,
		"",
		fmt.Sprintf("## Findings (%d)", len(sorted)),
		"",
	}
	if len(sorted) == 0 {
		lines = append(lines, "No findings filed.", "")
	} else {
		lines = append(lines, "| ID | Severity | Title | File |", "| --- | --- | --- | --- |")
		for i, r := range sorted {
			id := strOr(repStr(r, "id"), "?")
			sev := strings.ToUpper(strOr(repStr(r, "severity"), "unknown"))
			t := strings.ReplaceAll(strOr(repStr(r, "title"), "untitled"), "|", "\\|")
			lines = append(lines, fmt.Sprintf("| VULN-%02d | %s | %s | [reports/%s.md](reports/%s.md) |", i+1, sev, t, id, id))
		}
		lines = append(lines, "")
	}
	if open, ok := payload["open_follow_ups"].([]any); ok && len(open) > 0 {
		lines = append(lines, fmt.Sprintf("## Open Follow-ups (%d)", len(open)), "")
		for _, raw := range open {
			e, _ := raw.(map[string]any)
			if e == nil {
				continue
			}
			lines = append(lines, fmt.Sprintf("- **%s** (%s) — %s",
				strOr(repStr(e, "surface"), ""), strOr(repStr(e, "riskArea"), ""), strOr(repStr(e, "evidence"), "")))
		}
		lines = append(lines, "")
	}
	if degs, ok := payload["degradations"].([]any); ok && len(degs) > 0 {
		lines = append(lines, fmt.Sprintf("## Scan Limitations (%d)", len(degs)), "")
		for _, raw := range degs {
			d, _ := raw.(map[string]any)
			if d == nil {
				continue
			}
			lines = append(lines, fmt.Sprintf("- **%s** — %s (%s)",
				strOr(repStr(d, "reason"), ""), strOr(repStr(d, "detail"), ""), strOr(repStr(d, "agent"), "")))
		}
		lines = append(lines, "")
	}
	return strings.Join(lines, "\n")
}

// --- SARIF -------------------------------------------------------------------

var owaspTaxa = []struct{ ID, Name string }{
	{"A01", "Broken Access Control"},
	{"A02", "Cryptographic Failures"},
	{"A03", "Injection"},
	{"A04", "Insecure Design"},
	{"A05", "Security Misconfiguration"},
	{"A06", "Vulnerable and Outdated Components"},
	{"A07", "Identification and Authentication Failures"},
	{"A08", "Software and Data Integrity Failures"},
	{"A09", "Security Logging and Monitoring Failures"},
	{"A10", "Server-Side Request Forgery"},
}

var owaspByCwe = map[string]string{
	"CWE-79": "A03", "CWE-89": "A03", "CWE-78": "A03", "CWE-94": "A03",
	"CWE-90": "A03", "CWE-91": "A03", "CWE-917": "A03", "CWE-1336": "A03",
	"CWE-918": "A10", "CWE-22": "A01", "CWE-23": "A01", "CWE-639": "A01",
	"CWE-287": "A07", "CWE-306": "A07", "CWE-384": "A07", "CWE-798": "A07",
	"CWE-352": "A01", "CWE-862": "A01", "CWE-863": "A01", "CWE-200": "A01",
	"CWE-502": "A08", "CWE-1104": "A06", "CWE-1395": "A06", "CWE-327": "A02",
	"CWE-328": "A02", "CWE-326": "A02", "CWE-916": "A02", "CWE-16": "A05",
	"CWE-1004": "A05", "CWE-1021": "A05",
}

func owaspTaxon(report Report) string {
	cwe := strOr(repStr(report, "cwe"), "")
	text := strings.ToLower(strOr(repStr(report, "title"), "") + " " + strOr(repStr(report, "description"), ""))
	if v, ok := owaspByCwe[cwe]; ok {
		return v
	}
	switch {
	case regexp.MustCompile(`ssrf|server.side request`).MatchString(text):
		return "A10"
	case regexp.MustCompile(`idor|bola|bfla|access control|authoriz|privilege`).MatchString(text):
		return "A01"
	case regexp.MustCompile(`inject|xss|sqli|ssti|xxe|deserializ`).MatchString(text):
		return "A03"
	case regexp.MustCompile(`auth|jwt|session|credential|password|oauth`).MatchString(text):
		return "A07"
	case regexp.MustCompile(`crypto|hash|encrypt|random|secret`).MatchString(text):
		return "A02"
	case regexp.MustCompile(`dependenc|cve-|supply chain|package`).MatchString(text):
		return "A06"
	case regexp.MustCompile(`misconfig|header|cors|default cred`).MatchString(text):
		return "A05"
	default:
		return "A04"
	}
}

var sarifLevel = map[string]string{
	"critical": "error", "high": "error", "medium": "warning",
	"low": "note", "info": "note", "informational": "note",
}

func sarifLocations(report Report) []map[string]any {
	var out []map[string]any
	if locs, ok := report["code_locations"].([]any); ok {
		for _, raw := range locs {
			loc, _ := raw.(map[string]any)
			if loc == nil {
				continue
			}
			file := repStr(loc, "file")
			if file == nil {
				continue
			}
			startLine := 1
			if v := repNum(loc, "start_line"); v != nil {
				startLine = int(*v)
			}
			region := map[string]any{"startLine": startLine}
			if end := repNum(loc, "end_line"); end != nil && int(*end) != startLine {
				region["endLine"] = int(*end)
			}
			if snip := repStr(loc, "snippet"); snip != nil {
				t := *snip
				if len(t) > 500 {
					t = t[:500]
				}
				region["snippet"] = map[string]any{"text": t}
			}
			out = append(out, map[string]any{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]any{"uri": strings.ReplaceAll(*file, "\\", "/")},
					"region":           region,
				},
			})
		}
	}
	if len(out) == 0 {
		endpoint := repStr(report, "endpoint")
		if endpoint == nil {
			endpoint = repStr(report, "target")
		}
		if endpoint != nil {
			method := strOr(repStr(report, "method"), "GET")
			out = append(out, map[string]any{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]any{"uri": *endpoint},
					"region": map[string]any{
						"startLine": 1,
						"snippet":   map[string]any{"text": method + " " + *endpoint},
					},
				},
			})
		}
	}
	return out
}

// RenderSarif renders the payload's findings as a SARIF 2.1.0 log.
func RenderSarif(payload map[string]any) string {
	var findings []Report
	if arr, ok := payload["findings"].([]Report); ok {
		findings = arr
	} else if arr, ok := payload["findings"].([]any); ok {
		for _, x := range arr {
			if m, ok := x.(map[string]any); ok {
				findings = append(findings, m)
			}
		}
	}
	type rule struct {
		ID   string   `json:"id"`
		Name string   `json:"name"`
		Tags []string `json:"tags,omitempty"`
	}
	rules := map[string]map[string]any{}
	var ruleOrder []string
	var results []map[string]any
	for _, r := range findings {
		cwe := repStr(r, "cwe")
		ruleID := owaspTaxon(r)
		if cwe != nil {
			ruleID = *cwe
		}
		if _, ok := rules[ruleID]; !ok {
			name := strOr(repStr(r, "title"), "finding")
			if len(name) > 80 {
				name = name[:80]
			}
			tags := []any{"security"}
			if cwe != nil {
				tags = append(tags, *cwe)
			}
			rules[ruleID] = map[string]any{
				"id": ruleID, "name": name,
				"properties": map[string]any{"tags": tags},
			}
			ruleOrder = append(ruleOrder, ruleID)
		}
		sev := strings.ToLower(strOr(repStr(r, "severity"), "medium"))
		level := sarifLevel[sev]
		if level == "" {
			level = "warning"
		}
		cvssVal := repNum(r, "cvss")
		cvssStr := "?"
		var cvssAny any
		if cvssVal != nil {
			cvssStr = fmt.Sprint(*cvssVal)
			cvssAny = *cvssVal
		}
		msgParts := []string{
			fmt.Sprintf("**%s** (%s, CVSS %s)", strOr(repStr(r, "title"), "untitled"), strings.ToUpper(sev), cvssStr),
		}
		if d := repStr(r, "description"); d != nil {
			msgParts = append(msgParts, "", *d)
		}
		if e := repStr(r, "evidence"); e != nil {
			msgParts = append(msgParts, "", "Evidence: "+*e)
		}
		tags := []any{"security", owaspTaxon(r)}
		if cwe != nil {
			tags = append(tags, *cwe)
		}
		props := map[string]any{
			"severity":            sev,
			"confidence":          repStr(r, "confidence"),
			"verification_method": repStr(r, "verification_method"),
			"tags":                tags,
		}
		if cvssAny != nil {
			props["cvss"] = cvssAny
			props["security-severity"] = cvssStr
		}
		results = append(results, map[string]any{
			"ruleId":    ruleID,
			"level":     level,
			"message":   map[string]any{"text": strings.Join(msgParts, "\n")},
			"locations": sarifLocations(r),
			"partialFingerprints": map[string]any{
				"scan/reportId": strOr(repStr(r, "id"), ""),
				"scan/title":    normalizeTitle(strOr(repStr(r, "title"), "")),
			},
			"properties": props,
		})
	}
	var ruleList []map[string]any
	for _, id := range ruleOrder {
		ruleList = append(ruleList, rules[id])
	}
	if results == nil {
		results = []map[string]any{}
	}
	if ruleList == nil {
		ruleList = []map[string]any{}
	}
	var taxa []map[string]any
	for _, t := range owaspTaxa {
		taxa = append(taxa, map[string]any{"id": t.ID, "name": t.Name})
	}
	log := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{
			map[string]any{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":    "pentest-scan",
						"version": Version,
						"rules":   ruleList,
					},
				},
				"taxonomies": []any{
					map[string]any{"taxon": taxa, "name": "OWASP", "version": "2021"},
				},
				"results": results,
				"properties": map[string]any{
					"scan_id":   payload["scan_id"],
					"target":    payload["target"],
					"scan_mode": payload["scan_mode"],
				},
			},
		},
	}
	data, _ := json.MarshalIndent(log, "", "  ")
	return string(data)
}

func normalizeTitle(title string) string {
	re := regexp.MustCompile(`[^a-z0-9]+`)
	return strings.TrimSpace(re.ReplaceAllString(strings.ToLower(title), " "))
}
