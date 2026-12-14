package report

// Report renderers — Markdown + SARIF over the typed Report value.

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

var sniffRes = []*regexp.Regexp{
	regexp.MustCompile(`^#!.*\b(bash|sh|zsh)\b`),
	regexp.MustCompile(`\b(function|const|let|=>|require\(|import\s.*\bfrom\b)`),
	regexp.MustCompile(`\b(def |import |print\(|if __name__)`),
	regexp.MustCompile(`\b(package main|func |fmt\.)`),
	regexp.MustCompile(`(?i)^\s*<(html|!doctype|div|script)`),
	regexp.MustCompile(`(?im)^\s*(SELECT|INSERT|UPDATE|DELETE)\b`),
	regexp.MustCompile(`^\s*[\[{]`),
}
var sniffLangs = []string{"bash", "javascript", "python", "go", "html", "sql", "json"}

func guessLanguageName(code string) string {
	c := strings.TrimLeft(code, " \t")
	for i, re := range sniffRes {
		if re.MatchString(c) {
			return sniffLangs[i]
		}
	}
	return "python"
}

// nonEmptyStr mirrors the historical accessor: empty/absent -> nil.
func nonEmptyStr(s *string) *string {
	if s == nil || *s == "" {
		return nil
	}
	return s
}

func strVal(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func titlePtr(s *string) *string {
	if s == nil || *s == "" {
		return nil
	}
	v := strings.ToUpper((*s)[:1]) + (*s)[1:]
	return &v
}

// RenderReportMarkdown renders one filed report as Markdown.
func RenderReportMarkdown(r Report) string {
	dep := r.Dependency
	lines := []string{
		"# " + orUnknown(nonEmptyStr(&r.Title), "Untitled Vulnerability"),
		"",
		"**ID:** " + orUnknown(nonEmptyStr(&r.ID), "unknown"),
		"**Severity:** " + strings.ToUpper(orUnknown(nonEmptyStr(&r.Severity), "unknown")),
		"**Found:** " + orUnknown(nonEmptyStr(&r.CreatedAt), "unknown"),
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
	add("Target", nonEmptyStr(&r.Target))
	if dep != nil {
		add("Package", nonEmptyStr(&dep.PackageName))
		add("Ecosystem", nonEmptyStr(&dep.PackageEcosystem))
		add("Installed Version", nonEmptyStr(&dep.InstalledVersion))
		add("Fixed Version", nonEmptyStr(dep.FixedVersion))
		add("Introduced By", nonEmptyStr(dep.IntroducedBy))
		add("Dependency Chain", nonEmptyStr(dep.DependencyPath))
		add("Manifest", nonEmptyStr(&dep.ManifestPath))
		add("Reachability", nonEmptyStr(&dep.Reachability))
	}
	add("Endpoint", nonEmptyStr(r.Endpoint))
	add("Method", nonEmptyStr(r.Method))
	add("CVE", nonEmptyStr(r.CVE))
	add("CWE", nonEmptyStr(r.CWE))
	if r.Cvss != nil {
		metadata = append(metadata, metaEntry{"CVSS", *r.Cvss})
	}
	if dep != nil && dep.AdvisoryCVSS != nil && (r.Cvss == nil || *dep.AdvisoryCVSS != *r.Cvss) {
		metadata = append(metadata, metaEntry{"Advisory CVSS", *dep.AdvisoryCVSS})
	}
	if dep != nil && dep.ContextualCVSSVector != "" {
		metadata = append(metadata, metaEntry{"Contextual CVSS Vector", dep.ContextualCVSSVector})
	}
	if conf := titlePtr(r.Confidence); conf != nil {
		metadata = append(metadata, metaEntry{"Confidence", *conf})
	}
	if fe := titlePtr(&r.FixEffort); fe != nil {
		metadata = append(metadata, metaEntry{"Fix Effort", *fe})
	}
	for _, m := range metadata {
		lines = append(lines, fmt.Sprintf("**%s:** %v", m.label, m.value))
	}
	lines = append(lines, "", "## Description", "", orUnknown(nonEmptyStr(&r.Description), "No description provided."), "")
	section := func(heading string, v *string) {
		if v != nil && *v != "" {
			lines = append(lines, "## "+heading, "", *v, "")
		}
	}
	section("Evidence", &r.Evidence)
	section("Impact", &r.Impact)
	section("Counterevidence", &r.Counterevidence)
	section("Confidence Rationale", r.ConfidenceRationale)
	section("What Would Change This Severity", &r.SeverityChangeCondition)
	section("Technical Analysis", r.TechnicalAnalysis)
	if dep != nil {
		section("Contextual CVSS", &dep.ContextualCVSSReasoning)
	}
	if r.PocDescription != "" || r.PocScriptCode != "" {
		lines = append(lines, "## Proof of Concept", "")
		if r.PocDescription != "" {
			lines = append(lines, r.PocDescription, "")
		}
		if r.PocScriptCode != "" {
			lang, code := parseFencedCode(r.PocScriptCode)
			if lang == "" {
				lang = guessLanguageName(code)
			}
			fence := safeFence(code)
			lines = append(lines, fence+lang, code, fence, "")
		}
	}
	if len(r.CodeLocations) > 0 {
		lines = append(lines, "## Code Analysis", "")
		for i, loc := range r.CodeLocations {
			file := loc.File
			if file == "" {
				file = "unknown"
			}
			lineRef := ""
			if loc.StartLine != nil {
				if loc.EndLine != nil && *loc.EndLine != *loc.StartLine {
					lineRef = fmt.Sprintf(" (lines %d-%d)", int(*loc.StartLine), int(*loc.EndLine))
				} else {
					lineRef = fmt.Sprintf(" (line %d)", int(*loc.StartLine))
				}
			}
			lines = append(lines, fmt.Sprintf("**Location %d:** `%s`%s", i+1, file, lineRef))
			if loc.Label != nil && *loc.Label != "" {
				lines = append(lines, "  "+*loc.Label)
			}
			if loc.Snippet != nil && *loc.Snippet != "" {
				fence := safeFence(*loc.Snippet)
				lines = append(lines, "  "+fence)
				for _, ln := range strings.Split(*loc.Snippet, "\n") {
					lines = append(lines, "  "+ln)
				}
				lines = append(lines, "  "+fence)
			}
			if (loc.FixBefore != nil && *loc.FixBefore != "") || (loc.FixAfter != nil && *loc.FixAfter != "") {
				lines = append(lines, "", "  **Suggested Fix:**", "```diff")
				if loc.FixBefore != nil && *loc.FixBefore != "" {
					for _, ln := range strings.Split(*loc.FixBefore, "\n") {
						lines = append(lines, "- "+ln)
					}
				}
				if loc.FixAfter != nil && *loc.FixAfter != "" {
					for _, ln := range strings.Split(*loc.FixAfter, "\n") {
						lines = append(lines, "+ "+ln)
					}
				}
				lines = append(lines, "```")
			}
			lines = append(lines, "")
		}
	}
	section("Remediation", &r.RemediationSteps)
	section("Fix Verification", r.FixVerification)
	section("Assumptions", &r.Assumptions)
	if len(r.Revisions) > 0 {
		lines = append(lines, "## Update History", "")
		for _, entry := range r.Revisions {
			author := entry.Agent
			if author == "" {
				author = "an agent"
			}
			at := entry.At
			if at == "" {
				at = "unknown"
			}
			lines = append(lines, fmt.Sprintf("**%s** — %s updated: %s", at, author, strings.Join(entry.Fields, ", ")))
			if entry.Reason != "" {
				lines = append(lines, "  Reason: "+entry.Reason)
			}
			lines = append(lines, "")
		}
	}
	return strings.Join(lines, "\n")
}

func orUnknown(s *string, fallback string) string {
	if s == nil {
		return fallback
	}
	return *s
}

// --- final report markdown -----------------------------------------------------

var severityOrder = map[string]int{
	"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "informational": 4,
}

// RenderFinalReportMarkdown renders the automatic final report payload.
func RenderFinalReportMarkdown(payload FinalReport) string {
	sorted := append([]Report{}, payload.Findings...)
	sort.SliceStable(sorted, func(i, j int) bool {
		oi, okI := severityOrder[strings.ToLower(sorted[i].Severity)]
		if !okI {
			oi = 5
		}
		oj, okJ := severityOrder[strings.ToLower(sorted[j].Severity)]
		if !okJ {
			oj = 5
		}
		if oi != oj {
			return oi < oj
		}
		return sorted[i].CreatedAt < sorted[j].CreatedAt
	})
	strPtrOr := func(s *string) string {
		if s == nil {
			return "unknown"
		}
		return *s
	}
	lines := []string{
		"# Security Penetration Test Report",
		"",
		"**Target:** " + strPtrOr(payload.Target),
		"**Scan ID:** " + strPtrOr(payload.ScanID),
		"**Mode:** " + strPtrOr(payload.ScanMode),
		"**Started:** " + strPtrOr(payload.StartedAt),
		"**Finished:** " + orUnknown(nonEmptyStr(&payload.FinishedAt), "unknown"),
		"",
		"## Executive Summary",
		"",
		payload.ExecutiveSummary,
		"",
		fmt.Sprintf("## Findings (%d)", len(sorted)),
		"",
	}
	if len(sorted) == 0 {
		lines = append(lines, "No findings filed.", "")
	} else {
		lines = append(lines, "| ID | Severity | Title | File |", "| --- | --- | --- | --- |")
		for i, r := range sorted {
			id := r.ID
			if id == "" {
				id = "?"
			}
			sev := strings.ToUpper(orUnknown(nonEmptyStr(&r.Severity), "unknown"))
			t := r.Title
			if t == "" {
				t = "untitled"
			}
			t = strings.ReplaceAll(t, "|", "\\|")
			lines = append(lines, fmt.Sprintf("| VULN-%02d | %s | %s | [reports/%s.md](reports/%s.md) |", i+1, sev, t, id, id))
		}
		lines = append(lines, "")
	}
	if len(payload.OpenFollowUps) > 0 {
		lines = append(lines, fmt.Sprintf("## Open Follow-ups (%d)", len(payload.OpenFollowUps)), "")
		for _, e := range payload.OpenFollowUps {
			lines = append(lines, fmt.Sprintf("- **%s** (%s) — %s", e.Surface, e.RiskArea, e.Evidence))
		}
		lines = append(lines, "")
	}
	if len(payload.Degradations) > 0 {
		lines = append(lines, fmt.Sprintf("## Scan Limitations (%d)", len(payload.Degradations)), "")
		for _, d := range payload.Degradations {
			lines = append(lines, fmt.Sprintf("- **%s** — %s (%s)", d.Reason, d.Detail, d.Agent))
		}
		lines = append(lines, "")
	}
	return strings.Join(lines, "\n")
}

// --- SARIF ---------------------------------------------------------------------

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

func owaspTaxon(r Report) string {
	cwe := strVal(r.CWE)
	text := strings.ToLower(r.Title + " " + r.Description)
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

func sarifLocations(r Report) []map[string]any {
	var out []map[string]any
	for _, loc := range r.CodeLocations {
		if loc.File == "" {
			continue
		}
		startLine := 1
		if loc.StartLine != nil {
			startLine = int(*loc.StartLine)
		}
		region := map[string]any{"startLine": startLine}
		if loc.EndLine != nil && int(*loc.EndLine) != startLine {
			region["endLine"] = int(*loc.EndLine)
		}
		if loc.Snippet != nil && *loc.Snippet != "" {
			t := *loc.Snippet
			if len(t) > 500 {
				t = t[:500]
			}
			region["snippet"] = map[string]any{"text": t}
		}
		out = append(out, map[string]any{
			"physicalLocation": map[string]any{
				"artifactLocation": map[string]any{"uri": strings.ReplaceAll(loc.File, "\\", "/")},
				"region":           region,
			},
		})
	}
	if len(out) == 0 {
		endpoint := strVal(r.Endpoint)
		if endpoint == "" {
			endpoint = r.Target
		}
		if endpoint != "" {
			method := strVal(r.Method)
			if method == "" {
				method = "GET"
			}
			out = append(out, map[string]any{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]any{"uri": endpoint},
					"region": map[string]any{
						"startLine": 1,
						"snippet":   map[string]any{"text": method + " " + endpoint},
					},
				},
			})
		}
	}
	return out
}

// RenderSarif renders the payload's findings as a SARIF 2.1.0 log.
func RenderSarif(payload FinalReport) string {
	findings := payload.Findings
	rules := map[string]map[string]any{}
	var ruleOrder []string
	var results []map[string]any
	for _, r := range findings {
		ruleID := owaspTaxon(r)
		if r.CWE != nil && *r.CWE != "" {
			ruleID = *r.CWE
		}
		if _, ok := rules[ruleID]; !ok {
			name := r.Title
			if name == "" {
				name = "finding"
			}
			if len(name) > 80 {
				name = name[:80]
			}
			tags := []any{"security"}
			if r.CWE != nil && *r.CWE != "" {
				tags = append(tags, *r.CWE)
			}
			rules[ruleID] = map[string]any{
				"id": ruleID, "name": name,
				"properties": map[string]any{"tags": tags},
			}
			ruleOrder = append(ruleOrder, ruleID)
		}
		sev := strings.ToLower(r.Severity)
		if sev == "" {
			sev = "medium"
		}
		level := sarifLevel[sev]
		if level == "" {
			level = "warning"
		}
		cvssStr := "?"
		var cvssAny any
		if r.Cvss != nil {
			cvssStr = fmt.Sprint(*r.Cvss)
			cvssAny = *r.Cvss
		}
		title := r.Title
		if title == "" {
			title = "untitled"
		}
		msgParts := []string{fmt.Sprintf("**%s** (%s, CVSS %s)", title, strings.ToUpper(sev), cvssStr)}
		if r.Description != "" {
			msgParts = append(msgParts, "", r.Description)
		}
		if r.Evidence != "" {
			msgParts = append(msgParts, "", "Evidence: "+r.Evidence)
		}
		tags := []any{"security", owaspTaxon(r)}
		if r.CWE != nil && *r.CWE != "" {
			tags = append(tags, *r.CWE)
		}
		props := map[string]any{
			"severity":            sev,
			"confidence":          nonEmptyStr(r.Confidence),
			"verification_method": nonEmptyStr(r.VerificationMethod),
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
				"scan/reportId": r.ID,
				"scan/title":    NormalizeTitle(r.Title),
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
	scanID := anyValue(payload.ScanID)
	scanMode := anyValue(payload.ScanMode)
	target := anyValue(payload.Target)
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
					"scan_id":   scanID,
					"target":    target,
					"scan_mode": scanMode,
				},
			},
		},
	}
	data, _ := json.MarshalIndent(log, "", "  ")
	return string(data)
}

func anyValue(s *string) any {
	if s == nil {
		return nil
	}
	return *s
}
