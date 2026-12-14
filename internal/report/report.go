package report

// Report module — the deep home of the filed-finding value: typed shape,
// JSON compatibility (presence-tracked; unknown keys preserved verbatim in
// Extra), final-report payload DTOs, and renderers. Persistence stays on
// *Scan (state.go/scan.go); agents write report files natively.

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// Version is the zoro plugin version (release workflow greps it here).
const Version = "0.3.3-beta.776-zoro.1"

// --- finding class ----------------------------------------------------------

type FindingClass string

const (
	FindingDynamic       FindingClass = "dynamic"
	FindingDependencyCVE FindingClass = "dependency_cve"
)

// --- typed shapes -----------------------------------------------------------

type CvssBreakdown struct {
	AttackVector       string `json:"attack_vector"`
	AttackComplexity   string `json:"attack_complexity"`
	PrivilegesRequired string `json:"privileges_required"`
	UserInteraction    string `json:"user_interaction"`
	Scope              string `json:"scope"`
	Confidentiality    string `json:"confidentiality"`
	Integrity          string `json:"integrity"`
	Availability       string `json:"availability"`

	Extra   map[string]json.RawMessage `json:"-"`
	present map[string]bool
}

type CodeLocation struct {
	File      string   `json:"file"`
	StartLine *float64 `json:"start_line,omitempty"`
	EndLine   *float64 `json:"end_line,omitempty"`
	Label     *string  `json:"label,omitempty"`
	Snippet   *string  `json:"snippet,omitempty"`
	FixBefore *string  `json:"fix_before,omitempty"`
	FixAfter  *string  `json:"fix_after,omitempty"`

	Extra   map[string]json.RawMessage `json:"-"`
	present map[string]bool
}

type Revision struct {
	At     string   `json:"at"`
	Agent  string   `json:"agent"`
	Reason string   `json:"reason"`
	Fields []string `json:"fields"`

	Extra   map[string]json.RawMessage `json:"-"`
	present map[string]bool
}

type DependencyMetadata struct {
	PackageName             string         `json:"package_name"`
	InstalledVersion        string         `json:"installed_version"`
	AdvisoryCVSS            *float64       `json:"advisory_cvss"`
	PackageEcosystem        string         `json:"package_ecosystem"`
	ManifestPath            string         `json:"manifest_path"`
	ContextualCVSSBreakdown *CvssBreakdown `json:"contextual_cvss_breakdown"`
	ContextualCVSSScore     *float64       `json:"contextual_cvss_score"`
	ContextualCVSSVector    string         `json:"contextual_cvss_vector"`
	ContextualCVSSReasoning string         `json:"contextual_cvss_reasoning"`
	Reachability            string         `json:"reachability"`
	FixedVersion            *string        `json:"fixed_version,omitempty"`
	IntroducedBy            *string        `json:"introduced_by,omitempty"`
	DependencyPath          *string        `json:"dependency_path,omitempty"`
	ReachabilityEvidence    *string        `json:"reachability_evidence,omitempty"`

	Extra   map[string]json.RawMessage `json:"-"`
	present map[string]bool
}

// Report is one filed finding. Pointer/slice fields + present[] reproduce
// the historical open-record JSON exactly (nulls where constructors wrote
// nulls, absent where they wrote nothing, unknown keys via Extra).
type Report struct {
	ID                      string
	FindingClass            FindingClass
	Agent                   string
	CreatedAt               string
	UpdatedAt               string
	Title                   string
	Description             string
	Severity                string
	Impact                  string
	Target                  string
	TechnicalAnalysis       *string
	PocDescription          string
	PocScriptCode           string
	RemediationSteps        string
	Evidence                string
	Assumptions             string
	Counterevidence         string
	Confidence              *string
	ConfidenceRationale     *string
	SeverityChangeCondition string
	FixEffort               string
	Cvss                    *float64
	CvssBreakdown           *CvssBreakdown
	CvssVector              *string
	Endpoint                *string
	Method                  *string
	CVE                     *string
	CWE                     *string
	VerificationMethod      *string
	CodeLocations           []CodeLocation
	FixVerification         *string
	FixPrBody               *string
	HTTPExchangeIDs         []string
	Revisions               []Revision
	Status                  *string
	StatusReason            *string
	SupersededBy            *string
	Dependency              *DependencyMetadata

	Extra   map[string]json.RawMessage `json:"-"`
	present map[string]bool
}

// Class preserves the historical inference: declared findingClass
// (lowercased) if present, else dependency_cve iff dependency metadata is
// present, else dynamic.
func (r *Report) Class() FindingClass {
	if declared := strings.ToLower(string(r.FindingClass)); declared != "" {
		return FindingClass(declared)
	}
	if r.Dependency != nil {
		return FindingDependencyCVE
	}
	return FindingDynamic
}

// StatusOrConfirmed is the lifecycle status with the historical default.
func (r *Report) StatusOrConfirmed() string {
	if r.Status == nil || *r.Status == "" {
		return "confirmed"
	}
	return *r.Status
}

// --- presence-tracked JSON ----------------------------------------------------

// marshalPresent seeds from Extra, then overlays fields whose key is present
// (or whose value is non-zero when present is nil, e.g. hand-built literals).
func marshalPresent(extra map[string]json.RawMessage, present map[string]bool, fields map[string]any) ([]byte, error) {
	out := make(map[string]json.RawMessage, len(extra)+len(fields))
	for k, v := range extra {
		out[k] = v
	}
	for k, v := range fields {
		if _, inExtra := extra[k]; inExtra && isZeroValue(v) {
			continue // wrong-typed legacy value preserved in Extra; typed zero must not overwrite
		}
		if present != nil && !present[k] && v == nil {
			continue
		}
		if present != nil && !present[k] {
			// non-zero fallback only when key absent from present set entirely
			if present != nil && !present[k] && !isZeroValue(v) {
				// fallthrough: include
			} else if present != nil && !present[k] {
				continue
			}
		}
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		out[k] = raw
	}
	return json.Marshal(out)
}

func isZeroValue(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return t == ""
	case *string:
		return t == nil
	case *float64:
		return t == nil
	case float64:
		return t == 0
	case []CodeLocation:
		return t == nil
	case []string:
		return t == nil
	case []Revision:
		return t == nil
	case *CvssBreakdown:
		return t == nil
	case *DependencyMetadata:
		return t == nil
	}
	return false
}

func decodePresent(data []byte) (map[string]json.RawMessage, map[string]bool, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, nil, err
	}
	if raw == nil {
		raw = map[string]json.RawMessage{}
	}
	present := make(map[string]bool, len(raw))
	for k := range raw {
		present[k] = true
	}
	return raw, present, nil
}

func tryDecodeStr(raw json.RawMessage, dst *string) bool {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return false
	}
	*dst = s
	return true
}

func tryDecodeStrPtr(raw json.RawMessage, dst **string) bool {
	if string(raw) == "null" {
		*dst = nil
		return true
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return false
	}
	*dst = &s
	return true
}

func tryDecodeFloatPtr(raw json.RawMessage, dst **float64) bool {
	if string(raw) == "null" {
		*dst = nil
		return true
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err != nil {
		return false
	}
	*dst = &f
	return true
}

// --- CvssBreakdown marshal ----------------------------------------------------

func (b CvssBreakdown) MarshalJSON() ([]byte, error) {
	return marshalPresent(b.Extra, b.present, map[string]any{
		"attack_vector": b.AttackVector, "attack_complexity": b.AttackComplexity,
		"privileges_required": b.PrivilegesRequired, "user_interaction": b.UserInteraction,
		"scope": b.Scope, "confidentiality": b.Confidentiality,
		"integrity": b.Integrity, "availability": b.Availability,
	})
}

func (b *CvssBreakdown) UnmarshalJSON(data []byte) error {
	raw, present, err := decodePresent(data)
	if err != nil {
		return err
	}
	b.present = present
	b.Extra = map[string]json.RawMessage{}
	fields := map[string]*string{
		"attack_vector": &b.AttackVector, "attack_complexity": &b.AttackComplexity,
		"privileges_required": &b.PrivilegesRequired, "user_interaction": &b.UserInteraction,
		"scope": &b.Scope, "confidentiality": &b.Confidentiality,
		"integrity": &b.Integrity, "availability": &b.Availability,
	}
	for k, dst := range fields {
		if v, ok := raw[k]; ok {
			if !tryDecodeStr(v, dst) {
				b.Extra[k] = v
			}
			delete(raw, k)
		}
	}
	for k, v := range raw {
		b.Extra[k] = v
	}
	return nil
}

// ToSnakeMap renders the breakdown as the snake_case param map.
func (b CvssBreakdown) ToSnakeMap() map[string]any {
	return map[string]any{
		"attack_vector": b.AttackVector, "attack_complexity": b.AttackComplexity,
		"privileges_required": b.PrivilegesRequired, "user_interaction": b.UserInteraction,
		"scope": b.Scope, "confidentiality": b.Confidentiality,
		"integrity": b.Integrity, "availability": b.Availability,
	}
}

func breakdownFromMap(m map[string]any) *CvssBreakdown {
	if m == nil {
		return nil
	}
	b := &CvssBreakdown{present: map[string]bool{}}
	set := func(key string, dst *string) {
		if v, ok := m[key]; ok {
			b.present[key] = true
			if s, ok := v.(string); ok {
				*dst = s
			} else {
				raw, _ := json.Marshal(v)
				if b.Extra == nil {
					b.Extra = map[string]json.RawMessage{}
				}
				b.Extra[key] = raw
			}
		}
	}
	set("attack_vector", &b.AttackVector)
	set("attack_complexity", &b.AttackComplexity)
	set("privileges_required", &b.PrivilegesRequired)
	set("user_interaction", &b.UserInteraction)
	set("scope", &b.Scope)
	set("confidentiality", &b.Confidentiality)
	set("integrity", &b.Integrity)
	set("availability", &b.Availability)
	return b
}

// --- CodeLocation marshal -----------------------------------------------------

func (l CodeLocation) MarshalJSON() ([]byte, error) {
	return marshalPresent(l.Extra, l.present, map[string]any{
		"file": l.File, "start_line": l.StartLine, "end_line": l.EndLine,
		"label": l.Label, "snippet": l.Snippet, "fix_before": l.FixBefore, "fix_after": l.FixAfter,
	})
}

func (l *CodeLocation) UnmarshalJSON(data []byte) error {
	raw, present, err := decodePresent(data)
	if err != nil {
		return err
	}
	l.present = present
	l.Extra = map[string]json.RawMessage{}
	if v, ok := raw["file"]; ok {
		if !tryDecodeStr(v, &l.File) {
			l.Extra["file"] = v
		}
		delete(raw, "file")
	}
	ptrFloat := map[string]**float64{"start_line": &l.StartLine, "end_line": &l.EndLine}
	for k, dst := range ptrFloat {
		if v, ok := raw[k]; ok {
			if !tryDecodeFloatPtr(v, dst) {
				l.Extra[k] = v
			}
			delete(raw, k)
		}
	}
	ptrStr := map[string]**string{"label": &l.Label, "snippet": &l.Snippet, "fix_before": &l.FixBefore, "fix_after": &l.FixAfter}
	for k, dst := range ptrStr {
		if v, ok := raw[k]; ok {
			if !tryDecodeStrPtr(v, dst) {
				l.Extra[k] = v
			}
			delete(raw, k)
		}
	}
	for k, v := range raw {
		l.Extra[k] = v
	}
	return nil
}

func codeLocationFromMap(l map[string]any) CodeLocation {
	loc := CodeLocation{present: map[string]bool{}}
	if v, ok := l["file"]; ok {
		loc.present["file"] = true
		if s, ok := v.(string); ok {
			loc.File = s
		}
	}
	numPtr := func(key string) *float64 {
		if v, ok := l[key]; ok {
			loc.present[key] = true
			if f, ok := v.(float64); ok {
				return &f
			}
		}
		return nil
	}
	strPtr := func(key string) *string {
		if v, ok := l[key]; ok {
			loc.present[key] = true
			if s, ok := v.(string); ok {
				return &s
			}
		}
		return nil
	}
	loc.StartLine = numPtr("start_line")
	loc.EndLine = numPtr("end_line")
	loc.Label = strPtr("label")
	loc.Snippet = strPtr("snippet")
	loc.FixBefore = strPtr("fix_before")
	loc.FixAfter = strPtr("fix_after")
	// Preserve any other keys verbatim.
	known := map[string]bool{"file": true, "start_line": true, "end_line": true, "label": true, "snippet": true, "fix_before": true, "fix_after": true}
	for k, v := range l {
		if !known[k] {
			raw, _ := json.Marshal(v)
			if loc.Extra == nil {
				loc.Extra = map[string]json.RawMessage{}
			}
			loc.Extra[k] = raw
		}
	}
	return loc
}

// --- Revision marshal ---------------------------------------------------------

func (r Revision) MarshalJSON() ([]byte, error) {
	fields := map[string]any{"at": r.At, "agent": r.Agent, "reason": r.Reason}
	if r.Fields != nil {
		fields["fields"] = r.Fields
	}
	return marshalPresent(r.Extra, r.present, fields)
}

func (r *Revision) UnmarshalJSON(data []byte) error {
	raw, present, err := decodePresent(data)
	if err != nil {
		return err
	}
	r.present = present
	r.Extra = map[string]json.RawMessage{}
	for k, dst := range map[string]*string{"at": &r.At, "agent": &r.Agent, "reason": &r.Reason} {
		if v, ok := raw[k]; ok {
			if !tryDecodeStr(v, dst) {
				r.Extra[k] = v
			}
			delete(raw, k)
		}
	}
	if v, ok := raw["fields"]; ok {
		var elems []json.RawMessage
		if err := json.Unmarshal(v, &elems); err == nil {
			r.Fields = []string{}
			for _, e := range elems {
				var s string
				if err := json.Unmarshal(e, &s); err == nil {
					r.Fields = append(r.Fields, s)
				} else {
					r.Fields = append(r.Fields, strings.Trim(string(e), `"`))
				}
			}
		} else {
			r.Extra["fields"] = v
		}
		delete(raw, "fields")
	}
	for k, v := range raw {
		r.Extra[k] = v
	}
	return nil
}

// --- DependencyMetadata marshal ----------------------------------------------

func (d DependencyMetadata) MarshalJSON() ([]byte, error) {
	return marshalPresent(d.Extra, d.present, map[string]any{
		"package_name": d.PackageName, "installed_version": d.InstalledVersion,
		"advisory_cvss": d.AdvisoryCVSS, "package_ecosystem": d.PackageEcosystem,
		"manifest_path": d.ManifestPath, "contextual_cvss_breakdown": d.ContextualCVSSBreakdown,
		"contextual_cvss_score": d.ContextualCVSSScore, "contextual_cvss_vector": d.ContextualCVSSVector,
		"contextual_cvss_reasoning": d.ContextualCVSSReasoning, "reachability": d.Reachability,
		"fixed_version": d.FixedVersion, "introduced_by": d.IntroducedBy,
		"dependency_path": d.DependencyPath, "reachability_evidence": d.ReachabilityEvidence,
	})
}

func (d *DependencyMetadata) UnmarshalJSON(data []byte) error {
	raw, present, err := decodePresent(data)
	if err != nil {
		return err
	}
	d.present = present
	d.Extra = map[string]json.RawMessage{}
	strFields := map[string]*string{
		"package_name": &d.PackageName, "installed_version": &d.InstalledVersion,
		"package_ecosystem": &d.PackageEcosystem, "manifest_path": &d.ManifestPath,
		"contextual_cvss_vector": &d.ContextualCVSSVector, "contextual_cvss_reasoning": &d.ContextualCVSSReasoning,
		"reachability": &d.Reachability,
	}
	for k, dst := range strFields {
		if v, ok := raw[k]; ok {
			if !tryDecodeStr(v, dst) {
				d.Extra[k] = v
			}
			delete(raw, k)
		}
	}
	ptrStr := map[string]**string{
		"fixed_version": &d.FixedVersion, "introduced_by": &d.IntroducedBy,
		"dependency_path": &d.DependencyPath, "reachability_evidence": &d.ReachabilityEvidence,
	}
	for k, dst := range ptrStr {
		if v, ok := raw[k]; ok {
			if !tryDecodeStrPtr(v, dst) {
				d.Extra[k] = v
			}
			delete(raw, k)
		}
	}
	ptrFloat := map[string]**float64{"advisory_cvss": &d.AdvisoryCVSS, "contextual_cvss_score": &d.ContextualCVSSScore}
	for k, dst := range ptrFloat {
		if v, ok := raw[k]; ok {
			if !tryDecodeFloatPtr(v, dst) {
				d.Extra[k] = v
			}
			delete(raw, k)
		}
	}
	if v, ok := raw["contextual_cvss_breakdown"]; ok {
		if string(v) == "null" {
			// present-but-null: keep present, typed nil
		} else {
			var b CvssBreakdown
			if err := json.Unmarshal(v, &b); err == nil {
				d.ContextualCVSSBreakdown = &b
			} else {
				d.Extra["contextual_cvss_breakdown"] = v
			}
		}
		delete(raw, "contextual_cvss_breakdown")
	}
	for k, v := range raw {
		d.Extra[k] = v
	}
	return nil
}

// --- Report marshal -----------------------------------------------------------

func (r Report) MarshalJSON() ([]byte, error) {
	fields := map[string]any{
		"id": r.ID, "findingClass": string(r.FindingClass), "agent": r.Agent,
		"createdAt": r.CreatedAt, "updatedAt": r.UpdatedAt,
		"title": r.Title, "description": r.Description, "severity": r.Severity,
		"impact": r.Impact, "target": r.Target, "technical_analysis": r.TechnicalAnalysis,
		"poc_description": r.PocDescription, "poc_script_code": r.PocScriptCode,
		"remediation_steps": r.RemediationSteps, "evidence": r.Evidence,
		"assumptions": r.Assumptions, "counterevidence": r.Counterevidence,
		"confidence": r.Confidence, "confidence_rationale": r.ConfidenceRationale,
		"severity_change_conditions": r.SeverityChangeCondition, "fix_effort": r.FixEffort,
		"cvss": r.Cvss, "cvss_breakdown": r.CvssBreakdown, "cvss_vector": r.CvssVector,
		"endpoint": r.Endpoint, "method": r.Method, "cve": r.CVE, "cwe": r.CWE,
		"verification_method": r.VerificationMethod,
		"fix_verification":    r.FixVerification, "fix_pr_body": r.FixPrBody,
		"status": r.Status, "status_reason": r.StatusReason, "superseded_by": r.SupersededBy,
		"dependency_metadata": r.Dependency,
	}
	if r.CodeLocations != nil {
		fields["code_locations"] = r.CodeLocations
	}
	if r.HTTPExchangeIDs != nil {
		fields["http_exchange_ids"] = r.HTTPExchangeIDs
	}
	if r.Revisions != nil {
		fields["revisions"] = r.Revisions
	}
	return marshalPresent(r.Extra, r.present, fields)
}

func (r *Report) UnmarshalJSON(data []byte) error {
	raw, present, err := decodePresent(data)
	if err != nil {
		return err
	}
	r.present = present
	r.Extra = map[string]json.RawMessage{}
	strFields := map[string]*string{
		"id": &r.ID, "agent": &r.Agent, "createdAt": &r.CreatedAt, "updatedAt": &r.UpdatedAt,
		"title": &r.Title, "description": &r.Description, "severity": &r.Severity,
		"impact": &r.Impact, "target": &r.Target, "poc_description": &r.PocDescription,
		"poc_script_code": &r.PocScriptCode, "remediation_steps": &r.RemediationSteps,
		"evidence": &r.Evidence, "assumptions": &r.Assumptions,
		"counterevidence": &r.Counterevidence, "severity_change_conditions": &r.SeverityChangeCondition,
		"fix_effort": &r.FixEffort,
	}
	for k, dst := range strFields {
		if v, ok := raw[k]; ok {
			if !tryDecodeStr(v, dst) {
				r.Extra[k] = v
			}
			delete(raw, k)
		}
	}
	if v, ok := raw["findingClass"]; ok {
		var fc string
		if err := json.Unmarshal(v, &fc); err == nil {
			r.FindingClass = FindingClass(fc)
		} else {
			r.Extra["findingClass"] = v
		}
		delete(raw, "findingClass")
	}
	ptrStr := map[string]**string{
		"technical_analysis": &r.TechnicalAnalysis, "confidence": &r.Confidence,
		"confidence_rationale": &r.ConfidenceRationale, "cvss_vector": &r.CvssVector,
		"endpoint": &r.Endpoint, "method": &r.Method, "cve": &r.CVE, "cwe": &r.CWE,
		"verification_method": &r.VerificationMethod, "fix_verification": &r.FixVerification,
		"fix_pr_body": &r.FixPrBody, "status": &r.Status, "status_reason": &r.StatusReason,
		"superseded_by": &r.SupersededBy,
	}
	for k, dst := range ptrStr {
		if v, ok := raw[k]; ok {
			if !tryDecodeStrPtr(v, dst) {
				r.Extra[k] = v
			}
			delete(raw, k)
		}
	}
	if v, ok := raw["cvss"]; ok {
		if !tryDecodeFloatPtr(v, &r.Cvss) {
			r.Extra["cvss"] = v
		}
		delete(raw, "cvss")
	}
	if v, ok := raw["cvss_breakdown"]; ok {
		if string(v) != "null" {
			var b CvssBreakdown
			if err := json.Unmarshal(v, &b); err == nil {
				r.CvssBreakdown = &b
			} else {
				r.Extra["cvss_breakdown"] = v
			}
		}
		delete(raw, "cvss_breakdown")
	}
	if v, ok := raw["dependency_metadata"]; ok {
		if string(v) != "null" {
			var d DependencyMetadata
			if err := json.Unmarshal(v, &d); err == nil {
				r.Dependency = &d
			} else {
				r.Extra["dependency_metadata"] = v
			}
		}
		delete(raw, "dependency_metadata")
	}
	if v, ok := raw["code_locations"]; ok {
		if string(v) != "null" {
			var locs []CodeLocation
			if err := json.Unmarshal(v, &locs); err == nil {
				r.CodeLocations = locs
			} else {
				r.Extra["code_locations"] = v
			}
		}
		delete(raw, "code_locations")
	}
	if v, ok := raw["http_exchange_ids"]; ok {
		if string(v) != "null" {
			var ids []string
			if err := json.Unmarshal(v, &ids); err == nil {
				r.HTTPExchangeIDs = ids
			} else {
				// stringify elements like the historical rewrite path did
				var elems []json.RawMessage
				if err2 := json.Unmarshal(v, &elems); err2 == nil {
					r.HTTPExchangeIDs = []string{}
					for _, e := range elems {
						r.HTTPExchangeIDs = append(r.HTTPExchangeIDs, fmt.Sprint(json.RawMessage(e)))
					}
				} else {
					r.Extra["http_exchange_ids"] = v
				}
			}
		}
		delete(raw, "http_exchange_ids")
	}
	if v, ok := raw["revisions"]; ok {
		if string(v) != "null" {
			var revs []Revision
			if err := json.Unmarshal(v, &revs); err == nil {
				r.Revisions = revs
			} else {
				r.Extra["revisions"] = v
			}
		}
		delete(raw, "revisions")
	}
	for k, v := range raw {
		r.Extra[k] = v
	}
	return nil
}

// --- final-report helpers ---------------------------------------------------

var cvssKeyMap = map[string]string{
	"attack_vector": "AV", "attack_complexity": "AC", "privileges_required": "PR",
	"user_interaction": "UI", "scope": "S", "confidentiality": "C",
	"integrity": "I", "availability": "A",
}

// ToCvssMetrics converts report-file snake_case metric keys to CVSS v3.1 keys.
func ToCvssMetrics(breakdown map[string]any) map[string]string {
	metrics := map[string]string{}
	for key, metric := range cvssKeyMap {
		if value, ok := breakdown[key].(string); ok {
			metrics[metric] = value
		}
	}
	return metrics
}

func NormalizeTitle(title string) string {
	re := regexp.MustCompile(`[^a-z0-9]+`)
	return strings.TrimSpace(re.ReplaceAllString(strings.ToLower(title), " "))
}

func SplitReportsByStatus(reports []Report) (confirmed, disproven []Report) {
	for _, r := range reports {
		rr := r
		if rr.StatusOrConfirmed() == "confirmed" {
			confirmed = append(confirmed, rr)
		} else {
			disproven = append(disproven, rr)
		}
	}
	return confirmed, disproven
}

// --- final report DTOs ---------------------------------------------------------

type CoverageRow struct {
	Agent     string `json:"agent"`
	CreatedAt string `json:"createdAt"`
	Evidence  string `json:"evidence"`
	ID        string `json:"id"`
	Outcome   string `json:"outcome"`
	RiskArea  string `json:"riskArea"`
	Surface   string `json:"surface"`
	UpdatedAt string `json:"updatedAt"`
}

type DegradationRow struct {
	Agent     string `json:"agent"`
	CreatedAt string `json:"createdAt"`
	Detail    string `json:"detail"`
	ID        string `json:"id"`
	Reason    string `json:"reason"`
}

type DisprovenFindingRow struct {
	ID     string  `json:"id"`
	Reason *string `json:"reason"`
	Status *string `json:"status"`
	Title  string  `json:"title"`
}

type OpenFollowUpRow struct {
	Evidence string `json:"evidence"`
	ID       string `json:"id"`
	RiskArea string `json:"risk_area"`
	Surface  string `json:"surface"`
}

type UnfiledFindingRow struct {
	NoteID string `json:"note_id"`
	Title  string `json:"title"`
}

type IncompleteGaps struct {
	Forced                bool                `json:"forced"`
	OpenFollowUps         []OpenFollowUpRow   `json:"open_follow_ups"`
	UnfiledProvenFindings []UnfiledFindingRow `json:"unfiled_proven_findings"`
}

type FinalMetrics struct {
	DurationSeconds    *int64   `json:"duration_seconds"`
	MainSessionCost    *float64 `json:"main_session_cost"`
	MainSessionTokens  *int64   `json:"main_session_tokens"`
	SubagentCost       *float64 `json:"subagent_cost"`
	SubagentDurationMs *int64   `json:"subagent_duration_ms"`
	SubagentRuns       int      `json:"subagent_runs"`
	SubagentTokens     *int64   `json:"subagent_tokens"`
}

// FinalReport is the automatic final report payload, fields in alphabetical JSON-key
// order so encoding/json emits the former map-marshal byte order.
type FinalReport struct {
	Coverage          []CoverageRow         `json:"coverage"`
	Degradations      []DegradationRow      `json:"degradations"`
	DisprovenFindings []DisprovenFindingRow `json:"disproven_findings"`
	ExecutiveSummary  string                `json:"executive_summary"`
	Findings          []Report              `json:"findings"`
	FinishedAt        string                `json:"finished_at"`
	Incomplete        *IncompleteGaps       `json:"incomplete,omitempty"`
	Metrics           FinalMetrics          `json:"metrics"`
	OpenFollowUps     []CoverageRow         `json:"open_follow_ups"`
	ScanID            *string               `json:"scan_id"`
	ScanMode          *string               `json:"scan_mode"`
	StartedAt         *string               `json:"started_at"`
	Target            *string               `json:"target"`
}
