package zoro

// Report module — the deep home of the filed-finding value: typed shape,
// constructors from tool params, validation, dedupe, revise/disprove
// transitions, JSON compatibility (presence-tracked; unknown keys preserved
// verbatim in Extra), and the final-report payload DTOs. Renderers live in
// report_render.go; persistence stays on *Scan (state.go/scan.go).

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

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

func (r *Report) mark(key string) {
	if r.present == nil {
		r.present = map[string]bool{}
	}
	r.present[key] = true
}

func (r *Report) markAll(keys ...string) {
	for _, k := range keys {
		r.mark(k)
	}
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

func strPtrVal(s *string) any {
	if s == nil {
		return nil
	}
	return *s
}

func floatPtrVal(f *float64) any {
	if f == nil {
		return nil
	}
	return *f
}

func strOrNil(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// ListRow is the exact list_reports row shape.
func (r *Report) ListRow() map[string]any {
	return map[string]any{
		"id": r.ID, "title": strOrNil(r.Title), "severity": strOrNil(r.Severity),
		"cvss": floatPtrVal(r.Cvss), "confidence": strPtrVal(r.Confidence),
		"finding_class": string(r.Class()), "status": r.StatusOrConfirmed(),
		"status_reason": strPtrVal(r.StatusReason), "superseded_by": strPtrVal(r.SupersededBy),
		"cve": strPtrVal(r.CVE), "cwe": strPtrVal(r.CWE), "target": strOrNil(r.Target),
		"endpoint": strPtrVal(r.Endpoint), "method": strPtrVal(r.Method),
		"fix_effort": strOrNil(r.FixEffort), "agent_name": strOrNil(r.Agent), "timestamp": strOrNil(r.CreatedAt),
	}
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

// --- validation (moved verbatim from tool handlers) ---------------------------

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

func validateFixVerification(locations []CodeLocation, fixVerification *string) []string {
	hasFix := false
	for _, l := range locations {
		if l.FixAfter != nil && *l.FixAfter != "" {
			hasFix = true
		}
	}
	if !hasFix || (fixVerification != nil && strings.TrimSpace(*fixVerification) != "") {
		return nil
	}
	return []string{"fix_verification is REQUIRED when any code_location carries a 'fix_after' - a suggestion a reviewer can click to apply must be verified first. State, in order: (1) security closure - re-trace the source->sink path through the PATCHED code and say why it is now blocked; (2) bypass review - name the equivalent sinks, sibling call sites, and alternate malicious input classes you checked; (3) preserved behavior - the legitimate inputs, APIs, and error semantics that still work; (4) how each was checked (executed vs. reasoned), naming any unrun check as an explicit gap. If you cannot make these statements, drop 'fix_after' and leave the location informational."}
}

func normalizeCodeLocations(raw any) []CodeLocation {
	arr, ok := raw.([]any)
	if !ok {
		return nil
	}
	var out []CodeLocation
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
		out = append(out, codeLocationFromMap(l))
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func validateCodeLocations(locations []CodeLocation) []string {
	var errors []string
	for _, loc := range locations {
		file := loc.File
		if strings.HasPrefix(file, "/") || strings.Contains(file, "..") {
			errors = append(errors, fmt.Sprintf("code_location file must be a relative path within the target, got '%s'", file))
		}
	}
	return errors
}

var verificationMethods = []string{
	"exploited", "time_based", "data_extracted", "callback_received",
	"error_based", "state_changed", "reflected", "manual_verified",
}

var nonReflectableCWEs = map[string]bool{
	"CWE-918": true, "CWE-78": true, "CWE-94": true, "CWE-89": true,
	"CWE-639": true, "CWE-287": true, "CWE-22": true, "CWE-502": true,
}

var (
	impactIntegrityRe = regexp.MustCompile(`(?i)\b(modified|deleted|created|wrote|overwrit|escalat\w*|takeover|password changed|state change|inserted|updated)\b`)
	impactAvailRe     = regexp.MustCompile(`(?i)\b(crash|crashed|outage|shutdown|denial|exhaust\w*|rce|command execution|code execution|unresponsive|oom)\b`)
	impactConfRe      = regexp.MustCompile(`(?i)\b(extract\w*|dump\w*|exfiltrat\w*|/etc/passwd|/etc/shadow|password hash|credential|token|secret|union select|information_schema|@@version|uid=|root:|169\.254\.169\.254|metadata\.google|interactsh|oast|callback received)\b`)
	sqliNativeRe      = regexp.MustCompile(`(?i)\b(sql|union select|information_schema|@@version|select .* from|sqlmap|syntax error|mysql|postgres|sqlite|ora-\d+|odbc|jdbc|query)\b`)
	rceTranscriptRe   = regexp.MustCompile(`(?i)\b(uid=|gid=|/bin/(ba)?sh|uname -a|whoami|id;|command execution|rce)\b`)
	sqlTitleRe        = regexp.MustCompile(`(?i)\bsql\s*injection\b|\bsqli\b`)
)

var fabricationPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bsimulat(ed|ion|e)\b`),
	regexp.MustCompile(`(?i)\bfor demonstration purposes?\b`),
	regexp.MustCompile(`(?i)\bhypothetic(al|ally)\b`),
	regexp.MustCompile(`(?i)\bmock(ed|ing)?\b`),
	regexp.MustCompile(`(?i)\bassuming (we have |already )?(admin|root|authenticated) access\b`),
	regexp.MustCompile(`(?i)\bwould (probably|likely) (work|succeed|execute)\b`),
	regexp.MustCompile(`(?i)\bif this were vulnerable\b`),
}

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

// --- constructors ---------------------------------------------------------------

func ptrStrCopy(s *string) *string {
	if s == nil {
		return nil
	}
	v := *s
	return &v
}

// NewVulnerabilityReport validates params and builds a dynamic report.
// On validation failure it returns the report zero value and the errors in
// the historical order (CVSS-score error last).
func NewVulnerabilityReport(p map[string]any, agent string) (Report, []string) {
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
		return Report{}, errors
	}
	breakdown, _ := p["cvss_breakdown"].(map[string]any)
	cvss, cvssErr := CvssBaseScore(ToCvssMetrics(breakdown))
	if cvssErr != "" {
		return Report{}, []string{cvssErr}
	}
	r := Report{
		FindingClass: FindingDynamic, Agent: agent,
		CreatedAt: isoNow(), UpdatedAt: isoNow(), Revisions: []Revision{},
		Title: pStr(p, "title"), Description: pStr(p, "description"),
		Severity: cvss.Severity, Impact: pStr(p, "impact"), Target: pStr(p, "target"),
		PocDescription: pStr(p, "poc_description"), PocScriptCode: pStr(p, "poc_script_code"),
		RemediationSteps: pStr(p, "remediation_steps"), Evidence: pStr(p, "evidence"),
		Assumptions: pStr(p, "assumptions"), Counterevidence: pStr(p, "counterevidence"),
		Confidence: ptrStrCopy(&confidence), ConfidenceRationale: ptrStrCopy(pStrOrNull(p, "confidence_rationale")),
		SeverityChangeCondition: pStr(p, "severity_change_conditions"),
		FixEffort:               fixEffort,
		Endpoint:                ptrStrCopy(pStrOrNull(p, "endpoint")),
		Method:                  ptrStrCopy(pStrOrNull(p, "method")),
		CVE:                     ptrStrCopy(cve), CWE: ptrStrCopy(cwe),
		VerificationMethod: ptrStrCopy(pStrOrNull(p, "verification_method")),
		CodeLocations:      locations,
		FixVerification:    ptrStrCopy(pStrOrNull(p, "fix_verification")),
		FixPrBody:          ptrStrCopy(pStrOrNull(p, "fix_pr_body")),
		HTTPExchangeIDs:    pStrList(p, "http_exchange_ids"),
	}
	// TechnicalAnalysis is a plain string for dynamic reports.
	ta := pStr(p, "technical_analysis")
	r.TechnicalAnalysis = &ta
	cvssScore := cvss.Score
	r.Cvss = &cvssScore
	r.CvssBreakdown = breakdownFromMap(breakdown)
	if r.HTTPExchangeIDs == nil {
		r.HTTPExchangeIDs = []string{}
	}
	r.markAll(
		"findingClass", "agent", "createdAt", "updatedAt", "revisions",
		"title", "description", "severity", "impact", "target", "technical_analysis",
		"poc_description", "poc_script_code", "remediation_steps", "evidence",
		"assumptions", "counterevidence", "confidence", "confidence_rationale",
		"severity_change_conditions", "fix_effort", "cvss", "cvss_breakdown",
		"endpoint", "method", "cve", "cwe", "verification_method", "code_locations",
		"fix_verification", "fix_pr_body", "http_exchange_ids",
	)
	return r, nil
}

// NewDependencyReport validates params and builds a dependency-CVE report.
func NewDependencyReport(p map[string]any, agent string) (Report, []string) {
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
		return Report{}, errors
	}
	breakdown, _ := p["contextual_cvss_breakdown"].(map[string]any)
	cvss, cvssErr := CvssBaseScore(ToCvssMetrics(breakdown))
	if cvssErr != "" {
		return Report{}, []string{cvssErr}
	}
	dep := &DependencyMetadata{
		PackageName:             strings.TrimSpace(pStr(p, "package_name")),
		InstalledVersion:        strings.TrimSpace(pStr(p, "installed_version")),
		PackageEcosystem:        strings.TrimSpace(pStr(p, "package_ecosystem")),
		ManifestPath:            manifestPath,
		ContextualCVSSBreakdown: breakdownFromMap(breakdown),
		ContextualCVSSScore:     &cvss.Score,
		ContextualCVSSVector:    cvss.Vector,
		ContextualCVSSReasoning: truncateRunes(reasoning, maxContextualReasoning),
		Reachability:            reachability,
	}
	adv := advisoryCvss
	dep.AdvisoryCVSS = &adv
	dep.markAll("package_name", "installed_version", "advisory_cvss", "package_ecosystem",
		"manifest_path", "contextual_cvss_breakdown", "contextual_cvss_score",
		"contextual_cvss_vector", "contextual_cvss_reasoning", "reachability")
	for _, k := range []string{"fixed_version", "introduced_by", "dependency_path", "reachability_evidence"} {
		if v := pStrOrNull(p, k); v != nil {
			dep.setPtrField(k, v)
		}
	}
	evidence := fmt.Sprintf("**Advisory evidence:** `%s` applies to `%s` at installed version `%s`.",
		*cve, dep.PackageName, dep.InstalledVersion)
	if dep.FixedVersion != nil {
		evidence += fmt.Sprintf(" The advisory is fixed in `%s`.", *dep.FixedVersion)
	}
	if dep.IntroducedBy != nil {
		evidence += fmt.Sprintf("\n\n**Transitive dependency:** introduced by the direct dependency `%s`.", *dep.IntroducedBy)
	}
	if dep.DependencyPath != nil {
		evidence += fmt.Sprintf("\n\n**Dependency chain:** `%s`", *dep.DependencyPath)
	}
	r := Report{
		FindingClass: FindingDependencyCVE, Agent: agent,
		CreatedAt: isoNow(), UpdatedAt: isoNow(), Revisions: []Revision{},
		Title: pStr(p, "title"), Description: pStr(p, "description"),
		Severity: cvss.Severity, Impact: pStr(p, "impact"), Target: pStr(p, "target"),
		TechnicalAnalysis: ptrStrCopy(pStrOrNull(p, "technical_analysis")),
		RemediationSteps:  pStr(p, "remediation_steps"), Evidence: evidence,
		Assumptions: pStr(p, "assumptions"), FixEffort: fixEffort,
		CVE: ptrStrCopy(cve), CWE: ptrStrCopy(cwe),
		Dependency: dep,
	}
	score := cvss.Score
	r.Cvss = &score
	r.markAll(
		"findingClass", "agent", "createdAt", "updatedAt", "revisions",
		"title", "description", "severity", "impact", "target", "technical_analysis",
		"remediation_steps", "evidence", "assumptions", "fix_effort", "cvss", "cve", "cwe",
		"dependency_metadata",
	)
	return r, nil
}

func (d *DependencyMetadata) mark(key string) {
	if d.present == nil {
		d.present = map[string]bool{}
	}
	d.present[key] = true
}

func (d *DependencyMetadata) markAll(keys ...string) {
	for _, k := range keys {
		d.mark(k)
	}
}

func (d *DependencyMetadata) setPtrField(key string, v *string) {
	cp := *v
	switch key {
	case "fixed_version":
		d.FixedVersion = &cp
	case "introduced_by":
		d.IntroducedBy = &cp
	case "dependency_path":
		d.DependencyPath = &cp
	case "reachability_evidence":
		d.ReachabilityEvidence = &cp
	}
	d.mark(key)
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

// --- dedupe -------------------------------------------------------------------

func normalizeTitle(title string) string {
	re := regexp.MustCompile(`[^a-z0-9]+`)
	return strings.TrimSpace(re.ReplaceAllString(strings.ToLower(title), " "))
}

// FindDuplicate is the exact (normalized title + target) match.
func FindDuplicate(reports []Report, title, target string) *Report {
	t := normalizeTitle(title)
	tgt := strings.ToLower(strings.TrimSpace(target))
	for i := range reports {
		r := &reports[i]
		if normalizeTitle(r.Title) == t &&
			strings.ToLower(strings.TrimSpace(r.Target)) == tgt {
			return r
		}
	}
	return nil
}

// FindFuzzyDuplicate is the canonical-key + Jaccard-title match.
func FindFuzzyDuplicate(reports []Report, title, target string, endpoint, method, cwe *string) *Report {
	ep := target
	if endpoint != nil {
		ep = *endpoint
	}
	mth, c := "", ""
	if method != nil {
		mth = *method
	}
	if cwe != nil {
		c = *cwe
	}
	key := FindingKey(mth, ep, "", c)
	t := normalizeTitle(title)
	for i := range reports {
		r := &reports[i]
		ep2 := strPtrVal(r.Endpoint)
		ep2s, _ := ep2.(string)
		if ep2s == "" {
			ep2s = r.Target
		}
		mth2 := strPtrVal(r.Method)
		mth2s, _ := mth2.(string)
		cwe2 := strPtrVal(r.CWE)
		cwe2s, _ := cwe2.(string)
		if FindingKey(mth2s, ep2s, "", cwe2s) == key {
			return r
		}
		if JaccardSimilarity(t, normalizeTitle(r.Title)) > 0.7 {
			return r
		}
	}
	return nil
}

// SplitReportsByStatus buckets reports into confirmed vs the rest.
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

// --- revise / disprove ----------------------------------------------------------

// ReviseOutcome is the result of a Revise attempt (handler renders it).
type ReviseOutcome struct {
	Fields                   []string
	ValidationErrs           []string
	RejectedFields           []string
	NeedsContextualReasoning bool
}

// Revise applies an update_vulnerability_report revision. On any outcome
// other than success the report is left unmutated.
func (r *Report) Revise(p map[string]any, agent, reason string) ReviseOutcome {
	changes := map[string]any{}
	var errs []string
	for _, name := range updateTextFields {
		if v := pStrOrNull(p, name); v != nil {
			changes[name] = *v
		}
	}
	if conf := pStrOrNull(p, "confidence"); conf != nil {
		c := strings.ToLower(*conf)
		if !validConfidence[c] {
			errs = append(errs, fmt.Sprintf("Invalid confidence: '%s'. Must be one of: high, medium, low", c))
		} else {
			changes["confidence"] = c
		}
	}
	if fe := pStrOrNull(p, "fix_effort"); fe != nil {
		f := strings.ToLower(*fe)
		if !validFixEffort[f] {
			errs = append(errs, fmt.Sprintf("Invalid fix_effort: '%s'. Must be one of: trivial, low, medium, high", f))
		} else {
			changes["fix_effort"] = f
		}
	}
	if bd, present := p["cvss_breakdown"]; present && bd != nil {
		cvssErrs := validateCvssBreakdown(bd)
		errs = append(errs, cvssErrs...)
		if len(cvssErrs) == 0 {
			bmap, _ := bd.(map[string]any)
			cvss, cvssErr := CvssBaseScore(ToCvssMetrics(bmap))
			if cvssErr != "" {
				errs = append(errs, cvssErr)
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
			errs = append(errs, validateCodeLocations(locations)...)
			fv := pStrOrNull(p, "fix_verification")
			if fv == nil {
				fv = r.FixVerification
			}
			errs = append(errs, validateFixVerification(locations, fv)...)
			changes["code_locations"] = locations
		} else {
			errs = append(errs, "code_locations were dropped as unusable - every location needs a relative 'file' and an integer 'start_line'")
		}
	}
	cve, cwe, idErrs := validateIdentifiers(pStrOrNull(p, "cve"), pStrOrNull(p, "cwe"))
	errs = append(errs, idErrs...)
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
	if len(errs) > 0 {
		return ReviseOutcome{ValidationErrs: errs}
	}
	if len(changes) == 0 {
		return ReviseOutcome{}
	}
	cls := r.Class()
	foreign := dynamicOnlyUpdateFields
	if cls == FindingDynamic {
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
		return ReviseOutcome{RejectedFields: offending}
	}
	if cls == FindingDependencyCVE {
		if _, inChanges := changes["cvss_breakdown"]; inChanges {
			reasoning, _ := changes["contextual_cvss_reasoning"].(string)
			if strings.TrimSpace(reasoning) == "" {
				return ReviseOutcome{NeedsContextualReasoning: true}
			}
			// Re-rate the metadata (typed path).
			meta := r.Dependency
			if meta == nil {
				meta = &DependencyMetadata{}
				r.Dependency = meta
			}
			if bd, ok := changes["cvss_breakdown"].(map[string]any); ok {
				meta.ContextualCVSSBreakdown = breakdownFromMap(bd)
				meta.mark("contextual_cvss_breakdown")
			}
			if score, ok := changes["cvss"].(float64); ok {
				s := score
				meta.ContextualCVSSScore = &s
				meta.mark("contextual_cvss_score")
			}
			meta.ContextualCVSSReasoning = truncateRunes(reasoning, maxContextualReasoning)
			meta.mark("contextual_cvss_reasoning")
			if v, ok := changes["cvss_vector"].(string); ok {
				meta.ContextualCVSSVector = v
				meta.mark("contextual_cvss_vector")
			}
			delete(changes, "contextual_cvss_reasoning")
			changes["dependency_metadata"] = meta
			r.mark("dependency_metadata")
		}
	}
	fields := make([]string, 0, len(changes))
	for k := range changes {
		fields = append(fields, k)
	}
	sort.Strings(fields)
	r.applyChanges(changes)
	r.UpdatedAt = isoNow()
	r.mark("updatedAt")
	r.Revisions = append(r.Revisions, Revision{
		At: r.UpdatedAt, Agent: agent, Reason: reason, Fields: fields,
		present: map[string]bool{"at": true, "agent": true, "reason": true, "fields": true},
	})
	r.mark("revisions")
	return ReviseOutcome{Fields: fields}
}

func (r *Report) applyChanges(changes map[string]any) {
	setStr := func(key string, dst *string) {
		if v, ok := changes[key].(string); ok {
			*dst = v
			r.mark(key)
		}
	}
	setPtr := func(key string, dst **string) {
		if v, ok := changes[key].(string); ok {
			cp := v
			*dst = &cp
			r.mark(key)
		}
	}
	setStr("title", &r.Title)
	setStr("description", &r.Description)
	setStr("severity", &r.Severity)
	setStr("impact", &r.Impact)
	setStr("target", &r.Target)
	setPtr("technical_analysis", &r.TechnicalAnalysis)
	setStr("poc_description", &r.PocDescription)
	setStr("poc_script_code", &r.PocScriptCode)
	setStr("remediation_steps", &r.RemediationSteps)
	setStr("evidence", &r.Evidence)
	setStr("assumptions", &r.Assumptions)
	setStr("counterevidence", &r.Counterevidence)
	setPtr("confidence", &r.Confidence)
	setPtr("confidence_rationale", &r.ConfidenceRationale)
	setStr("severity_change_conditions", &r.SeverityChangeCondition)
	setStr("fix_effort", &r.FixEffort)
	setPtr("endpoint", &r.Endpoint)
	setPtr("method", &r.Method)
	setPtr("fix_verification", &r.FixVerification)
	setPtr("fix_pr_body", &r.FixPrBody)
	setPtr("cvss_vector", &r.CvssVector)
	setPtr("cve", &r.CVE)
	setPtr("cwe", &r.CWE)
	if v, ok := changes["cvss"].(float64); ok {
		f := v
		r.Cvss = &f
		r.mark("cvss")
	}
	if v, ok := changes["cvss_breakdown"]; ok {
		if bm, ok := v.(map[string]any); ok {
			r.CvssBreakdown = breakdownFromMap(bm)
			r.mark("cvss_breakdown")
		}
	}
	if v, ok := changes["code_locations"]; ok {
		if locs, ok := v.([]CodeLocation); ok {
			r.CodeLocations = locs
			r.mark("code_locations")
		}
	}
	if v, ok := changes["http_exchange_ids"]; ok {
		if arr, ok := v.([]any); ok {
			ids := []string{}
			for _, e := range arr {
				ids = append(ids, fmt.Sprint(e))
			}
			r.HTTPExchangeIDs = ids
			r.mark("http_exchange_ids")
		}
	}
	if v, ok := changes["dependency_metadata"]; ok {
		if dep, ok := v.(*DependencyMetadata); ok {
			r.Dependency = dep
			r.mark("dependency_metadata")
		}
	}
	// Anything else (e.g. a lone contextual_cvss_reasoning on a dependency
	// report) lands in Extra verbatim, as the open-record shape did.
	known := map[string]bool{
		"title": true, "description": true, "severity": true, "impact": true, "target": true,
		"technical_analysis": true, "poc_description": true, "poc_script_code": true,
		"remediation_steps": true, "evidence": true, "assumptions": true, "counterevidence": true,
		"confidence": true, "confidence_rationale": true, "severity_change_conditions": true,
		"fix_effort": true, "endpoint": true, "method": true, "fix_verification": true,
		"fix_pr_body": true, "cvss_vector": true, "cve": true, "cwe": true, "cvss": true,
		"cvss_breakdown": true, "code_locations": true, "http_exchange_ids": true,
		"dependency_metadata": true,
	}
	for k, v := range changes {
		if !known[k] {
			raw, err := json.Marshal(v)
			if err == nil {
				if r.Extra == nil {
					r.Extra = map[string]json.RawMessage{}
				}
				r.Extra[k] = raw
				r.mark(k)
			}
		}
	}
}

// Disprove marks the report disproven/superseded with a revision entry.
func (r *Report) Disprove(status, reason string, supersededBy *string, agent string) {
	st := status
	r.Status = &st
	r.mark("status")
	r.StatusReason = &reason
	r.mark("status_reason")
	if supersededBy != nil {
		cp := *supersededBy
		r.SupersededBy = &cp
		r.mark("superseded_by")
	}
	r.UpdatedAt = isoNow()
	r.mark("updatedAt")
	r.Revisions = append(r.Revisions, Revision{
		At: r.UpdatedAt, Agent: agent,
		Reason:  fmt.Sprintf("status→%s: %s", status, reason),
		Fields:  []string{"status"},
		present: map[string]bool{"at": true, "agent": true, "reason": true, "fields": true},
	})
	r.mark("revisions")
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

func CoverageRowFromEntry(e CoverageEntry) CoverageRow {
	return CoverageRow{
		Agent: e.Agent, CreatedAt: e.CreatedAt, Evidence: e.Evidence, ID: e.ID,
		Outcome: e.Outcome, RiskArea: e.RiskArea, Surface: e.Surface, UpdatedAt: e.UpdatedAt,
	}
}

type DegradationRow struct {
	Agent     string `json:"agent"`
	CreatedAt string `json:"createdAt"`
	Detail    string `json:"detail"`
	ID        string `json:"id"`
	Reason    string `json:"reason"`
}

func DegradationRowFromEntry(d Degradation) DegradationRow {
	return DegradationRow{Agent: d.Agent, CreatedAt: d.CreatedAt, Detail: d.Detail, ID: d.ID, Reason: d.Reason}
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

// FinalReport is the finish_scan payload, fields in alphabetical JSON-key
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
