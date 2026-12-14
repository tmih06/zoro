package tools

import (
	"encoding/json"
	"github.com/tmih06/zoro/internal/store"
	"reflect"
	"strings"
	"testing"

	sdk "github.com/MichaelKinsy/PiG/extensions/sdk"
)

type recordingRegistrar struct {
	order   []string
	gated   map[string]bool
	schemas map[string]sdk.Schema
	descs   map[string]string
}

func (r *recordingRegistrar) Tool(name, label, desc string, schema sdk.Schema, h Handler) {
	r.order = append(r.order, name)
	r.gated[name] = false
	r.schemas[name] = schema
	r.descs[name] = desc
}

func (r *recordingRegistrar) ScanTool(name, label, desc string, schema sdk.Schema, h ScanHandler) {
	r.order = append(r.order, name)
	r.gated[name] = true
	r.schemas[name] = schema
	r.descs[name] = desc
}

func TestRegistrationGolden(t *testing.T) {
	r := &recordingRegistrar{gated: map[string]bool{}, schemas: map[string]sdk.Schema{}, descs: map[string]string{}}
	registerAll(r, newScriptedExecutor())
	if !reflect.DeepEqual(r.order, ZoroToolNames) {
		t.Fatalf("registration order mismatch:\n got %v\nwant %v", r.order, ZoroToolNames)
	}
	wantGated := map[string]bool{
		"create_note": true, "list_notes": true, "get_note": true, "update_note": true, "delete_note": true,
		"record_coverage": true, "update_coverage": true, "list_coverage": true,
		"get_threat_model": true, "save_threat_model": true, "amend_threat_model": true,
		"create_vulnerability_report": true, "create_dependency_report": true,
		"update_vulnerability_report": true, "list_reports": true, "get_report": true, "disprove_report": true,
		"record_artifact": true, "list_artifacts": true, "record_attack_hop": true, "get_attack_path": true,
		"update_plan": true, "get_plan": true, "finish_scan": true,
		"record_candidate": true, "submit_verdict": true, "record_signal": true, "list_signals": true,
		"ack_signal": true, "record_degradation": true, "list_degradation": true,
		"register_egress": true, "list_egress": true,
	}
	gotGated := map[string]bool{}
	for name, g := range r.gated {
		if g {
			gotGated[name] = true
		}
	}
	if !reflect.DeepEqual(gotGated, wantGated) {
		t.Fatalf("gated set mismatch:\n got %v\nwant %v", gotGated, wantGated)
	}
	// Spot-check schemas byte-shape: required fields survive registration.
	for tool, wantReq := range map[string][]string{
		"create_note":      {"title", "content"},
		"finish_scan":      {"executive_summary"},
		"record_candidate": {"class", "witness"},
	} {
		schema := r.schemas[tool]
		reqRaw := schema["required"]
		var req []string
		if arr, ok := reqRaw.([]any); ok {
			for _, v := range arr {
				req = append(req, v.(string))
			}
		} else if arr, ok := reqRaw.([]string); ok {
			req = arr
		}
		if !reflect.DeepEqual(req, wantReq) {
			t.Errorf("%s required = %v, want %v", tool, req, wantReq)
		}
		if r.descs[tool] == "" {
			t.Errorf("%s description empty", tool)
		}
	}
}

func TestHandlerViaHostCall(t *testing.T) {
	bound := boundForTest(t)
	capReg := &handlerCapture{handlers: map[string]Handler{}, scanHandlers: map[string]ScanHandler{}}
	registerAll(capReg, newScriptedExecutor())

	create := capReg.scanHandlers["create_note"]
	if create == nil {
		t.Fatal("create_note scan handler not captured")
	}
	out := create(&hostCall{params: map[string]any{"title": "n1", "content": "hello"}, caller: "tester"}, bound)
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatalf("create_note output: %v (%s)", err, out)
	}
	if m["success"] != true || m["note_id"] == nil {
		t.Fatalf("create_note = %v", m)
	}
	// Gated handler with the bound store sees the note the handler wrote.
	if notes := bound.ListNotes(); len(notes) != 1 || notes[0].Agent != "tester" {
		t.Fatalf("notes = %+v", notes)
	}
	// Non-gated handler through the same capture.
	totp := capReg.handlers["totp"]
	if got := totp(&hostCall{params: map[string]any{"secret": "JBSWY3DPEHPK3PXP"}}); got == "" {
		t.Fatal("totp returned empty")
	}
}

func TestStartScanIsExplicitAndRootOnly(t *testing.T) {
	st := store.NewStore(t.TempDir(), "k")
	capReg := &handlerCapture{handlers: map[string]Handler{}, scanHandlers: map[string]ScanHandler{}}
	registerAll(capReg, newScriptedExecutor())
	start := capReg.handlers["start_scan"]
	if start == nil {
		t.Fatal("start_scan handler not captured")
	}
	out := start(&hostCall{params: map[string]any{"target": "example.com", "scan_mode": "quick"}, root: st})
	var first map[string]any
	if err := json.Unmarshal([]byte(out), &first); err != nil || first["success"] != true {
		t.Fatalf("start_scan = %v (%s)", err, out)
	}
	if st.ActiveScan() == nil || st.ActiveScan().Target != "example.com" || st.ActiveScan().ScanMode != "quick" {
		t.Fatalf("active scan = %+v", st.ActiveScan())
	}
	out = start(&hostCall{params: map[string]any{"target": "other.example"}, root: st, child: true})
	if !strings.Contains(out, "root agent") {
		t.Fatalf("child start_scan not rejected: %s", out)
	}
	out = start(&hostCall{params: map[string]any{"target": "other.example"}, root: st})
	if !strings.Contains(out, "already active") {
		t.Fatalf("second start_scan not gated: %s", out)
	}
	out = start(&hostCall{params: map[string]any{"target": "other.example", "force": true}, root: st})
	var second map[string]any
	if err := json.Unmarshal([]byte(out), &second); err != nil || second["success"] != true || second["scan_id"] == first["scan_id"] {
		t.Fatalf("forced restart = %v (%s)", err, out)
	}
}

func TestZoroToolDefinitionDeferred(t *testing.T) {
	def := zoroToolDefinition("create_note", "Create Note", "desc", sdk.Schema{}, true, func(c Call, _ *store.Scan) string { return "ok" })
	if def.Exposure != sdk.ToolExposureDeferred {
		t.Fatalf("exposure = %q", def.Exposure)
	}
	if def.Namespace == nil || def.Namespace.Name != "zoro" {
		t.Fatalf("namespace = %#v", def.Namespace)
	}
	if def.DefaultActive != nil && *def.DefaultActive {
		t.Fatal("zoro tools must not be default-active")
	}
}

func boundForTest(t *testing.T) *store.Scan {
	t.Helper()
	st := store.NewStore(t.TempDir(), "k")
	if _, err := st.BeginScan("example.com", "quick", true); err != nil {
		t.Fatal(err)
	}
	bound, err := st.BoundScan()
	if err != nil {
		t.Fatal(err)
	}
	return bound
}

func loadoutFor(names ...string) sdk.ToolLoadout {
	tools := make([]sdk.AgentTool, len(names))
	for i, name := range names {
		tools[i] = sdk.AgentTool{Name: name}
	}
	return sdk.ToolLoadout{
		Declared: tools,
		Callable: tools,
		GetNamespace: func(name string) *sdk.ToolNamespace {
			for _, zoroName := range ZoroToolNames {
				if name == zoroName {
					return zoroNamespace
				}
			}
			return nil
		},
	}
}

func TestHideMassActivatedZoroRequiresMassActivationAndCodemode(t *testing.T) {
	narrow := append([]string{"codemode"}, ZoroToolNames[:3]...)
	if got := hideMassActivatedZoro(loadoutFor(narrow...)); got != nil {
		t.Fatalf("narrow loadout hidden: %#v", got)
	}

	withoutCodemode := hideMassActivatedZoro(loadoutFor(ZoroToolNames...))
	if withoutCodemode != nil {
		t.Fatalf("zoro declarations hidden without codemode access: %#v", withoutCodemode)
	}

	withCodemode := hideMassActivatedZoro(loadoutFor(append([]string{"codemode"}, ZoroToolNames...)...))
	if withCodemode == nil || len(withCodemode.HiddenDeclarations) != len(ZoroToolNames) {
		t.Fatalf("mass child activation not hidden: %#v", withCodemode)
	}
}
