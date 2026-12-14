package tools

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	sdk "github.com/MichaelKinsy/PiG/extensions/sdk"
	"github.com/tmih06/zoro/internal/store"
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
		"create_vulnerability_report": true, "create_dependency_report": true,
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
	for _, tool := range ZoroToolNames {
		if schema := r.schemas[tool]; schema == nil || r.descs[tool] == "" {
			t.Errorf("%s missing schema/description", tool)
		}
	}
}

func TestHandlerViaHostCall(t *testing.T) {
	bound := boundForTest(t)
	capReg := &handlerCapture{handlers: map[string]Handler{}, scanHandlers: map[string]ScanHandler{}}
	registerAll(capReg, newScriptedExecutor())

	create := capReg.scanHandlers["create_vulnerability_report"]
	if create == nil {
		t.Fatal("create_vulnerability_report scan handler not captured")
	}
	out := create(&hostCall{params: map[string]any{}, caller: "tester"}, bound)
	if !strings.Contains(out, "missing required") && !strings.Contains(out, "required") {
		t.Fatalf("empty vulnerability report should be validation failure: %s", out)
	}
}

func TestImplicitScanWorkspaceLifecycle(t *testing.T) {
	st := store.NewStore(t.TempDir(), "k")
	scan, err := st.EnsureScan()
	if err != nil {
		t.Fatal(err)
	}
	if scan.Target != "" || scan.ScanMode != "standard" {
		t.Fatalf("initial scan = %+v", scan)
	}
	for _, bucket := range []string{"notes", "coverage", "artifacts", "attack-path", "signals", "candidates", "verdicts", "degradation", "threat-models", "reports", "egress"} {
		if fi, err := os.Stat(filepath.Join(scan.Dir, bucket)); err != nil || !fi.IsDir() {
			t.Fatalf("bucket %s missing: %v", bucket, err)
		}
	}
	if err := st.SetScanTargetIfEmpty("example.com"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetScanTargetIfEmpty("other.example"); err != nil {
		t.Fatal(err)
	}
	if got := st.ActiveScan().Target; got != "example.com" {
		t.Fatalf("target overwritten: %q", got)
	}
	again, err := st.EnsureScan()
	if err != nil || again.ScanID != scan.ScanID {
		t.Fatalf("EnsureScan reopened workspace: %+v err=%v", again, err)
	}
}

func TestZoroToolDefinitionDeferred(t *testing.T) {
	def := zoroToolDefinition("scan", "Scan", "desc", sdk.Schema{}, true, func(c Call, _ *store.Scan) string { return "ok" })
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
	narrow := append([]string{"codemode"}, ZoroToolNames[:1]...)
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
