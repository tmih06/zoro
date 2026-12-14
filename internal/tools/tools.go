package tools

// Runtime/security tools. Shared scan state is plain JSON under the scan
// directory, so ordinary state CRUD is deliberately left to ompig-slim's
// native read/write/edit tools. Every zoro tool is deferred: callable through
// codemode/tool_search, but never declared upfront to the model.

import (
	"encoding/json"
	"fmt"

	sdk "github.com/MichaelKinsy/PiG/extensions/sdk"
	"github.com/tmih06/zoro/internal/executor"
)

// --- param helpers ----------------------------------------------------------

// jstr renders a tool result exactly like the TS json() helper: pretty JSON text.
func jstr(v any) string {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Sprintf("{\"success\":false,\"error\":%q}", err.Error())
	}
	return string(data)
}

func errJSON(msg string) string {
	return jstr(map[string]any{"success": false, "error": msg})
}

// --- schema builders --------------------------------------------------------

func objSchema(props map[string]any, required ...string) sdk.Schema {
	s := sdk.Schema{"type": "object", "properties": props}
	if len(required) > 0 {
		req := make([]any, len(required))
		for i, r := range required {
			req[i] = r
		}
		s["required"] = req
	}
	return s
}

func sProp(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }

func enumProp(desc string, vals ...string) map[string]any {
	items := make([]any, len(vals))
	for i, v := range vals {
		items[i] = v
	}
	return map[string]any{"type": "string", "description": desc, "enum": items}
}

func strArrProp(desc string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
}

func numProp(desc string) map[string]any {
	return map[string]any{"type": "number", "description": desc}
}

func boolProp(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

// Register wires the deferred runtime/security tool set into the extension.
func Register(e *sdk.Extension, ex executor.Executor) {
	registerAll(extRegistrar{e: e}, ex)
}

// registerAll wires every tool through the registrar seam. The order is the
// stable manifest order asserted by validation and smoke.
func registerAll(r registrar, ex executor.Executor) {
	regStartScan(r)
	regScan(r, ex)
	regReportTools(r)
	regFinishScan(r, ex)
	regTerminal(r, ex)
	regFetchURL(r, ex)
	regVerifyTools(r, ex)
	regEgress(r)
	regTOTP(r)
}

// ZoroToolNames lists every tool this extension registers, in registration order.
var ZoroToolNames = []string{
	"start_scan",
	"scan",
	"create_vulnerability_report",
	"create_dependency_report",
	"finish_scan",
	"terminal",
	"fetch_url",
	"verify_sqli",
	"verify_ssti",
	"verify_path_traversal",
	"verify_timing",
	"diff_probe",
	"register_egress",
	"totp",
}
