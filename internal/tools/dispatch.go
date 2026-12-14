package tools

// Tool dispatch module — the one seam between tool handlers and the host.
// Handlers receive a Call (bound scan, caller identity, typed params, result
// builders) instead of the raw host context + param map, so they are
// named functions testable without a host. Registration centralizes deferred
// exposure and the zoro namespace so tool metadata is never directly declared.

import (
	sdk "github.com/MichaelKinsy/PiG/extensions/sdk"
	"github.com/tmih06/zoro/internal/params"
	"github.com/tmih06/zoro/internal/session"
	"github.com/tmih06/zoro/internal/store"
)

// Params is the typed view of one tool call's arguments.
type Params interface {
	Str(key string) string
	StrOrNil(key string) *string
	StrList(key string) []string
	Num(key string, def float64) float64
	Bool(key string) bool
	Has(key string) bool
	Raw(key string) any
}

// Call is the bound context handed to every tool handler.
type Call interface {
	Params
	All() map[string]any
	Caller() string
	SessionFile() string
	RootStore() *store.Store
	ScanStore() *store.Scan // nil when no scan is bound (gated handlers never see nil)
	Child() bool
	JSON(v any) string
	OK(fields map[string]any) string
	Fail(msg string) string
}

// Handler is a non-gated tool (no scan required).
type Handler func(c Call) string

// ScanHandler is a scan-gated tool; st is guaranteed bound.
type ScanHandler func(c Call, st *store.Scan) string

// registrar is the registration seam (host adapter in prod, fake in tests).
type registrar interface {
	Tool(name, label, desc string, schema sdk.Schema, h Handler)
	ScanTool(name, label, desc string, schema sdk.Schema, h ScanHandler)
}

// extRegistrar adapts the registrar interface to the injected host extension.
type extRegistrar struct{ e *sdk.Extension }

var zoroNamespace = &sdk.ToolNamespace{
	Name: "zoro", Aliases: sdk.NewToolNamespaceAliases("pentest"),
	Description: "Deferred pentest scan-state, verification, reporting, and execution tools.",
}

// hideMassActivatedZoro counters v0.3.3 role-child extension auto-activation.
// Hidden declarations stay active and callable through codemode, while a child
// that received every zoro tool does not pay for dozens of direct schemas. A
// deliberate narrow tool_search loadout in the root remains direct. If codemode
// itself is not declared, leave zoro tools visible instead of unreachable.
func hideMassActivatedZoro(loadout sdk.ToolLoadout) *sdk.ToolLoadoutChanges {
	codemodeDeclared := false
	for _, tool := range loadout.Declared {
		codemodeDeclared = codemodeDeclared || tool.Name == "codemode"
	}
	if !codemodeDeclared {
		return nil
	}
	var hidden []string
	for _, tool := range loadout.Declared {
		if ns := loadout.GetNamespace(tool.Name); ns != nil && ns.Name == zoroNamespace.Name {
			hidden = append(hidden, tool.Name)
		}
	}
	if len(hidden) <= len(ZoroToolNames)/2 {
		return nil
	}
	return &sdk.ToolLoadoutChanges{HiddenDeclarations: hidden}
}

func zoroToolDefinition(name, label, desc string, schema sdk.Schema, needsScan bool, run func(c Call, st *store.Scan) string) sdk.ToolDefinition {
	return sdk.ToolDefinition{
		Name: name, Label: label, Description: desc, Parameters: schema,
		Exposure: sdk.ToolExposureDeferred, Namespace: zoroNamespace, PrepareLoadout: hideMassActivatedZoro,
		Execute: func(ctx sdk.Context, params map[string]any) (any, error) {
			c := bindCall(ctx, params)
			if needsScan && c.scan == nil {
				return c.Fail("No active scan is bound to this session."), nil
			}
			return run(c, c.scan), nil
		},
	}
}

func (r extRegistrar) register(name, label, desc string, schema sdk.Schema, needsScan bool, run func(c Call, st *store.Scan) string) {
	r.e.RegisterTool(zoroToolDefinition(name, label, desc, schema, needsScan, run))
}

func (r extRegistrar) Tool(name, label, desc string, schema sdk.Schema, h Handler) {
	r.register(name, label, desc, schema, false, func(c Call, _ *store.Scan) string { return h(c) })
}

func (r extRegistrar) ScanTool(name, label, desc string, schema sdk.Schema, h ScanHandler) {
	r.register(name, label, desc, schema, true, func(c Call, st *store.Scan) string { return h(c, st) })
}

// hostCall is the production Call (and the test double: tests construct it
// directly with a temp scan).
type hostCall struct {
	params      map[string]any
	caller      string
	sessionFile string
	root        *store.Store
	scan        *store.Scan
	child       bool
}

func bindCall(ctx sdk.Context, params map[string]any) *hostCall {
	b := session.BindScope(ctx)
	var bound *store.Scan
	if sc, err := b.Scope.Store.BoundScan(); err == nil {
		bound = sc
	}
	return &hostCall{
		params:      params,
		caller:      session.CallerAgentForScope(b.Scope.Child, b.SessionFile, b.SessionID),
		sessionFile: b.SessionFile,
		root:        b.Scope.Store,
		scan:        bound,
		child:       b.Scope.Child,
	}
}

func (c *hostCall) Str(key string) string       { return params.Str(c.params, key) }
func (c *hostCall) StrOrNil(key string) *string { return params.StrOrNil(c.params, key) }
func (c *hostCall) StrList(key string) []string { return params.StrList(c.params, key) }
func (c *hostCall) Num(key string, def float64) float64 {
	return params.Num(c.params, key, def)
}
func (c *hostCall) Bool(key string) bool {
	b, _ := c.params[key].(bool)
	return b
}
func (c *hostCall) Has(key string) bool {
	_, ok := c.params[key]
	return ok
}
func (c *hostCall) Raw(key string) any      { return c.params[key] }
func (c *hostCall) All() map[string]any     { return c.params }
func (c *hostCall) Caller() string          { return c.caller }
func (c *hostCall) SessionFile() string     { return c.sessionFile }
func (c *hostCall) RootStore() *store.Store { return c.root }
func (c *hostCall) ScanStore() *store.Scan  { return c.scan }
func (c *hostCall) Child() bool             { return c.child }
func (c *hostCall) JSON(v any) string       { return jstr(v) }
func (c *hostCall) Fail(msg string) string  { return errJSON(msg) }

func (c *hostCall) OK(fields map[string]any) string {
	m := make(map[string]any, len(fields)+1)
	for k, v := range fields {
		m[k] = v
	}
	m["success"] = true
	return jstr(m)
}
