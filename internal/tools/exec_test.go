package tools

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	sdk "github.com/MichaelKinsy/PiG/extensions/sdk"
	"github.com/tmih06/zoro/internal/executor"
	"github.com/tmih06/zoro/internal/params"
	"github.com/tmih06/zoro/internal/store"
)

type fakeTerminal struct {
	info   executor.TerminalInfo
	buffer string
}

type scriptedExecutor struct {
	terms   map[string]*fakeTerminal
	termSeq int
	closed  []string
}

func newScriptedExecutor() *scriptedExecutor {
	return &scriptedExecutor{terms: map[string]*fakeTerminal{}}
}

func (e *scriptedExecutor) SpawnTerminal(owner, command string) (executor.TerminalInfo, error) {
	count := 0
	for key := range e.terms {
		if strings.HasPrefix(key, owner+"|") {
			count++
		}
	}
	if count >= 8 {
		return executor.TerminalInfo{}, executor.ErrTerminalLimit
	}
	e.termSeq++
	ft := &fakeTerminal{info: executor.TerminalInfo{ID: fmt.Sprintf("term-%d", e.termSeq), CreatedAt: params.IsoNow(), LastUsed: params.IsoNow()}}
	_ = command
	e.terms[owner+"|"+ft.info.ID] = ft
	return ft.info, nil
}

func (e *scriptedExecutor) SendTerminal(owner, id, input string) error {
	ft := e.terms[owner+"|"+id]
	if ft == nil {
		return executor.ErrTerminalNotFound
	}
	ft.buffer += input + "\n"
	ft.info.LastUsed = params.IsoNow()
	return nil
}

func (e *scriptedExecutor) ReadTerminal(owner, id string) (string, error) {
	ft := e.terms[owner+"|"+id]
	if ft == nil {
		return "", executor.ErrTerminalNotFound
	}
	out := ft.buffer
	ft.buffer = ""
	ft.info.LastUsed = params.IsoNow()
	return out, nil
}

func (e *scriptedExecutor) KillTerminal(owner, id string) error {
	if e.terms[owner+"|"+id] == nil {
		return executor.ErrTerminalNotFound
	}
	delete(e.terms, owner+"|"+id)
	return nil
}

func (e *scriptedExecutor) ListTerminals(owner string) []executor.TerminalInfo {
	var out []executor.TerminalInfo
	for key, ft := range e.terms {
		if strings.HasPrefix(key, owner+"|") {
			info := ft.info
			info.BufferSize = len(ft.buffer)
			out = append(out, info)
		}
	}
	return out
}

func (e *scriptedExecutor) CloseTerminals(owner string) {
	e.closed = append(e.closed, owner)
	for key := range e.terms {
		if strings.HasPrefix(key, owner+"|") {
			delete(e.terms, key)
		}
	}
}

type handlerCapture struct {
	handlers     map[string]Handler
	scanHandlers map[string]ScanHandler
}

func (c *handlerCapture) Tool(name, label, desc string, schema sdk.Schema, h Handler) {
	c.handlers[name] = h
}

func (c *handlerCapture) ScanTool(name, label, desc string, schema sdk.Schema, h ScanHandler) {
	c.scanHandlers[name] = h
}

func captureHandlers(regFn func(reg registrar)) *handlerCapture {
	c := &handlerCapture{handlers: map[string]Handler{}, scanHandlers: map[string]ScanHandler{}}
	regFn(c)
	return c
}

func callTool(t *testing.T, c *handlerCapture, name string, params map[string]any) map[string]any {
	t.Helper()
	fn := c.handlers[name]
	if fn == nil {
		t.Fatalf("tool %s not registered", name)
	}
	s := fn(&hostCall{params: params, caller: "test", root: store.NewStore(t.TempDir(), "k")})
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("%s non-JSON output: %q (%v)", name, s, err)
	}
	return m
}

func TestScriptedTerminalsLifecycle(t *testing.T) {
	ex := newScriptedExecutor()
	a := terminalAction(ex, "ownerA", "spawn", "", "", "bash")
	if a["success"] != true {
		t.Fatalf("spawn = %v", a)
	}
	id := a["session_id"].(string)
	if err := ex.SendTerminal("ownerA", id, "hello"); err != nil {
		t.Fatal(err)
	}
	out, err := ex.ReadTerminal("ownerA", id)
	if err != nil || !strings.Contains(out, "hello") {
		t.Fatalf("read = %q err=%v", out, err)
	}
	out, _ = ex.ReadTerminal("ownerA", id)
	if out != "" {
		t.Fatalf("drain expected empty, got %q", out)
	}
	for i := 0; i < 7; i++ {
		_, _ = ex.SpawnTerminal("ownerA", "bash")
	}
	if _, err := ex.SpawnTerminal("ownerA", "bash"); !errors.Is(err, executor.ErrTerminalLimit) {
		t.Fatalf("9th spawn err = %v, want executor.ErrTerminalLimit", err)
	}
	_, _ = ex.SpawnTerminal("ownerB", "bash")
	ex.CloseTerminals("ownerA")
	if len(ex.ListTerminals("ownerA")) != 0 || len(ex.ListTerminals("ownerB")) != 1 {
		t.Fatal("close isolation broken")
	}
	r := terminalAction(ex, "ownerA", "read", "term-999", "", "")
	if r["success"] != false {
		t.Fatalf("missing read = %v", r)
	}
}
