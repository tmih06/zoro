package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/tmih06/zoro/internal/executor"
	"github.com/tmih06/zoro/internal/params"
	"os"
	"strings"
	"testing"

	sdk "github.com/MichaelKinsy/PiG/extensions/sdk"
)

// --- scripted Executor adapter (test-only) ------------------------------------

type scriptedRun struct {
	argv []string
	res  executor.RunResult
}

type scriptedFetch struct {
	url string
	res executor.FetchResult
	err error
}

type fakeTerminal struct {
	info   executor.TerminalInfo
	buffer string
}

type scriptedExecutor struct {
	runs      []scriptedRun
	fetches   []scriptedFetch
	runReqs   []executor.RunRequest
	fetchReqs []executor.FetchRequest
	terms     map[string]*fakeTerminal
	termSeq   int
	closed    []string
}

func newScriptedExecutor() *scriptedExecutor {
	return &scriptedExecutor{terms: map[string]*fakeTerminal{}}
}

func (e *scriptedExecutor) Run(ctx context.Context, req executor.RunRequest) executor.RunResult {
	cp := req
	cp.Argv = append([]string{}, req.Argv...)
	e.runReqs = append(e.runReqs, cp)
	for _, r := range e.runs {
		if equalStrings(r.argv, req.Argv) {
			res := r.res
			res.Output = executor.TailCap(res.Output)
			return res
		}
	}
	return executor.RunResult{Code: 1, Output: fmt.Sprintf("scriptedExecutor: unscripted run: %v", req.Argv)}
}

func (e *scriptedExecutor) Fetch(ctx context.Context, req executor.FetchRequest) (executor.FetchResult, error) {
	e.fetchReqs = append(e.fetchReqs, req)
	for _, f := range e.fetches {
		if f.url == req.URL {
			if f.err != nil {
				return executor.FetchResult{}, f.err
			}
			res := f.res
			if res.SizeDownload == 0 {
				res.SizeDownload = int64(len(res.Body))
			}
			if req.MaxBytes > 0 && len(res.Body) > req.MaxBytes {
				res.Body = res.Body[:req.MaxBytes]
			}
			if res.FinalURL == "" {
				res.FinalURL = req.URL
			}
			return res, nil
		}
	}
	return executor.FetchResult{}, fmt.Errorf("scriptedExecutor: unscripted fetch: %s", req.URL)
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

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// --- handler capture ----------------------------------------------------------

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
	s := fn(&hostCall{params: params, caller: "test"})
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("%s non-JSON output: %q (%v)", name, s, err)
	}
	return m
}

// --- verify_* tests -----------------------------------------------------------

func TestVerifySQLiVerdicts(t *testing.T) {
	ex := newScriptedExecutor()
	ex.fetches = []scriptedFetch{
		{url: "https://t/item?id=1", res: executor.FetchResult{Status: 200, Body: "one row"}},
		{url: "https://t/item?id=' OR '1'='1", res: executor.FetchResult{Status: 200, Body: strings.Repeat("many rows of data here ", 5)}},
	}
	c := captureHandlers(func(r registrar) { regVerifyTools(r, ex) })
	m := callTool(t, c, "verify_sqli", map[string]any{"url": "https://t/item?id=1", "param": "id"})
	if m["verdict"] != "confirmed" {
		t.Fatalf("sqli verdict = %v (%v)", m["verdict"], m)
	}
	if len(ex.fetchReqs) != 2 || !ex.fetchReqs[0].FollowRedirects || ex.fetchReqs[0].MaxBytes != 4096 {
		t.Fatalf("fetch reqs = %+v", ex.fetchReqs)
	}
	// Identical pair -> rejected.
	ex2 := newScriptedExecutor()
	ex2.fetches = []scriptedFetch{
		{url: "https://t/item?id=1", res: executor.FetchResult{Status: 200, Body: "same"}},
		{url: "https://t/item?id=' OR '1'='1", res: executor.FetchResult{Status: 200, Body: "same"}},
	}
	c2 := captureHandlers(func(r registrar) { regVerifyTools(r, ex2) })
	m2 := callTool(t, c2, "verify_sqli", map[string]any{"url": "https://t/item?id=1", "param": "id"})
	if m2["verdict"] != "rejected" {
		t.Fatalf("sqli identical verdict = %v", m2["verdict"])
	}
}

func TestVerifySSTIWithFixedMarker(t *testing.T) {
	// Handler generates its own marker; injectParam sets param to
	// marker+"{{7*7}}"+marker — the scripted fetch matches by recorded URL
	// pattern via fetchFunc-free exact match is impossible, so drive the
	// pair through suffixed URLs captured from a first probe run is overkill.
	// Instead exercise the verdict helper + httpPair wiring with a fixed marker.
	ex := newScriptedExecutor()
	base := "https://t/?q=hello"
	probe := "https://t/?q=MARK%7B%7B7%2A7%7D%7DMARK"
	ex.fetches = []scriptedFetch{
		{url: base, res: executor.FetchResult{Status: 200, Body: "hello MARK"}},
		{url: probe, res: executor.FetchResult{Status: 200, Body: "x MARK49MARK y"}},
	}
	b, p, err := httpPair(context.Background(), ex, base, func(u string) string {
		return injectParam(u, "q", "MARK{{7*7}}MARK")
	}, 5)
	if err != nil {
		t.Fatal(err)
	}
	if ex.fetchReqs[1].URL != probe {
		t.Fatalf("probe url = %s, want %s", ex.fetchReqs[1].URL, probe)
	}
	v := SstiVerdict("MARK49MARK", b, p)
	if v.Verdict != "confirmed" {
		t.Fatalf("ssti verdict = %+v", v)
	}
}

func TestVerifyTimingAndTraversal(t *testing.T) {
	ex := newScriptedExecutor()
	ex.fetches = []scriptedFetch{
		{url: "https://t/?id=1", res: executor.FetchResult{Status: 200, Body: "x", TimeMs: 100}},
		{url: "https://t/?id=%27%20OR%20SLEEP%285%29--%20-", res: executor.FetchResult{Status: 200, Body: "x", TimeMs: 5100}},
	}
	c := captureHandlers(func(r registrar) { regVerifyTools(r, ex) })
	m := callTool(t, c, "verify_timing", map[string]any{"url": "https://t/?id=1", "param": "id"})
	if m["verdict"] != "confirmed" {
		t.Fatalf("timing verdict = %v (%v)", m["verdict"], m)
	}

	ex2 := newScriptedExecutor()
	ex2.fetches = []scriptedFetch{
		{url: "https://t/?f=readme", res: executor.FetchResult{Status: 200, Body: "hi"}},
		{url: "https://t/?f=..%2F..%2F..%2F..%2Fetc%2Fpasswd", res: executor.FetchResult{Status: 200, Body: "root:x:0:0:root:/root:/bin/bash"}},
	}
	c2 := captureHandlers(func(r registrar) { regVerifyTools(r, ex2) })
	m2 := callTool(t, c2, "verify_path_traversal", map[string]any{"url": "https://t/?f=readme", "param": "f"})
	if m2["verdict"] != "confirmed" {
		t.Fatalf("traversal verdict = %v (%v)", m2["verdict"], m2)
	}
}

func TestDiffProbeShape(t *testing.T) {
	ex := newScriptedExecutor()
	ex.fetches = []scriptedFetch{
		{url: "https://t/?q=a", res: executor.FetchResult{Status: 200, Body: "short"}},
		{url: "https://t/?q=PAYLOAD", res: executor.FetchResult{Status: 500, Body: "much longer response body"}},
	}
	c := captureHandlers(func(r registrar) { regVerifyTools(r, ex) })
	m := callTool(t, c, "diff_probe", map[string]any{"url": "https://t/?q=a", "param": "q", "payload": "PAYLOAD"})
	diff, _ := m["diff"].(map[string]any)
	if diff["status_changed"] != true || diff["reflected"] != true {
		t.Fatalf("diff = %v (%v)", diff, m)
	}
}

// --- scan / fetch / python ----------------------------------------------------

func TestScanNmapArgvAndParsing(t *testing.T) {
	xml := `<?xml version="1.0"?><nmaprun><host><ports>` +
		`<port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.24"/></port>` +
		`<port protocol="tcp" portid="22"><state state="closed"/><service name="ssh"/></port>` +
		`</ports></host></nmaprun>`
	ex := newScriptedExecutor()
	ex.runs = []scriptedRun{
		{argv: []string{"nmap", "-sV", "-sC", "-oX", "-", "--top-ports", "1000", "example.com"},
			res: executor.RunResult{Code: 0, Output: xml}},
	}
	c := captureHandlers(func(r registrar) { regScan(r, ex) })
	m := callTool(t, c, "scan", map[string]any{"mode": "nmap", "target": "example.com"})
	if m["port_count"] != float64(1) {
		t.Fatalf("scan = %v", m)
	}
	ports := m["ports"].([]any)
	row := ports[0].(map[string]any)
	if row["port"] != float64(443) || row["service"] != "https" || row["version"] != "nginx 1.24" {
		t.Fatalf("port row = %v", row)
	}
}

func TestScanNucleiParsing(t *testing.T) {
	out := "{\"templateID\":\"cve-1\",\"info\":{\"severity\":\"high\",\"name\":\"Test\"},\"host\":\"https://t\",\"matched-at\":\"https://t/x\"}\nnot json\n" +
		"{\"template-ID\":\"t2\",\"info\":{\"severity\":\"low\"},\"host\":\"https://t2\"}\n"
	ex := newScriptedExecutor()
	ex.runs = []scriptedRun{
		{argv: []string{"nuclei", "-u", "https://t", "-jsonl", "-silent"}, res: executor.RunResult{Code: 0, Output: out}},
	}
	c := captureHandlers(func(r registrar) { regScan(r, ex) })
	m := callTool(t, c, "scan", map[string]any{"mode": "nuclei", "target": "https://t"})
	if m["finding_count"] != float64(2) {
		t.Fatalf("nuclei findings = %v (%v)", m["finding_count"], m)
	}
}

func TestFetchURLPolicy(t *testing.T) {
	ex := newScriptedExecutor()
	ex.fetches = []scriptedFetch{
		{url: "https://example.com/redir", res: executor.FetchResult{Status: 302, FinalURL: "https://example.com/redir"}},
	}
	c := captureHandlers(func(r registrar) { regFetchURL(r, ex) })
	m := callTool(t, c, "fetch_url", map[string]any{"url": "https://example.com/redir"})
	if m["success"] != false {
		t.Fatalf("redirect should refuse: %v", m)
	}
	if len(ex.fetchReqs) != 1 || ex.fetchReqs[0].FollowRedirects {
		t.Fatalf("fetch reqs = %+v", ex.fetchReqs)
	}
	if len(ex.fetchReqs[0].Headers) != 2 {
		t.Fatalf("headers = %v", ex.fetchReqs[0].Headers)
	}
	// SSRF blocked before fetch.
	m2 := callTool(t, c, "fetch_url", map[string]any{"url": "http://169.254.169.254/"})
	if m2["success"] != false || len(ex.fetchReqs) != 1 {
		t.Fatalf("metadata fetch = %v (reqs %d)", m2, len(ex.fetchReqs))
	}
}

func TestPythonRunWithScriptedExecutor(t *testing.T) {
	// The python handler itself binds a scan via the host context; exercise
	// its execution core (Run + executor.BoundOutput) through the seam instead.
	ex := newScriptedExecutor()
	ex.runs = []scriptedRun{
		{argv: []string{"python3", "-c", "print(1+1)"}, res: executor.RunResult{Code: 0, Output: "2\n"}},
	}
	res := ex.Run(context.Background(), executor.RunRequest{Argv: []string{"python3", "-c", "print(1+1)"}, TimeoutS: 60})
	text, saved := executor.BoundOutput(res.Output, res.TimedOut, 60, binarySaverForScan(nil))
	if res.Code != 0 || text != "2\n" || saved != "" {
		t.Fatalf("run = %+v text=%q saved=%q", res, text, saved)
	}
}

// --- terminal lifecycle ---------------------------------------------------------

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
	// 9th spawn hits the limit.
	for i := 0; i < 7; i++ {
		ex.SpawnTerminal("ownerA", "bash")
	}
	if _, err := ex.SpawnTerminal("ownerA", "bash"); !errors.Is(err, executor.ErrTerminalLimit) {
		t.Fatalf("9th spawn err = %v, want executor.ErrTerminalLimit", err)
	}
	// Owner isolation on close.
	ex.SpawnTerminal("ownerB", "bash")
	ex.CloseTerminals("ownerA")
	if len(ex.ListTerminals("ownerA")) != 0 || len(ex.ListTerminals("ownerB")) != 1 {
		t.Fatal("close isolation broken")
	}
	// Missing session.
	r := terminalAction(ex, "ownerA", "read", "term-999", "", "")
	if r["success"] != false {
		t.Fatalf("missing read = %v", r)
	}
}

// --- executor.BoundOutput pure -----------------------------------------------------------

func TestBoundOutputPure(t *testing.T) {
	text, saved := executor.BoundOutput("hello", false, 60, nil)
	if text != "hello" || saved != "" {
		t.Fatalf("text = %q saved=%q", text, saved)
	}
	text, _ = executor.BoundOutput("partial", true, 30, nil)
	if !strings.Contains(text, "[command timed out after 30s") {
		t.Fatalf("timeout suffix = %q", text)
	}
	var savedBytes []byte
	saver := func(raw []byte) string {
		savedBytes = raw
		return "/tmp/x.bin"
	}
	bin := "a\x00b"
	text, saved = executor.BoundOutput(bin, false, 60, saver)
	if saved != "/tmp/x.bin" || string(savedBytes) != bin || !strings.Contains(text, "BINARY OUTPUT") {
		t.Fatalf("binary = %q saved=%q bytes=%q", text, saved, savedBytes)
	}
	// nil saver: no save, still preview.
	text, saved = executor.BoundOutput(bin, false, 60, nil)
	if saved != "" || !strings.Contains(text, "BINARY OUTPUT") {
		t.Fatalf("binary nil saver = %q %q", text, saved)
	}
}

func TestSstiVerdict(t *testing.T) {
	base := httpResponse{Status: 200, Body: "hello"}
	probe := httpResponse{Status: 200, Body: "xxMARK49MARKyy"}
	v := SstiVerdict("MARK49MARK", base, probe)
	if v.Verdict != "confirmed" {
		t.Fatalf("ssti confirmed expected: %+v", v)
	}
	v = SstiVerdict("MARK49MARK", probe, probe)
	if v.Verdict != "rejected" {
		t.Fatal("baseline containing witness must reject")
	}
}

func TestBoundOutputWithEvidenceSaver(t *testing.T) {
	text, saved := executor.BoundOutput("a\x00b", false, 60, binarySaverForScan(nil))
	if saved != "" || !strings.Contains(text, "BINARY OUTPUT") {
		t.Fatalf("disabled saver: %q %q", text, saved)
	}
	bound := boundForTest(t)
	text, saved = executor.BoundOutput("x\x00y", false, 60, binarySaverForScan(bound))
	if saved == "" {
		t.Fatalf("enabled saver: text=%q saved empty", text)
	}
	if _, err := os.Stat(saved); err != nil {
		t.Fatalf("saved file: %v", err)
	}
	if !strings.Contains(text, ", saved to "+saved) {
		t.Fatalf("preview missing saved path: %q", text)
	}
}
