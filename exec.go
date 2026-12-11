package zoro

// Command execution inside the zoro container: bounded runs, curl fetch,
// and persistent terminals. There is no docker hop — the harness and the
// pentest tools already share this container, so commands run directly
// with timeouts, process-group cleanup, and output bounding.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

const maxOutputBytes = 200 * 1024

// Executor is the execution seam: bounded runs, HTTP fetch, and persistent
// terminals behind one small interface. Two adapters satisfy it — the real
// (process/curl) adapter used in production and a scripted adapter in tests.
type Executor interface {
	Run(ctx context.Context, req RunRequest) RunResult
	Fetch(ctx context.Context, req FetchRequest) (FetchResult, error)
	SpawnTerminal(owner, command string) (TerminalInfo, error)
	SendTerminal(owner, id, input string) error
	ReadTerminal(owner, id string) (string, error)
	KillTerminal(owner, id string) error
	ListTerminals(owner string) []TerminalInfo
	CloseTerminals(owner string)
}

// RunRequest is one bounded command execution request.
type RunRequest struct {
	Argv     []string
	TimeoutS int    // <=0 => 300
	Cwd      string // "" => inherit
	Env      []string
}

// FetchRequest is one HTTP fetch request. The real adapter derives a
// TimeoutS+10s deadline; MaxBytes caps the returned body (SizeDownload
// stays the full reported figure).
type FetchRequest struct {
	URL             string
	TimeoutS        int
	MaxBytes        int
	FollowRedirects bool
	Headers         []string
}

// TerminalInfo is a snapshot of one terminal session.
type TerminalInfo struct {
	ID         string
	CreatedAt  string
	LastUsed   string
	BufferSize int
}

var (
	ErrTerminalNotFound = errors.New("terminal not found")
	ErrTerminalLimit    = errors.New("terminal limit reached")
)

// BinarySaver persists binary output and returns its saved path ("" = not saved).
type BinarySaver func(raw []byte) string

// tailCapString keeps the last maxOutputBytes of s (shared by adapters).
func tailCapString(s string) string {
	if len(s) > maxOutputBytes {
		return s[len(s)-maxOutputBytes:]
	}
	return s
}

// RunResult is one bounded command execution.
type RunResult struct {
	Code     int
	Output   string
	TimedOut bool
}

// Run executes argv directly (we are inside the container), killing the
// whole process group on timeout/cancel and tail-capping output.
func (realExecutor) Run(ctx context.Context, req RunRequest) RunResult {
	argv := req.Argv
	timeoutS := req.TimeoutS
	cwd := req.Cwd
	env := req.Env
	if len(argv) == 0 {
		return RunResult{Code: 1, Output: "empty argv"}
	}
	if timeoutS <= 0 {
		timeoutS = 300
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutS)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, argv[0], argv[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if cwd != "" {
		cmd.Dir = cwd
	}
	if env != nil {
		cmd.Env = append(os.Environ(), env...)
	}
	var buf bytes.Buffer
	var mu sync.Mutex
	write := func(p []byte) {
		mu.Lock()
		buf.Write(p)
		if buf.Len() > maxOutputBytes {
			b := buf.Bytes()
			buf.Reset()
			buf.Write(b[len(b)-maxOutputBytes:])
		}
		mu.Unlock()
	}
	cmd.Stdout = writerFunc(write)
	cmd.Stderr = writerFunc(write)
	err := cmd.Start()
	if err != nil {
		return RunResult{Code: 1, Output: err.Error()}
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var waitErr error
	select {
	case waitErr = <-done:
	case <-runCtx.Done():
		killGroup(cmd.Process)
		waitErr = <-done
	}
	mu.Lock()
	out := buf.String()
	mu.Unlock()
	code := 0
	if waitErr != nil {
		if ee, ok := waitErr.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			code = 1
		}
	}
	timedOut := runCtx.Err() == context.DeadlineExceeded
	return RunResult{Code: code, Output: out, TimedOut: timedOut}
}

type writerFunc func([]byte)

func (f writerFunc) Write(p []byte) (int, error) { f(p); return len(p), nil }

func killGroup(p *os.Process) {
	if p == nil {
		return
	}
	pgid, err := syscall.Getpgid(p.Pid)
	if err == nil {
		_ = syscall.Kill(-pgid, syscall.SIGTERM)
		time.AfterFunc(2*time.Second, func() { _ = syscall.Kill(-pgid, syscall.SIGKILL) })
		return
	}
	_ = p.Signal(syscall.SIGTERM)
}

// --- output bounding (boundOutput port, text path + binary preview) ---------

func isBinaryText(s string) bool {
	for _, r := range s {
		if r == 0 {
			return true
		}
	}
	return false
}

// BoundOutput applies the timeout suffix and binary preview rules.
// save may be nil (no raw-output saving then); it persists binary output.
func BoundOutput(raw string, timedOut bool, timeoutS int, save BinarySaver) (string, string) {
	suffix := ""
	if timedOut {
		suffix = fmt.Sprintf("\n\n[command timed out after %ds — partial output shown]", timeoutS)
	}
	if isBinaryText(raw) {
		savedTo := ""
		if save != nil {
			savedTo = save([]byte(raw))
		}
		preview := raw
		if len(preview) > 2048 {
			preview = preview[:2048]
		}
		text := fmt.Sprintf("[BINARY OUTPUT — %d bytes%s]\n%s%s", len(raw),
			ternary(savedTo != "", ", saved to "+savedTo, ""), hex.Dump([]byte(preview)), suffix)
		return text, savedTo
	}
	return sanitizeOutput(raw) + suffix, ""
}

func ternary(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

func strconv36(n int64) string {
	const digits = "0123456789abcdefghijklmnopqrstuvwxyz"
	if n == 0 {
		return "0"
	}
	var out []byte
	for n > 0 {
		out = append([]byte{digits[n%36]}, out...)
		n /= 36
	}
	return string(out)
}

// sanitizeOutput strips ANSI escapes (TS sanitizeOutput keeps framing simple).
func sanitizeOutput(s string) string {
	return stripANSI(s)
}

func stripANSI(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && !(s[j] >= '@' && s[j] <= '~') {
				j++
			}
			i = j + 1
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// --- curl fetch (sandboxFetch port, direct exec) ----------------------------

type FetchResult struct {
	Status       int
	FinalURL     string
	ContentType  string
	SizeDownload int64
	TimeMs       int64
	Body         string
}

type curlMeta struct {
	ResponseCode int     `json:"response_code"`
	HTTPCode     int     `json:"http_code"`
	URL          string  `json:"url_effective"`
	ContentType  string  `json:"content_type"`
	SizeDownload float64 `json:"size_download"`
	TimeTotal    float64 `json:"time_total"`
}

// Fetch fetches req.URL with curl. Redirects are followed only when
// req.FollowRedirects is true (verify_* pairs follow).
func (realExecutor) Fetch(ctx context.Context, req FetchRequest) (FetchResult, error) {
	url := req.URL
	timeoutS := req.TimeoutS
	maxBytes := req.MaxBytes
	followRedirects := req.FollowRedirects
	headers := req.Headers
	tmp, err := os.CreateTemp("", "zoro-fetch-*")
	if err != nil {
		return FetchResult{}, err
	}
	defer os.Remove(tmp.Name())
	tmp.Close()
	args := []string{"curl", "-sS"}
	if followRedirects {
		args = append(args, "-L", "--max-redirs", "5")
	}
	args = append(args, "--max-time", fmt.Sprintf("%d", timeoutS), "-o", tmp.Name(), "-w", "%{json}")
	for _, h := range headers {
		args = append(args, "-H", h)
	}
	args = append(args, url)
	var stdout, stderr bytes.Buffer
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutS+10)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, args[0], args[1:]...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return FetchResult{}, fmt.Errorf("%s", msg)
	}
	var meta curlMeta
	_ = json.Unmarshal(stdout.Bytes(), &meta)
	status := meta.ResponseCode
	if status == 0 {
		status = meta.HTTPCode
	}
	bodyFile, err := os.Open(tmp.Name())
	var bodyBytes []byte
	if err == nil {
		bodyBytes, _ = io.ReadAll(io.LimitReader(bodyFile, int64(maxBytes)))
		bodyFile.Close()
	}
	final := meta.URL
	if final == "" {
		final = url
	}
	return FetchResult{
		Status: status, FinalURL: final, ContentType: meta.ContentType,
		SizeDownload: int64(meta.SizeDownload), TimeMs: int64(meta.TimeTotal * 1000),
		Body: string(bodyBytes),
	}, nil
}

// --- persistent terminals ---------------------------------------------------

type termSession struct {
	id        string
	cmd       *exec.Cmd
	stdin     io.WriteCloser
	mu        sync.Mutex
	buffer    string
	createdAt string
	lastUsed  string
	owner     string // state root (per-session store path)
}

func (t *termSession) appendOut(s string) {
	t.mu.Lock()
	t.buffer += s
	if len(t.buffer) > 64*1024 {
		t.buffer = t.buffer[len(t.buffer)-64*1024:]
	}
	t.mu.Unlock()
}

func (t *termSession) info() TerminalInfo {
	t.mu.Lock()
	defer t.mu.Unlock()
	return TerminalInfo{ID: t.id, CreatedAt: t.createdAt, LastUsed: t.lastUsed, BufferSize: len(t.buffer)}
}

// terminalPool owns every live terminal session for one adapter instance.
type terminalPool struct {
	mu      sync.Mutex
	m       map[string]*termSession
	counter int
}

func newTerminalPool() *terminalPool {
	return &terminalPool{m: map[string]*termSession{}}
}

func (p *terminalPool) spawn(owner, command string) (*termSession, error) {
	p.mu.Lock()
	p.counter++
	id := fmt.Sprintf("term-%d", p.counter)
	count := 0
	for _, s := range p.m {
		if s.owner == owner {
			count++
		}
	}
	p.mu.Unlock()
	if count >= 8 {
		return nil, ErrTerminalLimit
	}
	cmd := exec.Command("bash", "-lc", command)
	cmd.Env = append(os.Environ(), "TERM=dumb")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	pipeR, pipeW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	cmd.Stdout = pipeW
	cmd.Stderr = pipeW
	sess := &termSession{id: id, cmd: cmd, stdin: stdin, owner: owner,
		createdAt: isoNow(), lastUsed: isoNow()}
	if err := cmd.Start(); err != nil {
		pipeR.Close()
		pipeW.Close()
		return nil, err
	}
	pipeW.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := pipeR.Read(buf)
			if n > 0 {
				sess.appendOut(string(buf[:n]))
			}
			if err != nil {
				break
			}
		}
		sess.appendOut("\n[session exited]")
		p.mu.Lock()
		delete(p.m, owner+"|"+id)
		p.mu.Unlock()
	}()
	p.mu.Lock()
	p.m[owner+"|"+id] = sess
	p.mu.Unlock()
	return sess, nil
}

func (p *terminalPool) get(owner, id string) *termSession {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.m[owner+"|"+id]
}

func (p *terminalPool) list(owner string) []*termSession {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []*termSession
	for _, s := range p.m {
		if s.owner == owner {
			out = append(out, s)
		}
	}
	return out
}

func (p *terminalPool) closeAll(owner string) {
	for _, s := range p.list(owner) {
		_ = s.stdin.Close()
		if s.cmd.Process != nil {
			_ = s.cmd.Process.Signal(syscall.SIGTERM)
		}
		p.mu.Lock()
		delete(p.m, owner+"|"+s.id)
		p.mu.Unlock()
	}
}

// realExecutor is the production Executor: real processes and curl.
type realExecutor struct {
	pool *terminalPool
}

// defaultExecutor is the process-wide real adapter (shared terminal pool).
var defaultExecutor = realExecutor{pool: newTerminalPool()}

func (e realExecutor) SpawnTerminal(owner, command string) (TerminalInfo, error) {
	sess, err := e.pool.spawn(owner, command)
	if err != nil {
		return TerminalInfo{}, err
	}
	return sess.info(), nil
}

func (e realExecutor) SendTerminal(owner, id, input string) error {
	sess := e.pool.get(owner, id)
	if sess == nil {
		return ErrTerminalNotFound
	}
	if _, err := fmt.Fprintln(sess.stdin, input); err != nil {
		return err
	}
	sess.mu.Lock()
	sess.lastUsed = isoNow()
	sess.mu.Unlock()
	return nil
}

func (e realExecutor) ReadTerminal(owner, id string) (string, error) {
	sess := e.pool.get(owner, id)
	if sess == nil {
		return "", ErrTerminalNotFound
	}
	sess.mu.Lock()
	out := sess.buffer
	sess.buffer = ""
	sess.lastUsed = isoNow()
	sess.mu.Unlock()
	return out, nil
}

func (e realExecutor) KillTerminal(owner, id string) error {
	sess := e.pool.get(owner, id)
	if sess == nil {
		return ErrTerminalNotFound
	}
	_ = sess.stdin.Close()
	if sess.cmd.Process != nil {
		_ = sess.cmd.Process.Signal(os.Interrupt)
	}
	e.pool.mu.Lock()
	delete(e.pool.m, owner+"|"+id)
	e.pool.mu.Unlock()
	return nil
}

func (e realExecutor) ListTerminals(owner string) []TerminalInfo {
	var out []TerminalInfo
	for _, s := range e.pool.list(owner) {
		out = append(out, s.info())
	}
	return out
}

func (e realExecutor) CloseTerminals(owner string) {
	e.pool.closeAll(owner)
}
