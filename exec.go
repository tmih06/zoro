package zoro

// Command execution inside the zoro container — Go port of the execution
// half of omp-strix src/bash-tool.ts (runSandboxed/spawnSandboxed/
// boundOutput). There is no docker hop any more: the harness and the
// pentest tools already share this container, so commands run directly
// with the same timeouts, process-group cleanup, and output bounding.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const maxOutputBytes = 200 * 1024

// RunResult is one bounded command execution.
type RunResult struct {
	Code     int
	Output   string
	TimedOut bool
}

// runLocal executes argv directly (we are inside the container), killing the
// whole process group on timeout/cancel and tail-capping output.
func runLocal(ctx context.Context, argv []string, timeoutS int, cwd string, env []string) RunResult {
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
// store may be nil (no raw-output saving then).
func BoundOutput(store *Store, raw string, timedOut bool, timeoutS int) (string, string) {
	suffix := ""
	if timedOut {
		suffix = fmt.Sprintf("\n\n[command timed out after %ds — partial output shown]", timeoutS)
	}
	if isBinaryText(raw) {
		savedTo := ""
		if store != nil && store.scanPath != "" {
			dir := filepath.Join(store.scanPath, "raw-output")
			if err := os.MkdirAll(dir, 0o700); err == nil {
				name := fmt.Sprintf("cmd-%s.bin", strconv36(time.Now().UnixMilli()))
				if err := os.WriteFile(filepath.Join(dir, name), []byte(raw), 0o600); err == nil {
					savedTo = filepath.Join(dir, name)
				}
			}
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

// FetchHTTP fetches url with curl. Redirects are followed only when
// followRedirects is true (verify_* pairs follow like the TS default).
func FetchHTTP(ctx context.Context, url string, timeoutS int, maxBytes int, followRedirects bool, headers []string) (FetchResult, error) {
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

var terminals = struct {
	sync.Mutex
	m       map[string]*termSession
	counter int
}{m: map[string]*termSession{}}

func (t *termSession) appendOut(s string) {
	t.mu.Lock()
	t.buffer += s
	if len(t.buffer) > 64*1024 {
		t.buffer = t.buffer[len(t.buffer)-64*1024:]
	}
	t.mu.Unlock()
}

func spawnTerminal(owner, command string) (*termSession, error) {
	terminals.Lock()
	terminals.counter++
	id := fmt.Sprintf("term-%d", terminals.counter)
	terminals.Unlock()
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
		terminals.Lock()
		delete(terminals.m, owner+"|"+id)
		terminals.Unlock()
	}()
	terminals.Lock()
	terminals.m[owner+"|"+id] = sess
	terminals.Unlock()
	return sess, nil
}

func listTerminals(owner string) []*termSession {
	terminals.Lock()
	defer terminals.Unlock()
	var out []*termSession
	for _, s := range terminals.m {
		if s.owner == owner {
			out = append(out, s)
		}
	}
	return out
}

func getTerminal(owner, id string) *termSession {
	terminals.Lock()
	defer terminals.Unlock()
	return terminals.m[owner+"|"+id]
}

// CloseTerminals terminates every terminal owned by owner (state root).
func CloseTerminals(owner string) {
	for _, s := range listTerminals(owner) {
		_ = s.stdin.Close()
		if s.cmd.Process != nil {
			_ = s.cmd.Process.Signal(syscall.SIGTERM)
		}
		terminals.Lock()
		delete(terminals.m, owner+"|"+s.id)
		terminals.Unlock()
	}
}
