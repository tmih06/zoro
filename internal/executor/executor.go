package executor

// Persistent interactive terminals inside the zoro container. Scan/fetch
// helpers are plain zoro-tool CLI commands now; the extension keeps this
// runtime seam only because bash cannot preserve interactive process state.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"

	"github.com/tmih06/zoro/internal/params"
)

// Executor owns persistent terminal sessions.
type Executor interface {
	SpawnTerminal(owner, command string) (TerminalInfo, error)
	SendTerminal(owner, id, input string) error
	ReadTerminal(owner, id string) (string, error)
	KillTerminal(owner, id string) error
	ListTerminals(owner string) []TerminalInfo
	CloseTerminals(owner string)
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
		createdAt: params.IsoNow(), lastUsed: params.IsoNow()}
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

var defaultExecutor = realExecutor{pool: newTerminalPool()}

// Default returns the process-wide real Executor (shared terminal pool).
func Default() Executor { return defaultExecutor }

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
	sess.lastUsed = params.IsoNow()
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
	sess.lastUsed = params.IsoNow()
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
