package zoro

// Zoro — adversarial security-testing overlay for ompig-slim: a Go-native
// PiG extension plugin.
//
// The container workspace is the host's `.zoro/` folder mounted at /workspace.
// ompig-slim owns the prompt overlay (`--append-system-prompt`), native tools,
// skills, roles, themes, and tool defaults; this extension only keeps the tool
// guardrails and refreshes final-report artifacts after workspace mutations.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	sdk "github.com/MichaelKinsy/PiG/extensions/sdk"
	"github.com/tmih06/zoro/internal/store"
)

// Workspace is the mounted container working directory plus its state store.
type Workspace struct {
	Root        string
	Store       *store.Store
	SessionFile string
}

func resolveWorkspace(ctx sdk.Context) Workspace {
	root := ctx.Cwd()
	if root == "" {
		root, _ = os.Getwd()
	}
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	file := ""
	if filePtr, _ := ctx.GetSessionFile(); filePtr != nil {
		file = *filePtr
	}
	return Workspace{Root: root, Store: store.NewStore(root), SessionFile: file}
}

// Extension is the factory ompig-slim loads (source form) or the standalone
// binary runs (baked form).
func Extension() *sdk.Extension {
	e := sdk.New("zoro")

	e.OnEvent(sdk.EventToolCall, func(ctx sdk.Context, data map[string]any) (any, error) {
		return toolCallGuard(ctx, data)
	})

	e.OnEvent(sdk.EventToolResult, func(ctx sdk.Context, data map[string]any) (any, error) {
		afterToolResult(ctx, data)
		return nil, nil
	})

	e.OnSessionShutdown(func(ctx sdk.Context, _ map[string]any) (any, error) {
		refreshFinalReport(resolveWorkspace(ctx))
		return nil, nil
	})

	return e
}

// refreshFinalReport keeps final-report artifacts current without a finish
// tool. It is deliberately cheap and best-effort: ordinary conversation does
// not generate a report, while any coverage/degradation/filed-finding state
// does. Open follow-ups and unfiled proof notes remain visible as gaps.
func refreshFinalReport(w Workspace) {
	scan, err := w.Store.EnsureScan()
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "zoro-tool", "report", w.Root,
		"--session-file", w.SessionFile,
		"--scan-id", scan.ScanID,
		"--target", scan.Target,
		"--scan-mode", scan.ScanMode,
		"--started-at", scan.StartedAt,
		"--summary", "Authorized security test workspace. See findings, coverage, and open follow-ups for current status.")
	// Reporting is best-effort and container-first: zoro-tool is baked into the
	// image, while a missing/failing helper must never interrupt the agent turn.
	_ = cmd.Run()
}

// --- tool_call guard ----------------------------------------------------------

func toolCallGuard(ctx sdk.Context, data map[string]any) (any, error) {
	toolName, _ := data["toolName"].(string)
	if toolName == "" {
		return nil, nil
	}
	input, _ := data["input"].(map[string]any)
	if blocked, reason := guardToolCall(resolveWorkspace(ctx), toolName, input); blocked {
		return map[string]any{"block": true, "reason": reason}, nil
	}
	return nil, nil
}

// --- tool-result refresh -----------------------------------------------------------

func afterToolResult(ctx sdk.Context, data map[string]any) {
	toolName, _ := data["toolName"].(string)
	if toolName == "" {
		return
	}
	if refreshesFinalReport(toolName) {
		refreshFinalReport(resolveWorkspace(ctx))
	}
}

func refreshesFinalReport(toolName string) bool {
	switch toolName {
	case "write", "edit", "multi_edit", "bash", "codemode":
		return true
	}
	return false
}
