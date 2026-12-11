package zoro

// Scan metrics — Go port of omp-strix state.ts collectSubagentMetrics.
// ompig-slim transcripts are JSONL with assistant messages carrying usage
// objects of the same shape ({input, output, cacheRead, cacheWrite,
// totalTokens, cost:{total}}), so the TS accounting ports directly.

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// UsageTotals aggregates token/cost counters.
type UsageTotals struct {
	Input           int64   `json:"input"`
	Output          int64   `json:"output"`
	CacheRead       int64   `json:"cacheRead"`
	CacheWrite      int64   `json:"cacheWrite"`
	TotalTokens     int64   `json:"totalTokens"`
	EffectiveTokens int64   `json:"effectiveTokens"`
	CostTotal       float64 `json:"costTotal"`
}

func (u *UsageTotals) add(o UsageTotals) {
	u.Input += o.Input
	u.Output += o.Output
	u.CacheRead += o.CacheRead
	u.CacheWrite += o.CacheWrite
	u.TotalTokens += o.TotalTokens
	u.EffectiveTokens += o.EffectiveTokens
	u.CostTotal += o.CostTotal
}

// ScanMetrics aggregates subagent transcript usage.
type ScanMetrics struct {
	SubagentUsage      UsageTotals `json:"subagentUsage"`
	SubagentRuns       int         `json:"subagentRuns"`
	SubagentDurationMs int64       `json:"subagentDurationMs"`
}

type transcriptState struct {
	offset int64
	first  *time.Time
	last   *time.Time
	usage  UsageTotals
}

var transcriptCache = struct {
	sync.Mutex
	m map[string]*transcriptState
}{m: map[string]*transcriptState{}}

type transcriptEntry struct {
	Timestamp string `json:"timestamp"`
	Message   *struct {
		Role  string         `json:"role"`
		Usage map[string]any `json:"usage"`
	} `json:"message"`
}

func appendUsage(st *transcriptState, line string) {
	if strings.TrimSpace(line) == "" {
		return
	}
	var e transcriptEntry
	if err := json.Unmarshal([]byte(line), &e); err != nil {
		return
	}
	if e.Timestamp != "" {
		if ts, err := time.Parse(time.RFC3339Nano, e.Timestamp); err == nil {
			if st.first == nil || ts.Before(*st.first) {
				t := ts
				st.first = &t
			}
			if st.last == nil || ts.After(*st.last) {
				t := ts
				st.last = &t
			}
		}
	}
	if e.Message == nil || e.Message.Role != "assistant" || e.Message.Usage == nil {
		return
	}
	num := func(key string) int64 {
		if v, ok := e.Message.Usage[key].(float64); ok {
			return int64(v)
		}
		return 0
	}
	st.usage.Input += num("input")
	st.usage.Output += num("output")
	st.usage.CacheRead += num("cacheRead")
	st.usage.CacheWrite += num("cacheWrite")
	st.usage.TotalTokens += num("totalTokens")
	st.usage.EffectiveTokens += num("input") + num("output") + num("cacheWrite")
	if cost, ok := e.Message.Usage["cost"].(map[string]any); ok {
		if v, ok := cost["total"].(float64); ok {
			st.usage.CostTotal += v
		}
	}
}

// readTranscriptUsage reads only bytes appended since the previous call.
func readTranscriptUsage(file string) *transcriptState {
	fi, err := os.Stat(file)
	if err != nil {
		return nil
	}
	transcriptCache.Lock()
	st, ok := transcriptCache.m[file]
	if !ok || fi.Size() < st.offset {
		st = &transcriptState{}
		if len(transcriptCache.m) > 512 {
			for k := range transcriptCache.m {
				delete(transcriptCache.m, k)
				break
			}
		}
		transcriptCache.m[file] = st
	}
	transcriptCache.Unlock()
	if fi.Size() == st.offset {
		return st
	}
	f, err := os.Open(file)
	if err != nil {
		return nil
	}
	defer f.Close()
	if _, err := f.Seek(st.offset, 0); err != nil {
		return nil
	}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	var consumed int64
	for scanner.Scan() {
		line := scanner.Text()
		appendUsage(st, line)
		consumed += int64(len(line)) + 1
	}
	st.offset += consumed
	return st
}

// CollectSubagentMetrics sums usage across the child session transcripts
// living beside the owner's session file (dir == session file minus .jsonl).
func CollectSubagentMetrics(sessionFile string) ScanMetrics {
	m := ScanMetrics{}
	if sessionFile == "" {
		return m
	}
	dir := strings.TrimSuffix(sessionFile, ".jsonl")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return m
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl") {
			continue
		}
		m.SubagentRuns++
		st := readTranscriptUsage(filepath.Join(dir, e.Name()))
		if st == nil {
			continue
		}
		m.SubagentUsage.add(st.usage)
		if st.first != nil && st.last != nil {
			m.SubagentDurationMs += st.last.Sub(*st.first).Milliseconds()
		}
	}
	return m
}

// MainSessionUsage sums usage from the owner's own transcript (the role omp's
// getUsageStatistics played in the TS port).
func MainSessionUsage(sessionFile string) UsageTotals {
	if sessionFile == "" {
		return UsageTotals{}
	}
	st := readTranscriptUsage(sessionFile)
	if st == nil {
		return UsageTotals{}
	}
	return st.usage
}
