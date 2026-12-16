package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/tmih06/zoro/internal/scope"
)

func newBoundScan(t *testing.T) (*Store, *Scan) {
	t.Helper()
	st := NewStore(t.TempDir())
	if _, err := st.BeginScan("example.com", "quick"); err != nil {
		t.Fatal(err)
	}
	sc, err := st.BoundScan()
	if err != nil {
		t.Fatal(err)
	}
	return st, sc
}

func TestBoundScanMissing(t *testing.T) {
	st := NewStore(t.TempDir())
	if _, err := st.BoundScan(); !errors.Is(err, ErrNoScan) {
		t.Fatalf("BoundScan err = %v, want ErrNoScan", err)
	}
}

func TestScanNativeEgressScopeFiltering(t *testing.T) {
	_, sc := newBoundScan(t)
	write := func(name, host string) {
		t.Helper()
		payload := fmt.Sprintf(`{"id":%q,"host":%q,"purpose":"proxy","agent":"root","createdAt":"2026-01-01T00:00:00.000Z"}`, name, host)
		if err := sc.store.atomicWrite(filepath.Join(sc.Dir(), "egress", name+".json"), []byte(payload)); err != nil {
			t.Fatal(err)
		}
	}
	write("egr-public", "Proxy.Example.com")
	write("egr-internal", "169.254.169.254")
	if violations := sc.Scope().CommandViolations("curl https://proxy.example.com"); len(violations) != 0 {
		t.Fatalf("valid native egress not allowed: %v", violations)
	}
	if violations := sc.Scope().CommandViolations("curl https://169.254.169.254"); len(violations) != 1 {
		t.Fatalf("internal native egress must stay blocked: %v", violations)
	}
}

func TestImplicitScanWorkspaceLifecycle(t *testing.T) {
	st := NewStore(t.TempDir())
	scan, err := st.EnsureScan()
	if err != nil {
		t.Fatal(err)
	}
	if scan.Target != "" || scan.ScanMode != "standard" {
		t.Fatalf("initial scan = %+v", scan)
	}
	for _, bucket := range scanStateBuckets {
		if fi, err := os.Stat(filepath.Join(st.Root, bucket)); err != nil || !fi.IsDir() {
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

func TestStoreScanWorkspaceAndEgressScope(t *testing.T) {
	dir := t.TempDir()
	st := NewStore(dir)
	scan, err := st.BeginScan("example.com", "quick")
	if err != nil {
		t.Fatal(err)
	}
	if st.ActiveScan() == nil || st.ActiveScan().ScanID != scan.ScanID {
		t.Fatal("active scan mismatch")
	}
	if _, err := os.Stat(filepath.Join(dir, "active.json")); err != nil {
		t.Fatalf("active.json not at workspace root: %v", err)
	}
	sst, err := st.BoundScan()
	if err != nil {
		t.Fatal(err)
	}
	for _, bucket := range scanStateBuckets {
		if fi, err := os.Stat(filepath.Join(sst.Dir(), bucket)); err != nil || !fi.IsDir() {
			t.Fatalf("bucket %s missing: %v", bucket, err)
		}
	}
	if !scope.IsPublicEgressHost("proxy.example.com") || !scope.IsPublicEgressHost("8.8.8.8") {
		t.Fatal("public hosts accepted")
	}
	if scope.IsPublicEgressHost("169.254.169.254") || scope.IsPublicEgressHost("db.internal") || scope.IsPublicEgressHost("192.168.1.5") {
		t.Fatal("internal hosts must be refused")
	}
}
