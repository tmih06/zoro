package scope

import (
	"reflect"
	"testing"
)

func TestScopeExtractionParity(t *testing.T) {
	// Command extraction: scheme hosts first, then standalone IPs.
	got := HostsInCommand("curl https://api.example.com/x && curl 8.8.8.8:443 && cat package.json")
	want := []string{"api.example.com", "8.8.8.8"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("HostsInCommand = %v, want %v", got, want)
	}
	// IP inside a filename-like token is not a standalone literal.
	if got := HostsInCommand("cp backup-1.2.3.4.html /tmp"); len(got) != 0 {
		t.Errorf("filename IP extracted: %v", got)
	}
	// localhost / [::1] are never extracted by the command path.
	if got := HostsInCommand("curl http://localhost:8080 http://[::1]/"); len(got) != 0 {
		t.Errorf("localhost/::1 extracted: %v", got)
	}
	// Prose extraction flags bare dotted words incl. filenames.
	gotP := HostsInProse("see package.json and https://example.com/a and main.go")
	wantP := []string{"package.json", "example.com", "main.go"}
	if !reflect.DeepEqual(gotP, wantP) {
		t.Errorf("HostsInProse = %v, want %v", gotP, wantP)
	}
}

func TestScopeVerdicts(t *testing.T) {
	sc := NewScope("example.com", []string{"proxy.example.org"})
	for host, want := range map[string]bool{
		"example.com":          true,
		"api.example.com":      true,
		"proxy.example.org":    true,
		"evil.com":             false,
		"evil-example.com":     false,
		"example.com.evil.com": false,
		"127.0.0.1":            true, // Permits: local exemption
		"0.0.0.0":              true,
		"localhost":            false, // never extracted / not local-literal
		"169.254.169.254":      false,
	} {
		if got := sc.Permits(host); got != want {
			t.Errorf("Permits(%q) = %v, want %v", host, got, want)
		}
	}
	// Symmetric containment: parent of an allowed subdomain is allowed.
	if !NewScope("sub.example.com", nil).Allows("example.com") {
		t.Error("parent-of-target should be allowed (symmetric containment)")
	}
	// Inactive scope: commands fail open, prose still flags.
	idle := NewScope("", nil)
	if v := idle.CommandViolations("curl https://evil.com"); v != nil {
		t.Errorf("inactive CommandViolations = %v, want nil", v)
	}
	if v := idle.ProseViolations("see evil.com"); len(v) != 1 {
		t.Errorf("inactive ProseViolations = %v, want [evil.com]", v)
	}
	// Active command violations keep occurrence order (scheme, then IPs).
	v := sc.CommandViolations("curl https://evil.com && curl 1.2.3.4 && curl https://bad.org")
	wantV := []string{"evil.com", "bad.org", "1.2.3.4"}
	if !reflect.DeepEqual(v, wantV) {
		t.Errorf("CommandViolations = %v, want %v", v, wantV)
	}
}

func TestIsPublicEgressHostTable(t *testing.T) {
	cases := map[string]bool{
		"8.8.8.8": true, "proxy.example.com": true,
		"172.15.0.1": true, "172.16.0.1": false, "172.31.0.1": false, "172.32.0.1": true,
		"100.63.0.1": true, "100.64.0.1": false, "100.127.0.1": false, "100.128.0.1": true,
		"198.18.0.1": false, "198.19.0.1": false, "198.20.0.1": true,
		"169.254.169.254": false, "10.0.0.1": false, "192.168.1.1": false,
		"127.0.0.1": false, "0.0.0.0": false, "224.0.0.1": false, "255.255.255.255": false,
		"db.internal": false, "app.local": false, "svc.cluster": false,
		"localhost": false, "EXAMPLE.COM": false, // direct call: no lowercase
		"999.1.1.1": true, // pinned quirk: invalid IP falls through to hostname check
	}
	for host, want := range cases {
		if got := IsPublicEgressHost(host); got != want {
			t.Errorf("IsPublicEgressHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestNormalizeHostTable(t *testing.T) {
	cases := map[string]string{
		"https://User@Example.COM:8443/path": "example.com",
		"example.com.":                       "example.com",
		"EXAMPLE.COM":                        "example.com",
		"http://[::1]:8080/":                 "[::1]",
		"  sub.example.com:443/x ":           "sub.example.com",
	}
	for in, want := range cases {
		if got := NormalizeHost(in); got != want {
			t.Errorf("NormalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBlockedFetchURLQuirks(t *testing.T) {
	blocked := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://metadata.google.internal/",
		"http://100.100.2.136/",
		"http://10.0.0.5/", "http://172.16.0.5/", "http://192.168.1.1/",
		"http://127.0.0.1:8080/", "http://localhost/admin", "http://[::1]/",
		// pinned prefix quirks: host-edge not checked
		"http://10.evil.com/", "http://localhost.evil.com/",
	}
	for _, u := range blocked {
		if !BlockedFetchURL(u) {
			t.Errorf("BlockedFetchURL(%q) = false, want true", u)
		}
	}
	allowed := []string{
		"https://example.com/",
		"http://172.32.0.1/",           // outside 172.16/12
		"http://100.64.0.1/",           // CGNAT: only the literal metadata IP is blocked
		"http://user@169.254.169.254/", // userinfo bypass (pinned quirk)
		"http://metadata.google/",      // no .internal suffix
		"http://::1/",                  // unbracketed
	}
	for _, u := range allowed {
		if BlockedFetchURL(u) {
			t.Errorf("BlockedFetchURL(%q) = true, want false", u)
		}
	}
}
