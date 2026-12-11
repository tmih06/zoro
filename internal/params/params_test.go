package params

import (
	"strings"
	"testing"
)

func TestNormalizeAndFindingKey(t *testing.T) {
	if got := NormalizePath("/user/123/posts/550e8400-e29b-41d4-a716-446655440000"); got != "/user/{id}/posts/{uuid}" {
		t.Fatalf("normalize: %s", got)
	}
	key := FindingKey("get", "/User/42", "ID", "cwe-89")
	if !strings.HasPrefix(key, "GET /user/{id} id CWE-89") {
		t.Fatalf("finding key: %s", key)
	}
	if JaccardSimilarity("sql injection login", "sql injection") != 2.0/3.0 {
		t.Fatal("jaccard")
	}
}
