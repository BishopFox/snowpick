package main

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestProbeTableAPIExposed(t *testing.T) {
	client := fakeClient(func(r *http.Request) (*http.Response, error) {
		if !strings.Contains(r.URL.Path, "/api/now/table/sys_user") {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		if r.Method != "GET" {
			t.Fatalf("expected GET, got %s", r.Method)
		}
		return jsonResponse(200, `{
			"result": [
				{"sys_id": "abc123", "name": "Admin User", "email": "admin@example.com"},
				{"sys_id": "def456", "name": "Test User", "email": "test@example.com"}
			]
		}`), nil
	})

	session := &Session{
		Target:  "TARGET_HOST",
		Token:   "token123",
		Cookies: []*http.Cookie{{Name: "JSESSIONID", Value: "session123"}},
	}
	result := ProbeTableAPI(context.Background(), session, "sys_user", 10, client)

	if result.Status != StatusExposed {
		t.Fatalf("Status = %q, error = %q", result.Status, result.Error)
	}
	if result.RecordCount != 2 {
		t.Fatalf("RecordCount = %d", result.RecordCount)
	}
	if len(result.Fields) == 0 {
		t.Fatal("expected fields")
	}
	if len(result.Samples) != 2 {
		t.Fatalf("expected 2 samples, got %d", len(result.Samples))
	}
	if result.Samples[0].DisplayValue != "Admin User" {
		t.Fatalf("sample[0].DisplayValue = %q", result.Samples[0].DisplayValue)
	}
	if result.Reproduction == nil {
		t.Fatal("expected reproduction")
	}
	if result.Reproduction.Method != "GET" {
		t.Fatalf("reproduction method = %q", result.Reproduction.Method)
	}
	if !strings.Contains(result.Reproduction.URL, "/api/now/table/sys_user") {
		t.Fatalf("reproduction URL = %q", result.Reproduction.URL)
	}
}

func TestProbeTableAPI403(t *testing.T) {
	client := fakeClient(func(r *http.Request) (*http.Response, error) {
		return jsonResponse(403, `{"error":{"message":"Access denied"}}`), nil
	})

	session := &Session{Target: "TARGET_HOST", Token: "token123"}
	result := ProbeTableAPI(context.Background(), session, "sys_user", 10, client)

	if result.Status != StatusNotExposed {
		t.Fatalf("Status = %q", result.Status)
	}
}

func TestProbeTableAPIEmptyResult(t *testing.T) {
	client := fakeClient(func(r *http.Request) (*http.Response, error) {
		return jsonResponse(200, `{"result":[]}`), nil
	})

	session := &Session{Target: "TARGET_HOST", Token: "token123"}
	result := ProbeTableAPI(context.Background(), session, "sys_user", 10, client)

	if result.Status != StatusNotExposed {
		t.Fatalf("Status = %q", result.Status)
	}
}

func TestEnumerateTableAPIOnlyReturnsExposed(t *testing.T) {
	client := fakeClient(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "sys_user") {
			return jsonResponse(200, `{
				"result": [{"sys_id": "abc", "name": "User"}]
			}`), nil
		}
		return jsonResponse(403, ""), nil
	})

	session := &Session{Target: "TARGET_HOST", Token: "token123"}
	results, counts := EnumerateTableAPI(context.Background(), session, []string{"sys_user", "incident"}, 1, 2, client)
	if counts[StatusExposed] != 1 || counts[StatusNotExposed] != 1 || len(counts) != 2 {
		t.Fatalf("counts = %v", counts)
	}

	if len(results) != 1 {
		t.Fatalf("expected 1 exposed result, got %d", len(results))
	}
	if results[0].Table != "sys_user" {
		t.Fatalf("expected sys_user, got %s", results[0].Table)
	}
}

func TestProbeTableAPIHints(t *testing.T) {
	client := fakeClient(func(r *http.Request) (*http.Response, error) {
		return jsonResponse(200, `{
			"result": [{"sys_id": "abc", "name": "Admin", "email": "admin@corp.com"}]
		}`), nil
	})

	session := &Session{Target: "TARGET_HOST", Token: "token123"}
	result := ProbeTableAPI(context.Background(), session, "sys_user", 10, client)

	if result.Status != StatusExposed {
		t.Fatalf("Status = %q", result.Status)
	}
	if len(result.Hints) == 0 {
		t.Fatal("expected hints for sys_user")
	}
	if result.Hints[0].Category != ImpactPII {
		t.Fatalf("expected PII hint, got %q", result.Hints[0].Category)
	}
}

func TestHasFindingsTableAPI(t *testing.T) {
	report := &ScanReport{
		Findings: []TargetResult{
			{
				Target:    "example.com",
				Reachable: true,
				TableAPIFindings: []TableAPIResult{
					{Table: "sys_user", Status: StatusExposed, RecordCount: 1},
				},
			},
		},
	}
	if !report.HasFindings() {
		t.Fatal("expected HasFindings=true for table API findings")
	}
}
