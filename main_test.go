package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNormalizeTarget(t *testing.T) {
	got := normalizeTarget("https://example.service-now.com/")
	if got != "example.service-now.com" {
		t.Fatalf("normalizeTarget() = %q", got)
	}
}

func TestAbbreviateShortString(t *testing.T) {
	if got := abbreviate("abc", 8); got != "abc" {
		t.Fatalf("abbreviate() = %q", got)
	}
}

func TestBuildClientDirect(t *testing.T) {
	client, err := buildClient("", time.Second, false, 0)
	if err != nil {
		t.Fatalf("buildClient() error = %v", err)
	}

	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("client transport = %T", client.Transport)
	}
	if transport.Proxy != nil {
		t.Fatal("direct client unexpectedly configured a proxy")
	}
	if transport.TLSClientConfig == nil || transport.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("direct client should verify TLS by default")
	}
}

func TestBuildClientHTTPProxy(t *testing.T) {
	client, err := buildClient("http://127.0.0.1:8080", time.Second, true, 0)
	if err != nil {
		t.Fatalf("buildClient() error = %v", err)
	}

	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("client transport = %T", client.Transport)
	}
	if transport.Proxy == nil {
		t.Fatal("HTTP proxy was not configured")
	}
	if !transport.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("-insecure should disable TLS verification")
	}
}

func TestBuildClientUnsupportedProxy(t *testing.T) {
	if _, err := buildClient("ftp://127.0.0.1:21", time.Second, false, 0); err == nil {
		t.Fatal("expected unsupported proxy scheme error")
	}
}

func TestLoadWidgetsFileAndMerge(t *testing.T) {
	path := filepath.Join(t.TempDir(), "widgets.json")
	if err := os.WriteFile(path, []byte(`[
		{"id":"custom-widget","name":"custom","notes":"ignored"},
		{"id":"base-widget","name":"override"}
	]`), 0644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	loaded, err := LoadWidgetsFile(path)
	if err != nil {
		t.Fatalf("LoadWidgetsFile() error = %v", err)
	}
	merged := MergeWidgets([]Widget{{ID: "base-widget", Name: "base"}}, loaded)

	if len(merged) != 2 {
		t.Fatalf("merged = %#v", merged)
	}
	if merged[0].ID != "base-widget" || merged[0].Name != "override" {
		t.Fatalf("dedupe/override failed: %#v", merged)
	}
	if merged[1].ID != "custom-widget" {
		t.Fatalf("unexpected sort order: %#v", merged)
	}
}

func TestLoadWidgetsFileRejectsMissingID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "widgets.json")
	if err := os.WriteFile(path, []byte(`[{"name":"missing"}]`), 0644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	if _, err := LoadWidgetsFile(path); err == nil {
		t.Fatal("expected missing id error")
	}
}

func TestHasFindingsExposed(t *testing.T) {
	report := &ScanReport{
		Findings: []TargetResult{
			{
				Target:    "example.com",
				Reachable: true,
				Widgets: []WidgetResult{
					{ID: "w1", Status: StatusExposed, RecordCount: 5},
				},
			},
		},
	}
	if !report.HasFindings() {
		t.Fatal("expected HasFindings=true for exposed widget")
	}
}

func TestHasFindingsClean(t *testing.T) {
	report := &ScanReport{
		Findings: []TargetResult{
			{
				Target:    "example.com",
				Reachable: true,
				Widgets: []WidgetResult{
					{ID: "w1", Status: StatusNotExposed},
				},
			},
		},
	}
	if report.HasFindings() {
		t.Fatal("expected HasFindings=false for clean scan")
	}
}

func TestHasScanErrorsClean(t *testing.T) {
	report := &ScanReport{
		Findings: []TargetResult{
			{
				Target:    "example.com",
				Reachable: true,
				Widgets: []WidgetResult{
					{ID: "w1", Status: StatusNotExposed},
				},
			},
		},
	}
	if report.HasScanErrors() {
		t.Fatal("expected HasScanErrors=false for clean reachable scan")
	}
}

func TestHasScanErrorsUnreachable(t *testing.T) {
	report := &ScanReport{
		Findings: []TargetResult{
			{
				Target: "example.com",
				Error:  "unreachable: connection refused",
			},
		},
	}
	if !report.HasScanErrors() {
		t.Fatal("expected HasScanErrors=true for unreachable target")
	}
}

func TestHasScanErrorsBootstrapFailure(t *testing.T) {
	report := &ScanReport{
		Findings: []TargetResult{
			{
				Target:    "example.com",
				Reachable: true,
				Error:     "bootstrap failed: g_ck token not found",
			},
		},
	}
	if !report.HasScanErrors() {
		t.Fatal("expected HasScanErrors=true for reachable target with scan error")
	}
}

func TestHasFindingsTableFindings(t *testing.T) {
	report := &ScanReport{
		Findings: []TargetResult{
			{
				Target:    "example.com",
				Reachable: true,
				TableFindings: []TableResult{
					{Table: "incident", Field: "number", Status: StatusExposed, Count: 3},
				},
			},
		},
	}
	if !report.HasFindings() {
		t.Fatal("expected HasFindings=true for table findings")
	}
}

func TestRateLimiterEnforcesInterval(t *testing.T) {
	calls := 0
	base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		return jsonResponse(200, "{}"), nil
	})

	client := &http.Client{
		Transport: &rateLimitedTransport{base: base, interval: 50 * time.Millisecond},
	}

	start := time.Now()
	for i := 0; i < 5; i++ {
		req, _ := http.NewRequest("GET", "https://example.com", nil)
		client.Do(req)
	}
	elapsed := time.Since(start)

	if calls != 5 {
		t.Fatalf("expected 5 calls, got %d", calls)
	}
	// 5 requests with 50ms intervals means 4 gaps = at least 200ms.
	if elapsed < 200*time.Millisecond {
		t.Fatalf("rate limiter too fast: %v", elapsed)
	}
}

func TestBuildClientWithRateLimiter(t *testing.T) {
	client, err := buildClient("", time.Second, false, 100*time.Millisecond)
	if err != nil {
		t.Fatalf("buildClient() error = %v", err)
	}
	if _, ok := client.Transport.(*rateLimitedTransport); !ok {
		t.Fatalf("expected rateLimitedTransport, got %T", client.Transport)
	}
}

func TestDiscoverWidgets(t *testing.T) {
	client := fakeClient(func(r *http.Request) (*http.Response, error) {
		if r.URL.Query().Get("t") != "sp_widget" {
			t.Fatalf("expected table sp_widget, got %s", r.URL.Query().Get("t"))
		}
		return jsonResponse(200, `{
			"result": {
				"data": {
					"count": 2,
					"list": [
						{"sys_id": "widget-aaa", "display_field": {"display_value": "custom-widget-1"}},
						{"sys_id": "widget-bbb", "display_field": {"display_value": "custom-widget-2"}}
					]
				}
			}
		}`), nil
	})

	session := &Session{Target: "TARGET_HOST", Token: "token123"}
	widgets, err := DiscoverWidgets(context.Background(), session, 50, client)
	if err != nil {
		t.Fatalf("DiscoverWidgets() error = %v", err)
	}
	if len(widgets) != 2 {
		t.Fatalf("got %d widgets", len(widgets))
	}
	if widgets[0].ID != "custom-widget-1" {
		t.Fatalf("widget[0].ID = %q", widgets[0].ID)
	}
}

func TestDiscoverWidgetsMergeWithDefaults(t *testing.T) {
	client := fakeClient(func(r *http.Request) (*http.Response, error) {
		return jsonResponse(200, `{
			"result": {
				"data": {
					"count": 1,
					"list": [
						{"sys_id": "new-id", "display_field": {"display_value": "new-id"}}
					]
				}
			}
		}`), nil
	})

	session := &Session{Target: "TARGET_HOST", Token: "token123"}
	discovered, _ := DiscoverWidgets(context.Background(), session, 50, client)
	defaults := []Widget{{ID: "existing-id", Name: "existing"}}
	merged := MergeWidgets(defaults, discovered)

	if len(merged) != 2 {
		t.Fatalf("expected 2 widgets, got %d: %#v", len(merged), merged)
	}
}

func TestDiscoverWidgetsGracefulFailure(t *testing.T) {
	client := fakeClient(func(r *http.Request) (*http.Response, error) {
		return jsonResponse(404, ""), nil
	})

	session := &Session{Target: "TARGET_HOST", Token: "token123"}
	widgets, err := DiscoverWidgets(context.Background(), session, 50, client)
	if err == nil {
		t.Fatal("expected the query error, so the caller can record why discovery found nothing")
	}
	if widgets != nil {
		t.Fatalf("expected nil widgets on 404, got %#v", widgets)
	}
}

func TestDiscoverWidgetsRespectsLimit(t *testing.T) {
	client := fakeClient(func(r *http.Request) (*http.Response, error) {
		return jsonResponse(200, `{
			"result": {
				"data": {
					"count": 3,
					"list": [
						{"sys_id": "a", "display_field": {"display_value": "w1"}},
						{"sys_id": "b", "display_field": {"display_value": "w2"}},
						{"sys_id": "c", "display_field": {"display_value": "w3"}}
					]
				}
			}
		}`), nil
	})

	session := &Session{Target: "TARGET_HOST", Token: "token123"}
	widgets, _ := DiscoverWidgets(context.Background(), session, 2, client)
	if len(widgets) != 2 {
		t.Fatalf("expected 2 widgets (limit), got %d", len(widgets))
	}
}

func TestHasFindingsCountOracle(t *testing.T) {
	report := &ScanReport{
		Findings: []TargetResult{
			{
				Target:    "example.com",
				Reachable: true,
				Widgets: []WidgetResult{
					{ID: "w1", Status: StatusCountOracle, RecordCount: 5},
				},
			},
		},
	}
	if !report.HasFindings() {
		t.Fatal("expected HasFindings=true for count oracle")
	}
}

// TestScanTargetReportsCoverage runs one target end to end. It checks that the
// report says what the scan could not test, names the returned record type, and
// keeps the session out of the reproduction output when -redact is set.
func TestScanTargetReportsCoverage(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef"
	const cookie = "SESSIONVALUE1234"
	client := fakeClient(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Path == "/login.do":
			resp := jsonResponse(200, "var g_ck = '"+token+"';")
			resp.Header.Add("Set-Cookie", "JSESSIONID="+cookie+"; Path=/")
			return resp, nil
		case r.URL.Path == "/stats.do":
			return jsonResponse(404, ""), nil
		case r.URL.Path == "/api/now/sp/widget/"+simpleListWidgetID:
			switch r.URL.Query().Get("t") {
			case "sp_widget", "incident":
				return jsonResponse(500, ""), nil
			}
			return jsonResponse(200, `{"result":{"data":{"count":0,"list":[]}}}`), nil
		case r.URL.Path == "/api/now/sp/widget/widget123":
			return jsonResponse(200, `{"result":{"data":{"results":{
				"meta":{"count":40},
				"results":[{"title":"Article","id":"kb_knowledge:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]
			}}}}`), nil
		case strings.HasPrefix(r.URL.Path, "/api/now/table/"):
			return jsonResponse(403, ""), nil
		}
		return jsonResponse(200, ""), nil
	})

	result := scanTarget(context.Background(), "TARGET_HOST", &ScanConfig{
		Client:               client,
		Widgets:              []Widget{{ID: "widget123", Name: "ticket-attachments"}},
		TableCandidates:      []TableCandidate{{Table: "incident", Field: "number"}, {Table: "task", Field: "number"}},
		SampleCount:          1,
		TableConcurrency:     1,
		EnumerateTables:      true,
		DiscoverWidgetsLimit: 50,
		TableAPI:             true,
		Redact:               true,
	}, &progress{total: 1})

	if result.WidgetDiscovery == nil || result.WidgetDiscovery.Found != 0 || result.WidgetDiscovery.Error != "HTTP 500" {
		t.Fatalf("WidgetDiscovery = %#v", result.WidgetDiscovery)
	}
	if result.TableDiscovery != nil {
		t.Fatalf("TableDiscovery = %#v, want nil because -discover is off", result.TableDiscovery)
	}
	if result.TableProbes[StatusError] != 1 || result.TableProbes[StatusNotExposed] != 1 {
		t.Fatalf("TableProbes = %v", result.TableProbes)
	}
	if result.TableAPIProbes[StatusNotExposed] != len(DefaultTableAPITables) {
		t.Fatalf("TableAPIProbes = %v", result.TableAPIProbes)
	}

	widget := result.Widgets[0]
	if widget.Status != StatusExposed || widget.RecordTypes["kb_knowledge"] != 1 {
		t.Fatalf("widget = %#v", widget)
	}
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), token) || strings.Contains(string(data), cookie) {
		t.Fatalf("redacted report still holds session material: %s", data)
	}
	if !strings.Contains(widget.Reproduction.Curl, "X-UserToken: REDACTED") {
		t.Fatalf("curl = %s", widget.Reproduction.Curl)
	}
}
