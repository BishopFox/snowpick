package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func fakeClient(fn roundTripFunc) *http.Client {
	return &http.Client{Transport: fn}
}

func jsonResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     make(http.Header),
	}
}

func TestProbeWidgetExposedIncludesReproduction(t *testing.T) {
	client := fakeClient(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/api/now/sp/widget/widget123" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		if got := r.Header.Get("X-UserToken"); got != "token123" {
			t.Fatalf("X-UserToken = %q", got)
		}
		return jsonResponse(201, `{
			"result": {
				"data": {
					"results": {
						"meta": {"count": 2, "returned_results": 1, "has_more_results": true},
						"results": [
							{"title": "Visible record", "sys_id": {"display_value": "ABC123"}}
						]
					}
				}
			}
		}`), nil
	})

	session := &Session{
		Target: "TARGET_HOST",
		Token:  "token123",
		Cookies: []*http.Cookie{
			{Name: "JSESSIONID", Value: "session123"},
		},
	}

	result := ProbeWidget(context.Background(), session, Widget{ID: "widget123", Name: "test-widget"}, client)
	if result.Status != StatusExposed {
		t.Fatalf("Status = %q, error = %q", result.Status, result.Error)
	}
	if result.RecordCount != 2 {
		t.Fatalf("RecordCount = %d", result.RecordCount)
	}
	if result.Reproduction == nil {
		t.Fatal("expected reproduction output")
	}
	if result.Reproduction.Method != "POST" {
		t.Fatalf("repro method = %q", result.Reproduction.Method)
	}
	if result.Reproduction.URL != "https://TARGET_HOST/api/now/sp/widget/widget123" {
		t.Fatalf("repro URL = %q", result.Reproduction.URL)
	}
	if result.Reproduction.Headers["X-UserToken"] != "token123" {
		t.Fatalf("repro token header = %q", result.Reproduction.Headers["X-UserToken"])
	}
	if result.Reproduction.Headers["Cookie"] != "JSESSIONID=session123" {
		t.Fatalf("repro cookie header = %q", result.Reproduction.Headers["Cookie"])
	}
	if result.Reproduction.Body != `{"payload":{"start":0,"end":1}}` {
		t.Fatalf("repro body = %q", result.Reproduction.Body)
	}
	if result.Reproduction.StatusCode != 201 {
		t.Fatalf("repro status = %d", result.Reproduction.StatusCode)
	}
	if !strings.Contains(result.Reproduction.Curl, "JSESSIONID=session123") {
		t.Fatalf("curl does not include cookie: %s", result.Reproduction.Curl)
	}
}

func TestWidgetResultJSONUsesRecordCount(t *testing.T) {
	data, err := json.Marshal(WidgetResult{
		ID:          "widget123",
		Name:        "test-widget",
		Status:      StatusExposed,
		RecordCount: 2,
	})
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	if !strings.Contains(string(data), `"record_count":2`) {
		t.Fatalf("missing record_count in JSON: %s", data)
	}
	if strings.Contains(string(data), "article_count") {
		t.Fatalf("unexpected article_count in JSON: %s", data)
	}
}

func TestProbeWidgetCountWithoutEvidenceIsCountOracle(t *testing.T) {
	client := fakeClient(func(r *http.Request) (*http.Response, error) {
		return jsonResponse(200, `{
			"result": {
				"data": {
					"results": {
						"meta": {"count": 1, "returned_results": 1},
						"results": [{"empty": ""}]
					}
				}
			}
		}`), nil
	})

	session := &Session{Target: "TARGET_HOST", Token: "token123", Cookies: []*http.Cookie{
		{Name: "JSESSIONID", Value: "session123"},
	}}
	result := ProbeWidget(context.Background(), session, Widget{ID: "widget123", Name: "test-widget"}, client)
	if result.Status != StatusCountOracle {
		t.Fatalf("Status = %q, error = %q", result.Status, result.Error)
	}
	if result.RecordCount != 1 {
		t.Fatalf("RecordCount = %d", result.RecordCount)
	}
	if result.Reproduction == nil {
		t.Fatal("expected reproduction for count oracle")
	}
	if result.Reproduction.OracleHint == "" {
		t.Fatal("expected oracle hint")
	}
	if !strings.Contains(result.Reproduction.OracleHint, "filterText") {
		t.Fatalf("oracle hint missing filterText: %s", result.Reproduction.OracleHint)
	}
	// Hint must demonstrate the count delta: a matching and a non-matching filter.
	if !strings.Contains(result.Reproduction.OracleHint, `"filterText":"a"`) ||
		!strings.Contains(result.Reproduction.OracleHint, `"filterText":"zqxj9"`) {
		t.Fatalf("oracle hint must show matching + non-matching filter delta: %s", result.Reproduction.OracleHint)
	}
}

func TestProbeWidgetNotFound(t *testing.T) {
	client := fakeClient(func(r *http.Request) (*http.Response, error) {
		return jsonResponse(404, ""), nil
	})

	session := &Session{Target: "TARGET_HOST", Token: "token123"}
	result := ProbeWidget(context.Background(), session, Widget{ID: "missing", Name: "missing"}, client)
	if result.Status != StatusWidgetMissing {
		t.Fatalf("Status = %q, error = %q", result.Status, result.Error)
	}
}

func TestCollectSamplesGenericRecordFields(t *testing.T) {
	client := fakeClient(func(r *http.Request) (*http.Response, error) {
		return jsonResponse(200, `{
			"result": {
				"data": {
					"results": {
						"meta": {"count": 1, "returned_results": 1},
						"results": [
							{"number": "INC001", "short_description": "Issue summary", "url": "/nav_to.do"}
						]
					}
				}
			}
		}`), nil
	})

	session := &Session{Target: "TARGET_HOST", Token: "token123"}
	samples, err := CollectSamples(context.Background(), session, "widget123", 1, client)
	if err != nil {
		t.Fatalf("CollectSamples() error = %v", err)
	}
	if len(samples) != 1 || samples[0].ID != "INC001" || samples[0].Snippet != "Issue summary" {
		t.Fatalf("samples = %#v", samples)
	}
	if samples[0].Link != "https://TARGET_HOST/nav_to.do" {
		t.Fatalf("link = %q", samples[0].Link)
	}
}

func TestResolveLink(t *testing.T) {
	tests := []struct {
		name string
		link string
		want string
	}{
		{
			name: "blank",
			link: "",
			want: "",
		},
		{
			name: "absolute https",
			link: "https://TARGET_HOST/sp?id=kb_article",
			want: "https://TARGET_HOST/sp?id=kb_article",
		},
		{
			name: "absolute http",
			link: "http://TARGET_HOST/sp?id=kb_article",
			want: "http://TARGET_HOST/sp?id=kb_article",
		},
		{
			name: "scheme relative",
			link: "//TARGET_HOST/sp?id=kb_article",
			want: "https://TARGET_HOST/sp?id=kb_article",
		},
		{
			name: "portal query",
			link: "?id=kb_article&sys_id=abc123",
			want: "https://TARGET_HOST/sp?id=kb_article&sys_id=abc123",
		},
		{
			name: "rooted portal path",
			link: "/sp?id=kb_article&sys_id=abc123",
			want: "https://TARGET_HOST/sp?id=kb_article&sys_id=abc123",
		},
		{
			name: "rooted platform path",
			link: "/nav_to.do?uri=incident.do",
			want: "https://TARGET_HOST/nav_to.do?uri=incident.do",
		},
		{
			name: "relative platform path",
			link: "nav_to.do?uri=incident.do",
			want: "https://TARGET_HOST/nav_to.do?uri=incident.do",
		},
		{
			name: "trim whitespace",
			link: " /sp?id=kb_article ",
			want: "https://TARGET_HOST/sp?id=kb_article",
		},
		{
			name: "unsupported scheme",
			link: "mailto:user@example.com",
			want: "mailto:user@example.com",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := resolveLink("TARGET_HOST", tt.link); got != tt.want {
				t.Fatalf("resolveLink() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCookieHeaderDropsSetCookieAttributes(t *testing.T) {
	got := cookieHeader([]*http.Cookie{
		{Name: "JSESSIONID", Value: "session123", Path: "/", HttpOnly: true, Secure: true},
		{Name: "glide_user_route", Value: "glide.abc", Path: "/", MaxAge: 3600},
	})
	if want := "JSESSIONID=session123; glide_user_route=glide.abc"; got != want {
		t.Fatalf("cookieHeader() = %q, want %q", got, want)
	}
}
