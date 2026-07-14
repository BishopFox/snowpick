package main

import (
	"context"
	"net/http"
	"testing"
)

func TestFingerprintFromBuildTag(t *testing.T) {
	calls := 0
	client := fakeClient(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Path == "/stats.do" {
			resp := jsonResponse(200, `<stats><build_tag>glide-vancouver-07-08-2024</build_tag></stats>`)
			return resp, nil
		}
		// HEAD /login.do
		return &http.Response{
			StatusCode: 200,
			Body:       http.NoBody,
			Header:     make(http.Header),
		}, nil
	})

	session := &Session{Target: "TARGET_HOST", Token: "token123"}
	fp := FingerprintInstance(context.Background(), session, client, true)

	if fp.BuildTag != "glide-vancouver-07-08-2024" {
		t.Fatalf("BuildTag = %q", fp.BuildTag)
	}
	if fp.Release != "Vancouver" {
		t.Fatalf("Release = %q", fp.Release)
	}
	if fp.Version == "" {
		t.Fatal("expected non-empty version")
	}
}

func TestFingerprintFromHeaders(t *testing.T) {
	client := fakeClient(func(r *http.Request) (*http.Response, error) {
		resp := &http.Response{
			StatusCode: 200,
			Body:       http.NoBody,
			Header:     make(http.Header),
		}
		resp.Header.Set("Server", "ServiceNow")
		resp.Header.Set("X-Is-Logged-In", "false")
		return resp, nil
	})

	session := &Session{Target: "TARGET_HOST", Token: "token123"}
	fp := FingerprintInstance(context.Background(), session, client, false)

	if len(fp.Signals) == 0 {
		t.Fatal("expected header signals")
	}
	hasServer := false
	for _, s := range fp.Signals {
		if s == "header:server=ServiceNow" {
			hasServer = true
		}
	}
	if !hasServer {
		t.Fatalf("signals = %v", fp.Signals)
	}
}

func TestFingerprintNoSignals(t *testing.T) {
	client := fakeClient(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: 403,
			Body:       http.NoBody,
			Header:     make(http.Header),
		}, nil
	})

	session := &Session{Target: "TARGET_HOST", Token: "token123"}
	fp := FingerprintInstance(context.Background(), session, client, false)

	if fp.Version != "" {
		t.Fatalf("expected empty version, got %q", fp.Version)
	}
}

func TestInferRelease(t *testing.T) {
	tests := map[string]string{
		"glide-vancouver-patch3": "Vancouver",
		"tokyo_2023_01":          "Tokyo",
		"XANADU-build-123":       "Xanadu",
		"unknown-build":          "",
	}
	for tag, want := range tests {
		got := inferRelease(tag)
		if got != want {
			t.Errorf("inferRelease(%q) = %q, want %q", tag, got, want)
		}
	}
}
