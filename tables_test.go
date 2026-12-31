package main

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestProbeTableExposed(t *testing.T) {
	client := fakeClient(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/api/now/sp/widget/widget-simple-list" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		if got := r.URL.Query().Get("t"); got != "incident" {
			t.Fatalf("table query = %q", got)
		}
		if got := r.URL.Query().Get("f"); got != "number" {
			t.Fatalf("field query = %q", got)
		}
		return jsonResponse(200, `{
			"result": {
				"data": {
					"count": 3,
					"list": [
						{
							"sys_id": "abc123",
							"display_field": {"display_value": "INC001"}
						}
					]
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

	result := ProbeTable(context.Background(), session, TableCandidate{Table: "incident", Field: "number"}, 10, client)
	if result.Status != StatusExposed {
		t.Fatalf("Status = %q, error = %q", result.Status, result.Error)
	}
	if result.Count != 3 {
		t.Fatalf("Count = %d", result.Count)
	}
	if len(result.Samples) != 1 || result.Samples[0].DisplayValue != "INC001" {
		t.Fatalf("samples = %#v", result.Samples)
	}
	if result.Reproduction == nil || !strings.Contains(result.Reproduction.URL, "f=number") {
		t.Fatalf("reproduction = %#v", result.Reproduction)
	}
}

func TestProbeTableCountWithoutListIsCountOracle(t *testing.T) {
	client := fakeClient(func(r *http.Request) (*http.Response, error) {
		return jsonResponse(200, `{"result":{"data":{"count":3,"list":[]}}}`), nil
	})

	session := &Session{Target: "TARGET_HOST", Token: "token123", Cookies: []*http.Cookie{
		{Name: "JSESSIONID", Value: "session123"},
	}}
	result := ProbeTable(context.Background(), session, TableCandidate{Table: "incident", Field: "number"}, 10, client)
	if result.Status != StatusCountOracle {
		t.Fatalf("Status = %q, error = %q", result.Status, result.Error)
	}
	if result.Count != 3 {
		t.Fatalf("Count = %d", result.Count)
	}
	if result.Reproduction == nil {
		t.Fatal("expected reproduction for count oracle")
	}
	if result.Reproduction.OracleHint == "" {
		t.Fatal("expected oracle hint")
	}
}

func TestEnumerateTablesOnlyReturnsExposed(t *testing.T) {
	var calls atomic.Int32
	client := fakeClient(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		if r.URL.Query().Get("t") == "incident" {
			return jsonResponse(200, `{
				"result": {
					"data": {
						"count": 1,
						"list": [{"display_field": {"display_value": "INC001"}}]
					}
				}
			}`), nil
		}
		return jsonResponse(200, `{"result":{"data":{"count":0,"list":[]}}}`), nil
	})

	session := &Session{Target: "TARGET_HOST", Token: "token123"}
	results, counts := EnumerateTables(context.Background(), session, []TableCandidate{
		{Table: "incident", Field: "number"},
		{Table: "task", Field: "number"},
	}, 10, 2, client)
	if calls.Load() != 2 {
		t.Fatalf("calls = %d", calls.Load())
	}
	if len(results) != 1 || results[0].Table != "incident" {
		t.Fatalf("results = %#v", results)
	}
	if counts[StatusExposed] != 1 || counts[StatusNotExposed] != 1 || len(counts) != 2 {
		t.Fatalf("counts = %v", counts)
	}
}

func TestLoadTablesFileAndMerge(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tables.json")
	if err := os.WriteFile(path, []byte(`[
		{"table":"task","field":"number","notes":"ignored"},
		{"table":"incident","field":"number"}
	]`), 0644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	loaded, err := LoadTablesFile(path)
	if err != nil {
		t.Fatalf("LoadTablesFile() error = %v", err)
	}
	merged := MergeTableCandidates([]TableCandidate{{Table: "incident", Field: "number"}}, loaded)

	if len(merged) != 2 {
		t.Fatalf("merged = %#v", merged)
	}
	if merged[0] != (TableCandidate{Table: "incident", Field: "number"}) ||
		merged[1] != (TableCandidate{Table: "task", Field: "number"}) {
		t.Fatalf("unexpected merge/sort result: %#v", merged)
	}
}

func TestLoadTablesFileRejectsMissingRequiredFields(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"missing-table.json": `[{"field":"number"}]`,
		"missing-field.json": `[{"table":"incident"}]`,
	} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0644); err != nil {
			t.Fatalf("WriteFile() error = %v", err)
		}
		if _, err := LoadTablesFile(path); err == nil {
			t.Fatalf("expected error for %s", name)
		}
	}
}

func TestEnumerateTablesRespectsConcurrency(t *testing.T) {
	var active int32
	var maxActive int32

	client := fakeClient(func(r *http.Request) (*http.Response, error) {
		now := atomic.AddInt32(&active, 1)
		for {
			max := atomic.LoadInt32(&maxActive)
			if now <= max || atomic.CompareAndSwapInt32(&maxActive, max, now) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		atomic.AddInt32(&active, -1)
		return jsonResponse(200, `{"result":{"data":{"count":0,"list":[]}}}`), nil
	})

	session := &Session{Target: "TARGET_HOST", Token: "token123"}
	EnumerateTables(context.Background(), session, []TableCandidate{
		{Table: "a", Field: "name"},
		{Table: "b", Field: "name"},
		{Table: "c", Field: "name"},
		{Table: "d", Field: "name"},
	}, 10, 2, client)

	if got := atomic.LoadInt32(&maxActive); got > 2 {
		t.Fatalf("max concurrent requests = %d", got)
	}
}

func TestDiscoverTables(t *testing.T) {
	client := fakeClient(func(r *http.Request) (*http.Response, error) {
		if r.URL.Query().Get("t") != "sys_db_object" {
			t.Fatalf("expected table sys_db_object, got %s", r.URL.Query().Get("t"))
		}
		return jsonResponse(200, `{
			"result": {
				"data": {
					"count": 2,
					"list": [
						{"sys_id": "t1", "display_field": {"display_value": "custom_table_a"}},
						{"sys_id": "t2", "display_field": {"display_value": "custom_table_b"}}
					]
				}
			}
		}`), nil
	})

	session := &Session{Target: "TARGET_HOST", Token: "token123"}
	tables, err := DiscoverTables(context.Background(), session, 100, client)
	if err != nil {
		t.Fatalf("DiscoverTables() error = %v", err)
	}
	if len(tables) != 2 {
		t.Fatalf("got %d tables", len(tables))
	}
	if tables[0].Table != "custom_table_a" || tables[0].Field != "name" {
		t.Fatalf("tables[0] = %#v", tables[0])
	}
}

func TestDiscoverTablesRespectsLimit(t *testing.T) {
	client := fakeClient(func(r *http.Request) (*http.Response, error) {
		return jsonResponse(200, `{
			"result": {
				"data": {
					"count": 3,
					"list": [
						{"sys_id": "t1", "display_field": {"display_value": "table_a"}},
						{"sys_id": "t2", "display_field": {"display_value": "table_b"}},
						{"sys_id": "t3", "display_field": {"display_value": "table_c"}}
					]
				}
			}
		}`), nil
	})

	session := &Session{Target: "TARGET_HOST", Token: "token123"}
	tables, _ := DiscoverTables(context.Background(), session, 2, client)
	if len(tables) != 2 {
		t.Fatalf("expected 2 tables (limit), got %d", len(tables))
	}
}

func TestDiscoverTablesGracefulFailure(t *testing.T) {
	client := fakeClient(func(r *http.Request) (*http.Response, error) {
		return jsonResponse(404, ""), nil
	})

	session := &Session{Target: "TARGET_HOST", Token: "token123"}
	tables, err := DiscoverTables(context.Background(), session, 100, client)
	if err == nil {
		t.Fatal("expected the query error, so the caller can record why discovery found nothing")
	}
	if tables != nil {
		t.Fatalf("expected nil tables on 404, got %#v", tables)
	}
}

func TestDiscoverTablesMerge(t *testing.T) {
	discovered := []TableCandidate{
		{Table: "custom_table", Field: "name"},
		{Table: "incident", Field: "name"}, // overlaps with default incident.number on table only
	}
	defaults := []TableCandidate{
		{Table: "incident", Field: "number"},
	}
	merged := MergeTableCandidates(defaults, discovered)

	// Should have 3: incident.number, incident.name, custom_table.name
	if len(merged) != 3 {
		t.Fatalf("expected 3 merged candidates, got %d: %#v", len(merged), merged)
	}
}
