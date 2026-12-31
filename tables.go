package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
)

const simpleListWidgetID = "widget-simple-list"

type TableCandidate struct {
	Table string `json:"table"`
	Field string `json:"field"`
}

type TableResult struct {
	Table          string        `json:"table"`
	Field          string        `json:"field"`
	Status         WidgetStatus  `json:"status"`
	Count          int           `json:"count"`
	SampleCount    int           `json:"sample_count,omitempty"`
	EvidenceFields []string      `json:"evidence_fields,omitempty"`
	Samples        []TableSample `json:"samples,omitempty"`
	Hints          []Hint        `json:"hints,omitempty"`
	Reproduction   *Reproduction `json:"reproduction,omitempty"`
	Error          string        `json:"error,omitempty"`
}

type TableSample struct {
	SysID        string `json:"sys_id,omitempty"`
	DisplayValue string `json:"display_value,omitempty"`
}

type simpleListResponse struct {
	Result struct {
		InvalidToken bool `json:"invalid_token"`
		Data         struct {
			Count int              `json:"count"`
			List  []map[string]any `json:"list"`
		} `json:"data"`
	} `json:"result"`
}

var DefaultTableCandidates = []TableCandidate{
	{Table: "cmdb_model", Field: "name"},
	{Table: "cmn_department", Field: "app_name"},
	{Table: "kb_knowledge", Field: "text"},
	{Table: "licensable_app", Field: "app_name"},
	{Table: "alm_asset", Field: "display_name"},
	{Table: "sys_attachment", Field: "file_name"},
	{Table: "sys_attachment_doc", Field: "data"},
	{Table: "oauth_entity", Field: "name"},
	{Table: "cmn_cost_center", Field: "name"},
	{Table: "sc_cat_item", Field: "name"},
	{Table: "sn_admin_center_application", Field: "name"},
	{Table: "cmn_company", Field: "name"},
	{Table: "customer_account", Field: "name"},
	{Table: "sys_email_attachment", Field: "email"},
	{Table: "sys_email_attachment", Field: "attachment"},
	{Table: "cmn_notif_device", Field: "email_address"},
	{Table: "sys_portal_page", Field: "display_name"},
	{Table: "incident", Field: "short_description"},
	{Table: "work_order", Field: "number"},
	{Table: "incident", Field: "number"},
	{Table: "sn_customerservice_case", Field: "number"},
	{Table: "task", Field: "number"},
	{Table: "customer_project", Field: "number"},
	{Table: "customer_project_task", Field: "number"},
	{Table: "sys_user", Field: "name"},
	{Table: "customer_contact", Field: "name"},
}

// DiscoverTables queries sys_db_object via widget-simple-list to enumerate all
// table names on the instance, then creates baseline TableCandidate entries.
// A query error is returned so the caller can record why discovery found nothing.
func DiscoverTables(ctx context.Context, session *Session, limit int, client *http.Client) ([]TableCandidate, error) {
	candidate := TableCandidate{Table: "sys_db_object", Field: "name"}
	wr, _, err := querySimpleList(ctx, session, candidate, client)
	if err != nil {
		return nil, err
	}
	if wr.Result.InvalidToken {
		return nil, errors.New("invalid_token response")
	}

	var candidates []TableCandidate
	for _, item := range wr.Result.Data.List {
		name := nestedDisplayValue(item["display_field"])
		if name == "" {
			name = valueString(item["sys_id"])
		}
		if name == "" {
			continue
		}
		// Use "name" as the default field — the most common display field across tables.
		candidates = append(candidates, TableCandidate{Table: name, Field: "name"})
		if limit > 0 && len(candidates) >= limit {
			break
		}
	}
	return candidates, nil
}

func LoadTablesFile(path string) ([]TableCandidate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading tables file: %w", err)
	}

	var candidates []TableCandidate
	if err := json.Unmarshal(data, &candidates); err != nil {
		return nil, fmt.Errorf("parsing tables file: %w", err)
	}

	for i, candidate := range candidates {
		if strings.TrimSpace(candidate.Table) == "" {
			return nil, fmt.Errorf("tables file entry %d missing table", i)
		}
		if strings.TrimSpace(candidate.Field) == "" {
			return nil, fmt.Errorf("tables file entry %d missing field", i)
		}
		candidates[i].Table = strings.TrimSpace(candidate.Table)
		candidates[i].Field = strings.TrimSpace(candidate.Field)
	}

	return candidates, nil
}

func MergeTableCandidates(base, extra []TableCandidate) []TableCandidate {
	byPair := make(map[string]TableCandidate, len(base)+len(extra))
	for _, candidate := range append(append([]TableCandidate{}, base...), extra...) {
		if candidate.Table == "" || candidate.Field == "" {
			continue
		}
		byPair[candidate.Table+"\x00"+candidate.Field] = candidate
	}

	out := make([]TableCandidate, 0, len(byPair))
	for _, candidate := range byPair {
		out = append(out, candidate)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Table == out[j].Table {
			return out[i].Field < out[j].Field
		}
		return out[i].Table < out[j].Table
	})
	return out
}

// EnumerateTables returns the exposed and count-only tables, plus how many
// probes ended in each status. The counts let a reader tell "nothing exposed"
// apart from "the probes failed".
func EnumerateTables(ctx context.Context, session *Session, candidates []TableCandidate, sampleCount, concurrency int, client *http.Client) ([]TableResult, map[WidgetStatus]int) {
	if concurrency < 1 {
		concurrency = 1
	}

	allResults := make([]*TableResult, len(candidates))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for i, candidate := range candidates {
		wg.Add(1)
		go func(idx int, c TableCandidate) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			allResults[idx] = ProbeTable(ctx, session, c, sampleCount, client)
		}(i, candidate)
	}
	wg.Wait()

	results := make([]TableResult, 0)
	counts := map[WidgetStatus]int{}
	for _, result := range allResults {
		counts[result.Status]++
		if result.Status == StatusExposed || result.Status == StatusCountOracle {
			results = append(results, *result)
		}
	}
	return results, counts
}

func ProbeTable(ctx context.Context, session *Session, candidate TableCandidate, sampleCount int, client *http.Client) *TableResult {
	result := &TableResult{
		Table: candidate.Table,
		Field: candidate.Field,
	}

	wr, statusCode, err := querySimpleList(ctx, session, candidate, client)
	if err != nil {
		if errors.Is(err, errWidgetNotFound) {
			result.Status = StatusWidgetMissing
			return result
		}
		result.Status = StatusError
		result.Error = err.Error()
		return result
	}
	if wr.Result.InvalidToken {
		result.Status = StatusTokenError
		result.Error = "invalid_token response"
		return result
	}

	evidenceFields := evidenceFields(wr.Result.Data.List)
	if wr.Result.Data.Count > 0 && len(wr.Result.Data.List) > 0 && len(evidenceFields) > 0 {
		result.Status = StatusExposed
		result.Count = wr.Result.Data.Count
		result.Samples = tableSamples(wr.Result.Data.List, sampleCount)
		result.SampleCount = len(result.Samples)
		result.EvidenceFields = evidenceFields
		result.Reproduction = BuildTableReproduction(session, candidate, statusCode)
		return result
	}

	if wr.Result.Data.Count > 0 {
		result.Status = StatusCountOracle
		result.Count = wr.Result.Data.Count
		result.Error = "count without evidence — blind extraction may be possible"
		repro := BuildTableReproduction(session, candidate, statusCode)
		if repro != nil {
			repro.OracleHint = BuildOracleHint(session, simpleListWidgetID+"?t="+candidate.Table+"&f="+candidate.Field)
		}
		result.Reproduction = repro
		return result
	}
	result.Status = StatusNotExposed
	return result
}

func querySimpleList(ctx context.Context, session *Session, candidate TableCandidate, client *http.Client) (*simpleListResponse, int, error) {
	req, _, err := buildTableRequest(ctx, session, candidate)
	if err != nil {
		return nil, 0, err
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("simple-list request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == 404 {
		return nil, resp.StatusCode, errWidgetNotFound
	}
	if resp.StatusCode != 200 && resp.StatusCode != 201 {
		return nil, resp.StatusCode, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("reading body: %w", err)
	}

	var wr simpleListResponse
	if err := json.Unmarshal(body, &wr); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("parsing JSON: %w (first 200 bytes: %s)", err, truncate(string(body), 200))
	}

	return &wr, resp.StatusCode, nil
}

func buildTableRequest(ctx context.Context, session *Session, candidate TableCandidate) (*http.Request, string, error) {
	u := url.URL{
		Scheme: "https",
		Host:   session.Target,
		Path:   "/api/now/sp/widget/" + simpleListWidgetID,
	}
	q := u.Query()
	q.Set("t", candidate.Table)
	q.Set("f", candidate.Field)
	u.RawQuery = q.Encode()

	payload := "{}"
	req, err := http.NewRequestWithContext(ctx, "POST", u.String(), bytes.NewBufferString(payload))
	if err != nil {
		return nil, "", fmt.Errorf("creating request: %w", err)
	}

	setHeaders(req)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-UserToken", session.Token)

	for _, c := range session.Cookies {
		req.AddCookie(c)
	}

	return req, payload, nil
}

func BuildTableReproduction(session *Session, candidate TableCandidate, statusCode int) *Reproduction {
	req, payload, err := buildTableRequest(context.Background(), session, candidate)
	if err != nil {
		return nil
	}

	headers := reproductionHeaders(req, session.Cookies)

	return &Reproduction{
		Method:     req.Method,
		URL:        req.URL.String(),
		Headers:    headers,
		Body:       payload,
		StatusCode: statusCode,
		Curl:       curlCommand(req.Method, req.URL.String(), headers, payload),
	}
}

func tableSamples(records []map[string]any, limit int) []TableSample {
	if limit > len(records) || limit < 1 {
		limit = len(records)
	}
	samples := make([]TableSample, 0, limit)
	for _, record := range records[:limit] {
		sample := TableSample{
			SysID:        valueString(record["sys_id"]),
			DisplayValue: nestedDisplayValue(record["display_field"]),
		}
		if sample.DisplayValue == "" {
			sample.DisplayValue = firstDisplayValue(record)
		}
		samples = append(samples, sample)
	}
	return samples
}

func valueString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case map[string]any:
		if value, ok := x["value"].(string); ok {
			return value
		}
		if value, ok := x["display_value"].(string); ok {
			return value
		}
	}
	return ""
}

func nestedDisplayValue(v any) string {
	if m, ok := v.(map[string]any); ok {
		if displayValue, ok := m["display_value"].(string); ok {
			return displayValue
		}
	}
	return ""
}

func firstDisplayValue(record map[string]any) string {
	values := make([]string, 0)
	collectDisplayValues(record, &values)
	sort.Strings(values)
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func collectDisplayValues(value any, out *[]string) {
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			if key == "display_value" {
				if s, ok := child.(string); ok && strings.TrimSpace(s) != "" {
					*out = append(*out, s)
				}
				continue
			}
			collectDisplayValues(child, out)
		}
	case []any:
		for _, child := range v {
			collectDisplayValues(child, out)
		}
	}
}
