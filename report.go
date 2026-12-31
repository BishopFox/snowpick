package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// ScanReport is the top-level output structure.
type ScanReport struct {
	ScanTime         string         `json:"scan_time"`
	Proxy            string         `json:"proxy"`
	TargetsScanned   int            `json:"targets_scanned"`
	TargetsReachable int            `json:"targets_reachable"`
	WidgetsProbed    int            `json:"widgets_probed"`
	ElapsedMS        int64          `json:"elapsed_ms,omitempty"`
	Findings         []TargetResult `json:"findings"`
}

// TargetResult holds results for a single ServiceNow instance.
type TargetResult struct {
	Target           string               `json:"target"`
	Reachable        bool                 `json:"reachable"`
	TokenObtained    bool                 `json:"token_obtained"`
	StatsDo          bool                 `json:"stats_do"`
	Fingerprint      *InstanceFingerprint `json:"fingerprint,omitempty"`
	Error            string               `json:"error,omitempty"`
	Widgets          []WidgetResult       `json:"widgets,omitempty"`
	TableFindings    []TableResult        `json:"table_findings,omitempty"`
	TableAPIFindings []TableAPIResult     `json:"table_api_findings,omitempty"`
	// Probe counts by status. They are absent when that check did not run.
	TableProbes    map[WidgetStatus]int `json:"table_probes,omitempty"`
	TableAPIProbes map[WidgetStatus]int `json:"table_api_probes,omitempty"`
	// Discovery outcomes. They are absent when discovery was not attempted.
	WidgetDiscovery *Discovery `json:"widget_discovery,omitempty"`
	TableDiscovery  *Discovery `json:"table_discovery,omitempty"`
}

// Discovery records what dynamic discovery returned. Found is 0 with no error
// when the instance answered but returned no rows to the guest session.
type Discovery struct {
	Found int    `json:"found"`
	Error string `json:"error,omitempty"`
}

// BuildReport creates the final report from scan results.
func BuildReport(results []TargetResult, proxy string, widgetCount int) *ScanReport {
	reachable := 0
	for _, r := range results {
		if r.Reachable {
			reachable++
		}
	}
	return &ScanReport{
		ScanTime:         time.Now().UTC().Format(time.RFC3339),
		Proxy:            proxy,
		TargetsScanned:   len(results),
		TargetsReachable: reachable,
		WidgetsProbed:    widgetCount,
		Findings:         results,
	}
}

// HasFindings returns true if any target has exposed widgets, count oracles, or table findings.
func (r *ScanReport) HasFindings() bool {
	for _, t := range r.Findings {
		if len(t.TableFindings) > 0 || len(t.TableAPIFindings) > 0 {
			return true
		}
		for _, w := range t.Widgets {
			if w.Status == StatusExposed || w.Status == StatusCountOracle {
				return true
			}
		}
	}
	return false
}

// HasScanErrors returns true if one or more targets could not be tested.
func (r *ScanReport) HasScanErrors() bool {
	for _, t := range r.Findings {
		if !t.Reachable || t.Error != "" {
			return true
		}
	}
	return false
}

// WriteJSON writes the report as JSON to the given path. When path is empty,
// it writes to stdout only if stdout is piped (not a terminal). Use -output
// to save JSON when running interactively.
func WriteJSON(report *ScanReport, path string) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}

	if path == "" {
		// Skip JSON dump when stdout is a terminal. The summary is enough.
		if fi, err := os.Stdout.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			return nil
		}
		_, err = os.Stdout.Write(append(data, '\n'))
		return err
	}

	return os.WriteFile(path, append(data, '\n'), 0644)
}

// --- Summary output ---

// targetScore computes a sort key for ranking targets by severity.
// Higher = worse. PII/credentials weight heavily.
func targetScore(t *TargetResult) int {
	score := 0
	for _, w := range t.Widgets {
		score += findingScore(w.Status, w.RecordCount, w.Hints)
	}
	for _, table := range t.TableFindings {
		score += findingScore(table.Status, table.Count, table.Hints)
	}
	for _, api := range t.TableAPIFindings {
		score += findingScore(api.Status, api.RecordCount, api.Hints)
	}
	return score
}

func findingScore(status WidgetStatus, count int, hints []Hint) int {
	switch status {
	case StatusExposed:
		return count + hintWeight(hints)*count
	case StatusCountOracle:
		return count / 2
	default:
		return 0
	}
}

func hintWeight(hints []Hint) int {
	w := 0
	for _, c := range hints {
		switch c.Category {
		case ImpactPII:
			w += 10
		case ImpactCredentials:
			w += 20
		case ImpactInfrastructure:
			w += 2
		case ImpactOperations:
			w += 1
		}
	}
	return w
}

// vectorStat tracks aggregate exposure across targets for a single attack vector.
type vectorStat struct {
	Name         string
	TargetCount  int
	TotalRecords int
}

// PrintSummary writes a severity-ranked human-readable summary to stderr.
func PrintSummary(report *ScanReport, elapsed time.Duration) {
	fmt.Fprintln(os.Stderr)

	// Partition targets.
	var exposed, clean, unreachable, noToken []TargetResult
	for _, t := range report.Findings {
		if !t.Reachable {
			unreachable = append(unreachable, t)
			continue
		}
		if !t.TokenObtained {
			noToken = append(noToken, t)
			continue
		}
		if targetHasFindings(&t) {
			exposed = append(exposed, t)
		} else {
			clean = append(clean, t)
		}
	}

	// Sort exposed targets by severity score descending.
	sort.Slice(exposed, func(i, j int) bool {
		return targetScore(&exposed[i]) > targetScore(&exposed[j])
	})

	// --- Header ---
	fmt.Fprintf(os.Stderr, "%s\n", bold("RESULTS"))
	fmt.Fprintf(os.Stderr, "%s targets scanned in %s | %s reachable | %s with findings\n",
		bold(fmt.Sprintf("%d", report.TargetsScanned)),
		elapsed.Round(time.Millisecond),
		bold(fmt.Sprintf("%d", report.TargetsReachable)),
		red(fmt.Sprintf("%d", len(exposed))))
	fmt.Fprintln(os.Stderr)

	// --- Exposed targets (severity-ranked) ---
	if len(exposed) > 0 {
		for _, t := range exposed {
			topCats := targetTopCategories(&t)

			versionTag := ""
			if t.Fingerprint != nil && t.Fingerprint.Version != "" {
				versionTag = " " + dim("["+t.Fingerprint.Version+"]")
			}
			statsTag := ""
			if t.StatsDo {
				statsTag = " " + yellow("[stats.do]")
			}

			fmt.Fprintf(os.Stderr, "  %s %s  %s%s%s%s\n",
				red("EXPOSED"),
				bold(t.Target),
				targetExposureSummary(&t),
				topCats,
				versionTag,
				statsTag)

			// Widget findings.
			for _, w := range t.Widgets {
				switch w.Status {
				case StatusExposed:
					fmt.Fprintf(os.Stderr, "    %s %-24s %s\n",
						cyan("|"),
						w.Name,
						findingCountSummary(w.Status, w.RecordCount, w.SampleCount, w.Hints))
					// Show up to 3 sample titles inline.
					limit := 3
					if len(w.Samples) < limit {
						limit = len(w.Samples)
					}
					for i := 0; i < limit; i++ {
						title := w.Samples[i].Title
						if title == "" {
							title = w.Samples[i].Snippet
						}
						if len(title) > 60 {
							title = title[:57] + "..."
						}
						if title != "" {
							fmt.Fprintf(os.Stderr, "    %s   %s\n", dim("|"), dim(title))
						}
					}
				case StatusCountOracle:
					fmt.Fprintf(os.Stderr, "    %s %-24s %s\n",
						cyan("|"),
						w.Name,
						findingCountSummary(w.Status, w.RecordCount, w.SampleCount, w.Hints))
				}
			}

			// Table findings.
			for _, table := range t.TableFindings {
				if table.Status != StatusExposed && table.Status != StatusCountOracle {
					continue
				}
				fmt.Fprintf(os.Stderr, "    %s %-24s %s\n",
					cyan("|"),
					table.Table+"."+table.Field,
					findingCountSummary(table.Status, table.Count, table.SampleCount, table.Hints))
			}

			// Table API findings.
			for _, api := range t.TableAPIFindings {
				if api.Status != StatusExposed && api.Status != StatusCountOracle {
					continue
				}
				fmt.Fprintf(os.Stderr, "    %s %s %-19s %s\n",
					cyan("|"),
					yellow("[API]"),
					api.Table,
					findingCountSummary(api.Status, api.RecordCount, api.SampleCount, api.Hints))
			}
			fmt.Fprintln(os.Stderr)
		}
	}

	// --- Clean / unreachable / no-token (collapsed) ---
	if len(clean) > 0 {
		names := make([]string, len(clean))
		for i, t := range clean {
			names[i] = t.Target
		}
		fmt.Fprintf(os.Stderr, "  %s %d targets clean: %s\n",
			green("CLEAN"),
			len(clean),
			dim(strings.Join(names, ", ")))
	}
	if len(noToken) > 0 {
		names := make([]string, len(noToken))
		for i, t := range noToken {
			names[i] = t.Target
		}
		fmt.Fprintf(os.Stderr, "  %s %d targets (bootstrap failed): %s\n",
			dim("SKIP"),
			len(noToken),
			dim(strings.Join(names, ", ")))
	}
	if len(unreachable) > 0 {
		names := make([]string, len(unreachable))
		for i, t := range unreachable {
			names[i] = t.Target
		}
		fmt.Fprintf(os.Stderr, "  %s %d targets unreachable: %s\n",
			dim("DOWN"),
			len(unreachable),
			dim(strings.Join(names, ", ")))
	}
	fmt.Fprintln(os.Stderr)

	// --- Attack surface heatmap: aggregate vector stats ---
	if len(exposed) > 0 {
		vectors := buildVectorStats(exposed)
		if len(vectors) > 0 {
			fmt.Fprintf(os.Stderr, "%s\n", bold("ATTACK SURFACE"))
			for _, v := range vectors {
				bar := repeatChar('#', barLen(v.TotalRecords, vectors[0].TotalRecords, 20))
				fmt.Fprintf(os.Stderr, "  %-28s %s %s across %d target%s\n",
					v.Name,
					red(bar),
					fmtCount(v.TotalRecords, nil),
					v.TargetCount,
					plural(v.TargetCount))
			}
			fmt.Fprintln(os.Stderr)
		}

		// Hint breakdown.
		catStats := buildCategoryStats(exposed)
		if len(catStats) > 0 {
			fmt.Fprintf(os.Stderr, "%s\n", bold("DATA CLASSIFICATION"))
			for _, cs := range catStats {
				label := categoryLabel(cs.cat)
				fmt.Fprintf(os.Stderr, "  %s  %d finding%s across %d target%s\n",
					label,
					cs.findingCount,
					plural(cs.findingCount),
					cs.targetCount,
					plural(cs.targetCount))
			}
			fmt.Fprintln(os.Stderr)
		}
	}
}

func hintTags(hints []Hint) string {
	if len(hints) == 0 {
		return ""
	}
	var tags []string
	for _, h := range hints {
		tags = append(tags, hintTag(h))
	}
	return " " + strings.Join(tags, " ")
}

func hintTag(h Hint) string {
	if h.Category == ImpactReviewRequired {
		return yellow("[review_required]")
	}
	label := string(h.Category) + ":" + h.Basis
	switch h.Category {
	case ImpactPII, ImpactCredentials:
		return red("[" + label + "]")
	case ImpactInfrastructure:
		return yellow("[" + label + "]")
	case ImpactOperations:
		return dim("[" + label + "]")
	default:
		return "[" + label + "]"
	}
}

func findingCountSummary(status WidgetStatus, total, sampled int, hints []Hint) string {
	if status == StatusCountOracle {
		return fmt.Sprintf("%s records %s%s", fmtCount(total, hints), yellow("[blind oracle]"), hintTags(hints))
	}
	return fmtCountSampled(total, sampled, hints) + hintTags(hints)
}

func categoryLabel(cat ImpactCategory) string {
	switch cat {
	case ImpactPII:
		return red(fmt.Sprintf("%-18s", "PII"))
	case ImpactCredentials:
		return red(fmt.Sprintf("%-18s", "CREDENTIALS"))
	case ImpactInfrastructure:
		return yellow(fmt.Sprintf("%-18s", "INFRASTRUCTURE"))
	case ImpactOperations:
		return fmt.Sprintf("%-18s", "OPERATIONS")
	default:
		return fmt.Sprintf("%-18s", string(cat))
	}
}

type targetRecordTotals struct {
	exposed   int
	countOnly int
}

func targetRecords(t *TargetResult) targetRecordTotals {
	var totals targetRecordTotals
	for _, w := range t.Widgets {
		switch w.Status {
		case StatusExposed:
			totals.exposed += w.RecordCount
		case StatusCountOracle:
			totals.countOnly += w.RecordCount
		}
	}
	for _, table := range t.TableFindings {
		switch table.Status {
		case StatusExposed:
			totals.exposed += table.Count
		case StatusCountOracle:
			totals.countOnly += table.Count
		}
	}
	for _, api := range t.TableAPIFindings {
		switch api.Status {
		case StatusExposed:
			totals.exposed += api.RecordCount
		case StatusCountOracle:
			totals.countOnly += api.RecordCount
		}
	}
	return totals
}

func targetExposureSummary(t *TargetResult) string {
	totals := targetRecords(t)
	switch {
	case totals.exposed > 0 && totals.countOnly > 0:
		return fmt.Sprintf("%s records, %s count-only", fmtCount(totals.exposed, nil), fmtCount(totals.countOnly, nil))
	case totals.exposed > 0:
		return fmt.Sprintf("%s records", fmtCount(totals.exposed, nil))
	case totals.countOnly > 0:
		return fmt.Sprintf("%s count-only records", fmtCount(totals.countOnly, nil))
	default:
		return "0 records"
	}
}

// targetTopCategories returns formatted hint tags for the target's most significant categories.
func targetTopCategories(t *TargetResult) string {
	best := map[ImpactCategory]string{} // category -> best basis
	addHints := func(status WidgetStatus, hints []Hint) {
		if status != StatusExposed {
			return
		}
		for _, h := range hints {
			if h.Category == ImpactReviewRequired {
				continue // skip review_required in top-level summary
			}
			cur := best[h.Category]
			if cur == "" || h.Basis == "observed" {
				best[h.Category] = h.Basis
			}
		}
	}
	for _, w := range t.Widgets {
		addHints(w.Status, w.Hints)
	}
	for _, table := range t.TableFindings {
		addHints(table.Status, table.Hints)
	}
	for _, api := range t.TableAPIFindings {
		addHints(api.Status, api.Hints)
	}
	if len(best) == 0 {
		return ""
	}
	var tags []string
	for _, cat := range []ImpactCategory{ImpactPII, ImpactCredentials, ImpactInfrastructure, ImpactOperations} {
		basis, ok := best[cat]
		if !ok {
			continue
		}
		tags = append(tags, hintTag(Hint{Category: cat, Basis: basis}))
	}
	return " " + strings.Join(tags, " ")
}

// buildVectorStats aggregates exposure by attack vector across all exposed targets.
func buildVectorStats(targets []TargetResult) []vectorStat {
	stats := map[string]*vectorStat{}

	for _, t := range targets {
		seen := map[string]bool{}
		for _, w := range t.Widgets {
			if w.Status != StatusExposed && w.Status != StatusCountOracle {
				continue
			}
			name := w.Name
			if w.Status == StatusCountOracle {
				name += " [blind oracle]"
			}
			if stats[name] == nil {
				stats[name] = &vectorStat{Name: name}
			}
			stats[name].TotalRecords += w.RecordCount
			if !seen[name] {
				stats[name].TargetCount++
				seen[name] = true
			}
		}
		for _, table := range t.TableFindings {
			name := "table:" + table.Table + "." + table.Field
			if table.Status == StatusCountOracle {
				name += " [blind oracle]"
			}
			if stats[name] == nil {
				stats[name] = &vectorStat{Name: name}
			}
			stats[name].TotalRecords += table.Count
			if !seen[name] {
				stats[name].TargetCount++
				seen[name] = true
			}
		}
		for _, api := range t.TableAPIFindings {
			name := "api:" + api.Table
			if api.Status == StatusCountOracle {
				name += " [blind oracle]"
			}
			if stats[name] == nil {
				stats[name] = &vectorStat{Name: name}
			}
			stats[name].TotalRecords += api.RecordCount
			if !seen[name] {
				stats[name].TargetCount++
				seen[name] = true
			}
		}
	}

	var out []vectorStat
	for _, v := range stats {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].TotalRecords > out[j].TotalRecords
	})
	// Cap at top 10 vectors.
	if len(out) > 10 {
		out = out[:10]
	}
	return out
}

type catStat struct {
	cat          ImpactCategory
	targetCount  int
	findingCount int
}

// buildCategoryStats aggregates hint counts across exposed targets.
func buildCategoryStats(targets []TargetResult) []catStat {
	type counter struct {
		targets  map[string]bool
		findings int
	}
	stats := map[ImpactCategory]*counter{}

	add := func(target string, status WidgetStatus, cls []Hint) {
		if status != StatusExposed {
			return
		}
		for _, c := range cls {
			if stats[c.Category] == nil {
				stats[c.Category] = &counter{targets: map[string]bool{}}
			}
			stats[c.Category].targets[target] = true
			stats[c.Category].findings++
		}
	}

	for _, t := range targets {
		for _, w := range t.Widgets {
			add(t.Target, w.Status, w.Hints)
		}
		for _, table := range t.TableFindings {
			add(t.Target, table.Status, table.Hints)
		}
		for _, api := range t.TableAPIFindings {
			add(t.Target, api.Status, api.Hints)
		}
	}

	// Ordered by severity: pii, credentials, infrastructure, operations.
	var out []catStat
	for _, cat := range []ImpactCategory{ImpactPII, ImpactCredentials, ImpactInfrastructure, ImpactOperations} {
		if s, ok := stats[cat]; ok {
			out = append(out, catStat{
				cat:          cat,
				targetCount:  len(s.targets),
				findingCount: s.findings,
			})
		}
	}
	return out
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func barLen(value, max, width int) int {
	if max == 0 {
		return 0
	}
	n := (value * width) / max
	if n < 1 && value > 0 {
		n = 1
	}
	return n
}

func repeatChar(ch byte, n int) string {
	if n <= 0 {
		return ""
	}
	b := make([]byte, n)
	for i := range b {
		b[i] = ch
	}
	return string(b)
}
