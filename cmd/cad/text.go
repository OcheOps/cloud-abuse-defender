package main

import (
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
)

// Output formats.
const (
	formatJSON = "json"
	formatText = "text"
)

func addFormatFlag(fs *flag.FlagSet) *string {
	return fs.String("format", formatJSON, `output format: "json" (complete, for tools) or "text" (a short summary for people)`)
}

func validFormat(f string) bool { return f == formatJSON || f == formatText }

// topEvidence names the strongest contributors, strongest first.
func topEvidence(names []string, weights []float64, n int) string {
	idx := make([]int, len(names))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return weights[idx[a]] > weights[idx[b]] })
	if len(idx) > n {
		idx = idx[:n]
	}
	parts := make([]string, len(idx))
	for i, j := range idx {
		parts[i] = names[j]
	}
	out := strings.Join(parts, ", ")
	if len(names) > n {
		out += fmt.Sprintf(" (+%d more)", len(names)-n)
	}
	return out
}

// shortPrincipal keeps the readable end of an ARN: "user/ci-deploy".
func shortPrincipal(p string) string {
	if i := strings.LastIndex(p, ":"); i >= 0 && strings.HasPrefix(p, "arn:") {
		return p[i+1:]
	}
	return p
}

func decisionText(df detectedFinding) (decision, cost string) {
	decision, cost = "-", "-"
	if d := df.Decision; d != nil {
		decision = string(d.Action)
		if d.Action == "alert" && strings.Contains(d.Reason, "unreliable") {
			decision = "alert (forecast unreliable)"
		}
		cost = fmt.Sprintf("$%.2f/h", df.HourlyCostUSD)
	}
	return decision, cost
}

func writeDetectText(w io.Writer, out detectOutput) error {
	var b strings.Builder
	switch n := len(out.Findings); n {
	case 0:
		b.WriteString("No findings.\n")
	case 1:
		b.WriteString("1 finding, highest confidence first.\n")
	default:
		fmt.Fprintf(&b, "%d findings, highest confidence first.\n", n)
	}
	if len(out.Findings) > 0 {
		b.WriteString("\n")
		tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "CONFIDENCE\tDECISION\tCOST\tPRINCIPAL\tINCIDENT")
		for _, df := range out.Findings {
			decision, cost := decisionText(df)
			fmt.Fprintf(tw, "%.1f\t%s\t%s\t%s\t%s\n", df.Confidence, decision, cost, shortPrincipal(df.Principal), df.IncidentID)
		}
		tw.Flush()
		for _, df := range out.Findings {
			names := make([]string, len(df.Contributors))
			weights := make([]float64, len(df.Contributors))
			for i, c := range df.Contributors {
				names[i], weights[i] = c.Name, c.Weight
			}
			fmt.Fprintf(&b, "\n%s  %s\n", df.IncidentID, df.Principal)
			fmt.Fprintf(&b, "  evidence: %s\n", topEvidence(names, weights, 4))
			fmt.Fprintf(&b, "  activity: %s to %s, %d %s, regions %s\n",
				df.First.UTC().Format("2006-01-02 15:04Z"), df.Last.UTC().Format("2006-01-02 15:04Z"), df.EventCount, plural(df.EventCount, "event", "events"), joinOr(df.Regions, "-"))
			if len(df.LinkedPrincipals) > 0 {
				fmt.Fprintf(&b, "  created identities: %s\n", strings.Join(df.LinkedPrincipals, ", "))
			}
			if d := df.Decision; d != nil {
				fmt.Fprintf(&b, "  decision: %s (%s)\n", d.Action, d.Reason)
				for _, warn := range d.ForecastWarnings {
					fmt.Fprintf(&b, "  warning: %s\n", warn)
				}
			}
		}
	}
	if len(out.Suppressed) > 0 {
		total := 0
		for _, h := range out.Suppressed {
			total += h.Events
		}
		fmt.Fprintf(&b, "\nSuppressed %d indicator(s) on %d event(s) by rule; see the JSON output for details.\n", len(out.Suppressed), total)
	}
	writeNotificationsText(&b, out.Notifications)
	if out.EvidenceHead != nil {
		fmt.Fprintf(&b, "\nEvidence log: %d records, head %s\n", out.EvidenceHead.Records, out.EvidenceHead.Hash)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func writeHostText(w io.Writer, out hostScanOutput) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Host %s, snapshot taken %s: ", joinOr([]string{out.Host}, "(unnamed)"), out.CollectedAt.UTC().Format("2006-01-02 15:04Z"))
	if len(out.Findings) == 0 {
		b.WriteString("no suspicious processes.\n")
	} else {
		fmt.Fprintf(&b, "%d suspicious process(es).\n\n", len(out.Findings))
		tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "CONFIDENCE\tPID\tPROCESS\tCPU\tEVIDENCE")
		for _, f := range out.Findings {
			names := make([]string, len(f.Contributors))
			weights := make([]float64, len(f.Contributors))
			for i, c := range f.Contributors {
				names[i], weights[i] = string(c.Indicator), c.Weight
			}
			fmt.Fprintf(tw, "%.1f\t%d\t%s\t%.0f%%\t%s\n", f.Confidence, f.PID, f.Name, f.CPUPercent, topEvidence(names, weights, 3))
		}
		tw.Flush()
	}
	writeNotificationsText(&b, out.Notifications)
	if out.EvidenceHead != nil {
		fmt.Fprintf(&b, "\nEvidence log: %d records, head %s\n", out.EvidenceHead.Records, out.EvidenceHead.Hash)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func writeNotificationsText(b *strings.Builder, notes []notification) {
	if len(notes) == 0 {
		return
	}
	counts := map[string]int{}
	var failures []string
	for _, n := range notes {
		counts[n.Status]++
		if n.Status == "failed" {
			failures = append(failures, fmt.Sprintf("  failed for %s: %s", n.Principal, n.Error))
		}
	}
	statuses := make([]string, 0, len(counts))
	for s := range counts {
		statuses = append(statuses, s)
	}
	sort.Strings(statuses)
	parts := make([]string, len(statuses))
	for i, s := range statuses {
		parts[i] = fmt.Sprintf("%d %s", counts[s], s)
	}
	fmt.Fprintf(b, "\nAlerts: %s\n", strings.Join(parts, ", "))
	for _, f := range failures {
		b.WriteString(f + "\n")
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func joinOr(vals []string, empty string) string {
	var kept []string
	for _, v := range vals {
		if v != "" {
			kept = append(kept, v)
		}
	}
	if len(kept) == 0 {
		return empty
	}
	return strings.Join(kept, ", ")
}
