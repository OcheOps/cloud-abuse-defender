package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/OcheOps/cloud-abuse-defender/internal/alert"
	"github.com/OcheOps/cloud-abuse-defender/internal/cloudwatch"
	"github.com/OcheOps/cloud-abuse-defender/internal/cost"
	"github.com/OcheOps/cloud-abuse-defender/internal/detect"
	"github.com/OcheOps/cloud-abuse-defender/internal/evidence"
	"github.com/OcheOps/cloud-abuse-defender/internal/host"
	"github.com/OcheOps/cloud-abuse-defender/internal/incident"
	"github.com/OcheOps/cloud-abuse-defender/internal/policy"
)

var now = time.Date(2026, 11, 4, 11, 0, 0, 0, time.UTC)

const (
	exampleUsage   = "../../examples/usage.example.json"
	examplePricing = "../../examples/pricing.example.json"
)

func TestRunDefaultsAlertOnly(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(nil, &out, &errOut, now); code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, errOut.String())
	}
	var d policy.Decision
	if err := json.Unmarshal(out.Bytes(), &d); err != nil {
		t.Fatalf("invalid JSON %q: %v", out.String(), err)
	}
	if d.Action != policy.Alert || d.EligibleForContainment || d.ProjectedCostUSD != 600 {
		t.Fatalf("unexpected decision: %+v", d)
	}
}

func TestRunAllowContainment(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"-allow-containment"}, &out, &errOut, now); code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, errOut.String())
	}
	var d policy.Decision
	if err := json.Unmarshal(out.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.Action != policy.RecommendContainment || !d.EligibleForContainment {
		t.Fatalf("unexpected decision: %+v", d)
	}
}

func TestRunErrors(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"invalid input", []string{"-confidence", "101"}, "threat_confidence"},
		{"zero gates", []string{"-threshold", "0"}, "threshold_usd"},
		{"unknown flag", []string{"-nope"}, "flag provided but not defined"},
		{"unknown command", []string{"extra"}, `unknown command "extra"`},
		{"positional args", []string{"-hours", "1", "extra"}, "unexpected arguments"},
		{"usage without pricing", []string{"-usage", exampleUsage}, "must be used together"},
		{"pricing without usage", []string{"-pricing", examplePricing}, "must be used together"},
		{"rate with usage", []string{"-usage", exampleUsage, "-pricing", examplePricing, "-hourly-rate", "5"}, "cannot be combined"},
		{"missing usage file", []string{"-usage", "nope.json", "-pricing", examplePricing}, "nope.json"},
		{"invalid usage file", []string{"-usage", examplePricing, "-pricing", examplePricing}, "invalid cost input"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := run(tt.args, &out, &errOut, now); code != 2 {
				t.Fatalf("exit %d, want 2", code)
			}
			if out.Len() != 0 {
				t.Fatalf("unexpected stdout: %s", out.String())
			}
			if !strings.Contains(errOut.String(), tt.wantErr) {
				t.Fatalf("stderr %q missing %q", errOut.String(), tt.wantErr)
			}
		})
	}
}

func runUsage(t *testing.T, extra ...string) estimateOutput {
	t.Helper()
	var out, errOut bytes.Buffer
	args := append([]string{"-usage", exampleUsage, "-pricing", examplePricing}, extra...)
	if code := run(args, &out, &errOut, now); code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, errOut.String())
	}
	var got estimateOutput
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("invalid JSON %q: %v", out.String(), err)
	}
	return got
}

func TestRunUsageDerivesRate(t *testing.T) {
	got := runUsage(t, "-allow-containment")
	if got.Estimate.HourlyCostUSD != 56 || got.Estimate.PricingVersion != "example-2026-11" {
		t.Fatalf("unexpected estimate: %+v", got.Estimate)
	}
	if got.Decision.ProjectedCostUSD != 56*24 || got.Decision.Action != policy.RecommendContainment {
		t.Fatalf("unexpected decision: %+v", got.Decision)
	}
}

func TestRunUsageStalePricingDegrades(t *testing.T) {
	got := runUsage(t, "-allow-containment", "-max-pricing-age", "1h")
	if got.Decision.Action != policy.Alert || got.Decision.Reason != policy.ReasonDegradedForecast {
		t.Fatalf("stale pricing must degrade to alert-only: %+v", got.Decision)
	}
	if len(got.Decision.ForecastWarnings) != 1 || len(got.Estimate.Warnings) != 1 {
		t.Fatalf("warnings not reported: %+v", got)
	}
}

func TestRunUsageUnpricedModelDegrades(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "usage.json")
	doc := `{"region":"us-east-1","window_start":"2026-11-04T10:00:00Z","window_end":"2026-11-04T11:00:00Z",
		"models":[{"model_id":"unknown.model","input_tokens":999999999,"output_tokens":0}]}`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"-usage", path, "-pricing", examplePricing, "-allow-containment"}, &out, &errOut, now); code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, errOut.String())
	}
	var got estimateOutput
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Decision.Action != policy.Alert || got.Decision.Reason != policy.ReasonDegradedForecast {
		t.Fatalf("unpriced usage must degrade to alert-only: %+v", got.Decision)
	}
}

const incidentLog = "../../internal/cloudtrail/testdata/incident.json"

func runCT(t *testing.T, args ...string) (cloudTrailOutput, int, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(append([]string{"cloudtrail"}, args...), &out, &errOut, now)
	var got cloudTrailOutput
	if code == 0 {
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatalf("invalid JSON %q: %v", out.String(), err)
		}
	} else if out.Len() != 0 {
		t.Fatalf("unexpected stdout on failure: %s", out.String())
	}
	return got, code, errOut.String()
}

func TestRunCloudTrail(t *testing.T) {
	got, code, stderr := runCT(t, "-file", incidentLog)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if len(got.Events) != 10 || got.Summary.Events != 10 || got.Summary.WithIndicators != 7 {
		t.Fatalf("unexpected output: %d events, summary %+v", len(got.Events), got.Summary)
	}
}

func TestRunCloudTrailOnlyIndicators(t *testing.T) {
	got, code, stderr := runCT(t, "-file", incidentLog, "-only-indicators")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if len(got.Events) != 7 || got.Summary.Events != 10 {
		t.Fatalf("got %d events, summary %+v", len(got.Events), got.Summary)
	}
	for _, ev := range got.Events {
		if len(ev.Indicators) == 0 {
			t.Fatalf("event without indicators printed: %+v", ev)
		}
	}
}

func TestRunCloudTrailErrors(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte(`{"nope":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"missing file flag": {nil, "-file is required"},
		"unknown flag":      {[]string{"-nope"}, "flag provided but not defined"},
		"positional args":   {[]string{"-file", incidentLog, "extra"}, "unexpected arguments"},
		"missing file":      {[]string{"-file", "nope.json"}, "nope.json"},
		"invalid log":       {[]string{"-file", bad}, "invalid cloudtrail input"},
	} {
		t.Run(name, func(t *testing.T) {
			_, code, stderr := runCT(t, tc.args...)
			if code != 2 || !strings.Contains(stderr, tc.want) {
				t.Fatalf("exit %d, stderr %q, want %q", code, stderr, tc.want)
			}
		})
	}
}

func runDetectCmd(t *testing.T, args ...string) (detectOutput, int, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(append([]string{"detect"}, args...), &out, &errOut, now)
	var got detectOutput
	if code == 0 {
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatalf("invalid JSON %q: %v", out.String(), err)
		}
	} else if out.Len() != 0 {
		t.Fatalf("unexpected stdout on failure: %s", out.String())
	}
	return got, code, errOut.String()
}

func TestRunDetectFindingsOnly(t *testing.T) {
	got, code, stderr := runDetectCmd(t, "-file", incidentLog)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if len(got.Findings) != 2 || got.Findings[0].Confidence != 98.6 || got.Estimate != nil {
		t.Fatalf("unexpected output: %+v", got)
	}
	for _, f := range got.Findings {
		if f.Decision != nil {
			t.Fatalf("no decision expected without a cost source: %+v", f)
		}
	}
}

func TestRunDetectWithUsagePipeline(t *testing.T) {
	got, code, stderr := runDetectCmd(t, "-file", incidentLog, "-usage", exampleUsage, "-pricing", examplePricing, "-allow-containment")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if got.Estimate == nil || got.Estimate.HourlyCostUSD != 56 {
		t.Fatalf("missing estimate: %+v", got.Estimate)
	}
	top, root := got.Findings[0], got.Findings[1]
	if top.Decision == nil || top.Decision.Action != policy.RecommendContainment {
		t.Fatalf("top finding should be eligible: %+v", top.Decision)
	}
	if root.Decision == nil || root.Decision.Reason != policy.ReasonLowConfidence {
		t.Fatalf("root finding (36%%) must stay alert-only: %+v", root.Decision)
	}
}

func TestRunDetectExplicitRate(t *testing.T) {
	got, code, stderr := runDetectCmd(t, "-file", incidentLog, "-hourly-rate", "1")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	d := got.Findings[0].Decision
	if d == nil || d.Action != policy.Alert || d.Reason != policy.ReasonBelowThreshold {
		t.Fatalf("$24 projected must stay below threshold: %+v", d)
	}
}

func TestRunDetectWindowSplits(t *testing.T) {
	got, code, stderr := runDetectCmd(t, "-file", incidentLog, "-window", "30s")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if len(got.Findings) <= 2 {
		t.Fatalf("a 30s window should split the minute-spaced incident, got %d findings", len(got.Findings))
	}
}

func TestRunDetectErrors(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte(`{"nope":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"missing file flag": {nil, "-file is required"},
		"positional args":   {[]string{"-file", incidentLog, "x"}, "unexpected arguments"},
		"negative window":   {[]string{"-file", incidentLog, "-window", "-1s"}, "window must not be negative"},
		"usage alone":       {[]string{"-file", incidentLog, "-usage", exampleUsage}, "must be used together"},
		"rate and usage":    {[]string{"-file", incidentLog, "-usage", exampleUsage, "-pricing", examplePricing, "-hourly-rate", "3"}, "cannot be combined"},
		"invalid log":       {[]string{"-file", bad}, "invalid cloudtrail input"},
		"invalid policy":    {[]string{"-file", incidentLog, "-hourly-rate", "5", "-threshold", "0"}, "threshold_usd"},
		"bad usage file":    {[]string{"-file", incidentLog, "-usage", "nope.json", "-pricing", examplePricing}, "nope.json"},
		"unknown flag":      {[]string{"-confidence", "90"}, "flag provided but not defined"},
	} {
		t.Run(name, func(t *testing.T) {
			_, code, stderr := runDetectCmd(t, tc.args...)
			if code != 2 || !strings.Contains(stderr, tc.want) {
				t.Fatalf("exit %d, stderr %q, want %q", code, stderr, tc.want)
			}
		})
	}
}

func TestRunDetectNotifyDryRun(t *testing.T) {
	t.Setenv(webhookEnv, "")
	got, code, stderr := runDetectCmd(t, "-file", incidentLog, "-notify", "slack", "-notify-dry-run")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if len(got.Notifications) != 2 {
		t.Fatalf("want 2 notifications, got %+v", got.Notifications)
	}
	top, root := got.Notifications[0], got.Notifications[1]
	if top.Status != "dry_run" || !json.Valid(top.Payload) || !strings.Contains(string(top.Payload), "98.6% confidence") {
		t.Fatalf("unexpected top notification: %+v", top)
	}
	if root.Status != "skipped_below_threshold" || root.Payload != nil {
		t.Fatalf("36%% finding must be skipped at the default threshold: %+v", root)
	}
}

func TestRunDetectNotifySends(t *testing.T) {
	var bodies [][]byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, b)
	}))
	defer srv.Close()
	old := httpClient
	httpClient = srv.Client()
	t.Cleanup(func() { httpClient = old })
	t.Setenv(webhookEnv, srv.URL+"/hook")

	got, code, stderr := runDetectCmd(t, "-file", incidentLog, "-notify", "webhook", "-notify-min-confidence", "0",
		"-usage", exampleUsage, "-pricing", examplePricing)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if len(bodies) != 2 || got.Notifications[0].Status != "sent" || got.Notifications[1].Status != "sent" {
		t.Fatalf("want 2 sent alerts, got %d bodies, %+v", len(bodies), got.Notifications)
	}
	if !strings.Contains(string(bodies[0]), `"schema":"cad.alert.v1"`) || !strings.Contains(string(bodies[0]), `"pricing_version":"example-2026-11"`) {
		t.Fatalf("unexpected webhook body: %s", bodies[0])
	}
}

func TestRunDetectNotifyFailureStillPrintsFindings(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	old := httpClient
	httpClient = srv.Client()
	t.Cleanup(func() { httpClient = old })
	t.Setenv(webhookEnv, srv.URL+"/services/SECRETTOKEN")

	var out, errOut bytes.Buffer
	code := run([]string{"detect", "-file", incidentLog, "-notify", "slack"}, &out, &errOut, now)
	if code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	var got detectOutput
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("findings must still be printed: %v", err)
	}
	if len(got.Findings) != 2 || got.Notifications[0].Status != "failed" || !strings.Contains(got.Notifications[0].Error, "HTTP 403") {
		t.Fatalf("unexpected output: %+v", got.Notifications)
	}
	if strings.Contains(out.String()+errOut.String(), "SECRETTOKEN") {
		t.Fatal("webhook URL leaked into output")
	}
}

func TestRunDetectNotifyErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		env  string
		args []string
		want string
	}{
		"no url":            {"", []string{"-notify", "slack"}, "requires $" + webhookEnv},
		"http url":          {"http://hooks.example.com/SECRETTOKEN", []string{"-notify", "slack"}, "must use https"},
		"bad format":        {"", []string{"-notify", "email"}, "unknown format"},
		"dry run alone":     {"", []string{"-notify-dry-run"}, "require -notify"},
		"threshold alone":   {"", []string{"-notify-min-confidence", "10"}, "require -notify"},
		"threshold too big": {"", []string{"-notify", "slack", "-notify-dry-run", "-notify-min-confidence", "101"}, "between 0 and 100"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(webhookEnv, tc.env)
			_, code, stderr := runDetectCmd(t, append([]string{"-file", incidentLog}, tc.args...)...)
			if code != 2 || !strings.Contains(stderr, tc.want) {
				t.Fatalf("exit %d, stderr %q, want %q", code, stderr, tc.want)
			}
			if strings.Contains(stderr, "SECRETTOKEN") {
				t.Fatal("webhook URL leaked into stderr")
			}
		})
	}
}

// hookServer counts deliveries and fails them while fail is set.
func hookServer(t *testing.T, fail *bool) (*int, func()) {
	t.Helper()
	count := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if *fail {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		count++
	}))
	old := httpClient
	httpClient = srv.Client()
	t.Setenv(webhookEnv, srv.URL+"/hook")
	return &count, func() { httpClient = old; srv.Close() }
}

func TestRunDetectDedupe(t *testing.T) {
	fail := false
	sent, done := hookServer(t, &fail)
	defer done()
	state := filepath.Join(t.TempDir(), "state.json")
	base := []string{"-file", incidentLog, "-notify", "webhook", "-alert-state", state}

	first, code, stderr := runDetectCmd(t, base...)
	if code != 0 || *sent != 1 || first.Notifications[0].Status != "sent" || first.Notifications[0].Verdict != alert.VerdictNew {
		t.Fatalf("first run: exit %d sent %d %+v %s", code, *sent, first.Notifications, stderr)
	}

	second, code, _ := runDetectCmd(t, base...)
	if code != 0 || *sent != 1 || second.Notifications[0].Status != "suppressed_duplicate" {
		t.Fatalf("second run must suppress: sent %d %+v", *sent, second.Notifications)
	}

	// A decision now exists (alert-only -> containment eligible): escalate.
	third, code, _ := runDetectCmd(t, append(base, "-usage", exampleUsage, "-pricing", examplePricing, "-allow-containment")...)
	if code != 0 || *sent != 2 || third.Notifications[0].Verdict != alert.VerdictEscalated {
		t.Fatalf("decision change must escalate: sent %d %+v", *sent, third.Notifications)
	}

	// A zero suppression period turns unchanged alerts into reminders.
	fourth, code, _ := runDetectCmd(t, append(base, "-usage", exampleUsage, "-pricing", examplePricing, "-allow-containment", "-alert-suppress-for", "0s")...)
	if code != 0 || *sent != 3 || fourth.Notifications[0].Verdict != alert.VerdictReminder {
		t.Fatalf("expired suppression must remind: sent %d %+v", *sent, fourth.Notifications)
	}
}

func TestRunDetectDedupeDryRunAndFailuresDoNotRecord(t *testing.T) {
	fail := true
	sent, done := hookServer(t, &fail)
	defer done()
	state := filepath.Join(t.TempDir(), "state.json")
	base := []string{"-file", incidentLog, "-notify", "webhook", "-alert-state", state}

	if _, code, _ := runDetectCmd(t, append(base, "-notify-dry-run")...); code != 0 {
		t.Fatalf("dry run exit %d", code)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatalf("dry run must not write state: %v", err)
	}

	var out, errOut bytes.Buffer
	if code := run(append([]string{"detect"}, base...), &out, &errOut, now); code != 1 {
		t.Fatalf("failed send exit %d, want 1", code)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatalf("failed send must not be recorded: %v", err)
	}

	fail = false
	got, code, _ := runDetectCmd(t, base...)
	if code != 0 || *sent != 1 || got.Notifications[0].Verdict != alert.VerdictNew {
		t.Fatalf("alert must be retried after a failure: sent %d %+v", *sent, got.Notifications)
	}
}

func TestRunDetectDedupeErrors(t *testing.T) {
	dir := t.TempDir()
	corrupt := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corrupt, []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(webhookEnv, "")
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"state without notify":    {[]string{"-alert-state", corrupt}, "require -notify"},
		"suppress without notify": {[]string{"-alert-suppress-for", "1h"}, "require -notify"},
		"suppress without state":  {[]string{"-notify", "slack", "-notify-dry-run", "-alert-suppress-for", "1h"}, "requires -alert-state"},
		"negative suppress":       {[]string{"-notify", "slack", "-notify-dry-run", "-alert-state", corrupt, "-alert-suppress-for", "-1h"}, "must not be negative"},
		"corrupt state":           {[]string{"-notify", "slack", "-notify-dry-run", "-alert-state", corrupt}, "invalid alert state"},
	} {
		t.Run(name, func(t *testing.T) {
			_, code, stderr := runDetectCmd(t, append([]string{"-file", incidentLog}, tc.args...)...)
			if code != 2 || !strings.Contains(stderr, tc.want) {
				t.Fatalf("exit %d, stderr %q, want %q", code, stderr, tc.want)
			}
		})
	}
}

const (
	metricResults = "../../internal/cloudwatch/testdata/get-metric-data.json"
	listMetrics   = "../../internal/cloudwatch/testdata/list-metrics.json"
)

func runCmd(t *testing.T, args ...string) (string, int, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut, now)
	if code != 0 && out.Len() != 0 {
		t.Fatalf("unexpected stdout on failure: %s", out.String())
	}
	return out.String(), code, errOut.String()
}

func TestRunBedrockQueries(t *testing.T) {
	for name, args := range map[string][]string{
		"models flag":  {"-models", "example.text-model-small,example.text-model-large"},
		"list metrics": {"-list-metrics", listMetrics},
	} {
		t.Run(name, func(t *testing.T) {
			out, code, stderr := runCmd(t, append([]string{"bedrock-queries"}, args...)...)
			if code != 0 {
				t.Fatalf("exit %d: %s", code, stderr)
			}
			var q []cloudwatch.Query
			if err := json.Unmarshal([]byte(out), &q); err != nil {
				t.Fatal(err)
			}
			if len(q) != 4 || q[0].Label != "cad:InputTokenCount:example.text-model-large" || q[0].MetricStat.Period != 300 {
				t.Fatalf("unexpected queries: %+v", q)
			}
		})
	}
}

func TestRunBedrockUsageFeedsPipeline(t *testing.T) {
	out, code, stderr := runCmd(t, "bedrock-usage", "-results", metricResults, "-region", "us-east-1",
		"-start", "2026-11-04T10:00:00Z", "-end", "2026-11-04T10:30:00Z")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	u, err := cost.LoadUsage(strings.NewReader(out))
	if err != nil {
		t.Fatalf("output is not a valid usage file: %v", err)
	}
	path := filepath.Join(t.TempDir(), "usage.json")
	if err := os.WriteFile(path, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	got := runUsageFile(t, path)
	if len(u.Models) != 2 || got.Estimate.HourlyCostUSD != 56 {
		t.Fatalf("converted usage must price like the example: %+v", got.Estimate)
	}
}

func runUsageFile(t *testing.T, usagePath string) estimateOutput {
	t.Helper()
	out, code, stderr := runCmd(t, "-usage", usagePath, "-pricing", examplePricing)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var got estimateOutput
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestRunBedrockErrors(t *testing.T) {
	usage := func(extra ...string) []string {
		return append([]string{"bedrock-usage", "-results", metricResults, "-region", "us-east-1"}, extra...)
	}
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"queries no source":    {[]string{"bedrock-queries"}, "exactly one of"},
		"queries both sources": {[]string{"bedrock-queries", "-models", "a", "-list-metrics", listMetrics}, "exactly one of"},
		"queries bad period":   {[]string{"bedrock-queries", "-models", "a", "-period", "90"}, "multiple of 60"},
		"queries missing file": {[]string{"bedrock-queries", "-list-metrics", "nope.json"}, "nope.json"},
		"queries extra args":   {[]string{"bedrock-queries", "-models", "a", "x"}, "unexpected arguments"},
		"usage missing flags":  {[]string{"bedrock-usage", "-results", metricResults}, "are required"},
		"usage bad start":      {usage("-start", "yesterday", "-end", "2026-11-04T10:30:00Z"), "-start"},
		"usage bad end":        {usage("-start", "2026-11-04T10:00:00Z", "-end", "later"), "-end"},
		"usage wrong window":   {usage("-start", "2026-11-04T10:10:00Z", "-end", "2026-11-04T10:30:00Z"), "outside the window"},
		"usage missing file":   {[]string{"bedrock-usage", "-results", "nope.json", "-region", "r", "-start", "2026-11-04T10:00:00Z", "-end", "2026-11-04T10:30:00Z"}, "nope.json"},
		"usage extra args":     {append(usage("-start", "2026-11-04T10:00:00Z", "-end", "2026-11-04T10:30:00Z"), "x"), "unexpected arguments"},
	} {
		t.Run(name, func(t *testing.T) {
			_, code, stderr := runCmd(t, tc.args...)
			if code != 2 || !strings.Contains(stderr, tc.want) {
				t.Fatalf("exit %d, stderr %q, want %q", code, stderr, tc.want)
			}
		})
	}
}

func TestRunDetectEvidenceLog(t *testing.T) {
	fail := false
	sent, done := hookServer(t, &fail)
	defer done()
	logPath := filepath.Join(t.TempDir(), "evidence.jsonl")

	got, code, stderr := runDetectCmd(t, "-file", incidentLog, "-evidence-log", logPath,
		"-usage", exampleUsage, "-pricing", examplePricing, "-notify", "webhook")
	if code != 0 || *sent != 1 {
		t.Fatalf("exit %d sent %d: %s", code, *sent, stderr)
	}
	// 2 finding records + 1 notification (the 36%% finding is skipped, not delivered).
	if got.EvidenceHead == nil || got.EvidenceHead.Records != 3 {
		t.Fatalf("unexpected evidence head: %+v", got.EvidenceHead)
	}
	if got.Findings[0].IncidentID == "" || got.Findings[0].IncidentID == got.Findings[1].IncidentID {
		t.Fatalf("incident IDs missing or not distinct: %+v", got.Findings)
	}

	var recs []evidence.Record
	raw, _ := os.ReadFile(logPath)
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var r evidence.Record
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		recs = append(recs, r)
	}
	if recs[0].Kind != "finding" || recs[2].Kind != "notification" || recs[0].IncidentID != got.Findings[0].IncidentID {
		t.Fatalf("unexpected records: %+v", recs)
	}
	var fe incident.FindingData
	if err := json.Unmarshal(recs[0].Data, &fe); err != nil {
		t.Fatal(err)
	}
	if fe.PolicyVersion != policy.Version || fe.WeightsVersion != detect.WeightsVersion || fe.PricingVersion != "example-2026-11" ||
		fe.Decision == nil || len(fe.Finding.Contributors) == 0 {
		t.Fatalf("finding record incomplete: %+v", fe)
	}
	var ne incident.NotificationData
	if err := json.Unmarshal(recs[2].Data, &ne); err != nil {
		t.Fatal(err)
	}
	if ne.Status != "sent" || ne.FindingRecord != recs[0].Hash {
		t.Fatalf("notification record not linked to its finding: %+v", ne)
	}
	if strings.Contains(string(raw), "/hook") {
		t.Fatal("webhook URL leaked into the evidence log")
	}

	// A second run appends to the same chain.
	again, code, _ := runDetectCmd(t, "-file", incidentLog, "-evidence-log", logPath)
	if code != 0 || again.EvidenceHead.Records != 5 {
		t.Fatalf("second run must append: %+v", again.EvidenceHead)
	}

	out, code, stderr := runCmd(t, "evidence-verify", "-file", logPath, "-expect-record", recs[0].Hash)
	if code != 0 || !strings.Contains(out, again.EvidenceHead.Hash) {
		t.Fatalf("verify: exit %d %s %s", code, out, stderr)
	}
}

func TestRunDetectEvidenceAlertCarriesHash(t *testing.T) {
	var body []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { body, _ = io.ReadAll(r.Body) }))
	defer srv.Close()
	old := httpClient
	httpClient = srv.Client()
	t.Cleanup(func() { httpClient = old })
	t.Setenv(webhookEnv, srv.URL+"/hook")
	logPath := filepath.Join(t.TempDir(), "evidence.jsonl")

	if _, code, stderr := runDetectCmd(t, "-file", incidentLog, "-evidence-log", logPath, "-notify", "webhook"); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var a alert.Alert
	if err := json.Unmarshal(body, &a); err != nil {
		t.Fatal(err)
	}
	if a.EvidenceHash == "" || a.IncidentID == "" {
		t.Fatalf("alert missing evidence hash or incident ID: %+v", a)
	}
	if out, code, stderr := runCmd(t, "evidence-verify", "-file", logPath, "-expect-record", a.EvidenceHash); code != 0 {
		t.Fatalf("alert hash must be in the log: %d %s %s", code, out, stderr)
	}
}

func TestRunEvidenceVerifyFailures(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "evidence.jsonl")
	if _, code, _ := runDetectCmd(t, "-file", incidentLog, "-evidence-log", logPath); code != 0 {
		t.Fatal("setup failed")
	}
	raw, _ := os.ReadFile(logPath)
	tampered := filepath.Join(t.TempDir(), "tampered.jsonl")
	os.WriteFile(tampered, []byte(strings.Replace(string(raw), "ci-deploy", "ci-deplox", 1)), 0o600)

	for name, tc := range map[string]struct {
		args []string
		code int
		want string
	}{
		"no file flag":                {[]string{"evidence-verify"}, 2, "-file is required"},
		"extra args":                  {[]string{"evidence-verify", "-file", logPath, "x"}, 2, "unexpected arguments"},
		"missing log":                 {[]string{"evidence-verify", "-file", logPath + ".nope"}, 1, "does not exist"},
		"tampered log":                {[]string{"evidence-verify", "-file", tampered}, 1, "hash mismatch"},
		"unknown record":              {[]string{"evidence-verify", "-file", logPath, "-expect-record", "deadbeef"}, 1, "has no record deadbeef"},
		"detect refuses tampered log": {[]string{"detect", "-file", incidentLog, "-evidence-log", tampered}, 2, "hash mismatch"},
	} {
		t.Run(name, func(t *testing.T) {
			_, code, stderr := runCmd(t, tc.args...)
			if code != tc.code || !strings.Contains(stderr, tc.want) {
				t.Fatalf("exit %d (want %d), stderr %q, want %q", code, tc.code, stderr, tc.want)
			}
		})
	}
}

// approvalLog runs detection with a cost source so the top finding is
// containment eligible, and returns the log path and both incident IDs.
func approvalLog(t *testing.T, extra ...string) (string, string, string) {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "evidence.jsonl")
	got, code, stderr := runDetectCmd(t, append([]string{"-file", incidentLog, "-evidence-log", logPath,
		"-usage", exampleUsage, "-pricing", examplePricing, "-allow-containment"}, extra...)...)
	if code != 0 {
		t.Fatalf("setup: exit %d %s", code, stderr)
	}
	return logPath, got.Findings[0].IncidentID, got.Findings[1].IncidentID
}

const ciDeploy = "arn:aws:iam::123456789012:user/ci-deploy"

func decide(t *testing.T, args ...string) (decisionOutput, int, string) {
	t.Helper()
	out, code, stderr := runCmd(t, args...)
	var d decisionOutput
	if code == 0 {
		if err := json.Unmarshal([]byte(out), &d); err != nil {
			t.Fatalf("invalid JSON %q: %v", out, err)
		}
	}
	return d, code, stderr
}

// as runs the next commands as a given local OS account.
func as(t *testing.T, account string) {
	t.Helper()
	old := localAccount
	localAccount = func() string { return account }
	t.Cleanup(func() { localAccount = old })
}

func TestRunApprovalWorkflow(t *testing.T) {
	as(t, "alice-account")
	logPath, top, root := approvalLog(t)

	out, code, stderr := runCmd(t, "approvals", "-evidence-log", logPath)
	var all []incident.Status
	if code != 0 || json.Unmarshal([]byte(out), &all) != nil || len(all) != 2 {
		t.Fatalf("approvals list: %d %s %s", code, out, stderr)
	}
	states := map[string]incident.State{}
	for _, s := range all {
		states[s.IncidentID] = s.State
	}
	if states[top] != incident.StatePending || states[root] != incident.StateNotEligible {
		t.Fatalf("unexpected states: %v", states)
	}

	approveAs := func(operator string) (decisionOutput, int, string) {
		return decide(t, "approve", "-evidence-log", logPath, "-incident", top, "-principal", ciDeploy,
			"-action", "deactivate-access-keys", "-expires", "4h", "-operator", operator, "-reason", "confirmed stolen key")
	}
	d, code, stderr := approveAs("alice")
	if code != 0 || d.Status.State != incident.StatePartiallyApproved || d.Record.Kind != incident.KindApproval || d.Status.RequiredApprovals != 2 {
		t.Fatalf("first approval must be partial: exit %d %+v %s", code, d, stderr)
	}
	if d.Status.Approvals[0].RecordedBy != "alice-account" || !d.Status.ExpiresAt.Equal(now.Add(4*time.Hour)) {
		t.Fatalf("approval details: %+v", d.Status)
	}
	// A second name from the same OS account does not count.
	if _, code, stderr := approveAs("bob"); code != 1 || !strings.Contains(stderr, "another account") {
		t.Fatalf("same-account second approval: %d %s", code, stderr)
	}

	as(t, "bob-account")
	d, code, stderr = approveAs("bob")
	if code != 0 || d.Status.State != incident.StateApproved || len(d.Status.Approvals) != 2 {
		t.Fatalf("second operator must complete the quorum: %d %+v %s", code, d, stderr)
	}
	as(t, "carol-account")
	if _, code, stderr := approveAs("carol"); code != 1 || !strings.Contains(stderr, "already approved") {
		t.Fatalf("approval beyond quorum: %d %s", code, stderr)
	}

	d, code, stderr = decide(t, "revoke", "-evidence-log", logPath, "-incident", top, "-operator", "alice", "-reason", "key rotated instead")
	if code != 0 || d.Status.State != incident.StateRevoked {
		t.Fatalf("revoke: %d %+v %s", code, d, stderr)
	}
	d, code, stderr = decide(t, "reject", "-evidence-log", logPath, "-incident", top, "-operator", "alice", "-reason", "false positive")
	if code != 0 || d.Status.State != incident.StateRejected {
		t.Fatalf("reject: %d %+v %s", code, d, stderr)
	}

	out, code, _ = runCmd(t, "approvals", "-evidence-log", logPath, "-incident", top)
	var one incident.Status
	if code != 0 || json.Unmarshal([]byte(out), &one) != nil || one.State != incident.StateRejected {
		t.Fatalf("single status: %d %s", code, out)
	}
	// Every decision is part of the verified chain.
	if out, code, stderr := runCmd(t, "evidence-verify", "-file", logPath); code != 0 || !strings.Contains(out, `"records": 6`) {
		t.Fatalf("verify after decisions: %d %s %s", code, out, stderr)
	}
}

func TestRunDecisionRefusals(t *testing.T) {
	logPath, top, root := approvalLog(t)
	approve := func(extra ...string) []string {
		base := map[string]string{"-evidence-log": logPath, "-incident": top, "-principal": ciDeploy,
			"-action": "attach-deny-all-policy", "-expires": "1h", "-operator": "alice", "-reason": "r"}
		for i := 0; i+1 < len(extra); i += 2 {
			base[extra[i]] = extra[i+1]
		}
		args := []string{"approve"}
		for k, v := range base {
			if v != "" {
				args = append(args, k, v)
			}
		}
		return args
	}
	for name, tc := range map[string]struct {
		args []string
		code int
		want string
	}{
		"wrong principal":             {approve("-principal", "arn:aws:iam::123456789012:root"), 1, "does not match"},
		"not eligible":                {approve("-incident", root, "-principal", "arn:aws:iam::123456789012:root"), 1, "not containment eligible"},
		"unknown incident":            {approve("-incident", "inc_nope"), 1, "no finding recorded"},
		"destructive action":          {approve("-action", "delete-user"), 2, "unknown action"},
		"expiry too long":             {approve("-expires", "48h"), 1, "at most 24h"},
		"missing expiry":              {approve("-expires", ""), 1, "greater than 0"},
		"missing reason":              {approve("-reason", ""), 1, "reason is required"},
		"missing operator":            {approve("-operator", ""), 1, "operator is required"},
		"missing log flag":            {[]string{"approve", "-incident", top}, 2, "are required"},
		"missing log file":            {approve("-evidence-log", logPath+".nope"), 1, "does not exist"},
		"revoke not approved":         {[]string{"revoke", "-evidence-log", logPath, "-incident", top, "-operator", "a", "-reason", "r"}, 1, "no active approval"},
		"reject not eligible":         {[]string{"reject", "-evidence-log", logPath, "-incident", root, "-operator", "a", "-reason", "r"}, 1, "nothing to reject"},
		"approve-only flag on reject": {[]string{"reject", "-evidence-log", logPath, "-incident", top, "-expires", "1h"}, 2, "flag provided but not defined"},
		"approvals no log":            {[]string{"approvals"}, 2, "-evidence-log is required"},
		"approvals bad log":           {[]string{"approvals", "-evidence-log", logPath + ".nope"}, 1, "does not exist"},
		"approvals unknown":           {[]string{"approvals", "-evidence-log", logPath, "-incident", "inc_nope"}, 1, "no finding recorded"},
		"approvals extra arg":         {[]string{"approvals", "-evidence-log", logPath, "x"}, 2, "unexpected arguments"},
	} {
		t.Run(name, func(t *testing.T) {
			_, code, stderr := runCmd(t, tc.args...)
			if code != tc.code || !strings.Contains(stderr, tc.want) {
				t.Fatalf("exit %d (want %d), stderr %q, want %q", code, tc.code, stderr, tc.want)
			}
		})
	}
	// Refusals append nothing.
	if out, _, _ := runCmd(t, "evidence-verify", "-file", logPath); !strings.Contains(out, `"records": 2`) {
		t.Fatalf("refused decisions must not be recorded: %s", out)
	}
}

func TestRunDecisionRefusesTamperedLog(t *testing.T) {
	logPath, top, _ := approvalLog(t)
	raw, _ := os.ReadFile(logPath)
	os.WriteFile(logPath, []byte(strings.Replace(string(raw), "ci-deploy", "ci-deplox", 1)), 0o600)
	_, code, stderr := runCmd(t, "reject", "-evidence-log", logPath, "-incident", top, "-operator", "a", "-reason", "r")
	if code != 1 || !strings.Contains(stderr, "hash mismatch") {
		t.Fatalf("decision on tampered log: %d %s", code, stderr)
	}
}

func TestRunApprovalsRequiredFlag(t *testing.T) {
	as(t, "solo-account")
	logPath, top, _ := approvalLog(t, "-approvals-required", "1")
	d, code, stderr := decide(t, "approve", "-evidence-log", logPath, "-incident", top, "-principal", ciDeploy,
		"-action", "attach-deny-all-policy", "-expires", "1h", "-operator", "solo", "-reason", "single-operator team")
	if code != 0 || d.Status.State != incident.StateApproved || d.Status.RequiredApprovals != 1 {
		t.Fatalf("quorum of one: %d %+v %s", code, d, stderr)
	}
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"zero":        {[]string{"-evidence-log", filepath.Join(t.TempDir(), "e"), "-approvals-required", "0"}, "between 1 and 5"},
		"too many":    {[]string{"-evidence-log", filepath.Join(t.TempDir(), "e"), "-approvals-required", "6"}, "between 1 and 5"},
		"without log": {[]string{"-approvals-required", "3"}, "require -evidence-log"},
	} {
		t.Run(name, func(t *testing.T) {
			_, code, stderr := runDetectCmd(t, append([]string{"-file", incidentLog}, tc.args...)...)
			if code != 2 || !strings.Contains(stderr, tc.want) {
				t.Fatalf("exit %d, stderr %q, want %q", code, stderr, tc.want)
			}
		})
	}
}

const hostFixtures = "../../internal/host/testdata/"

func TestRunHostScan(t *testing.T) {
	out, code, stderr := runCmd(t, "host-scan", "-file", hostFixtures+"attack_kinsing.json")
	var got hostScanOutput
	if code != 0 || json.Unmarshal([]byte(out), &got) != nil {
		t.Fatalf("exit %d %s %s", code, out, stderr)
	}
	if got.Host != "db-03" || got.WeightsVersion != host.WeightsVersion || len(got.Findings) != 2 || got.Findings[0].Confidence != 88.4 {
		t.Fatalf("unexpected scan: %+v", got)
	}
	out, code, _ = runCmd(t, "host-scan", "-file", hostFixtures+"benign_go_build.json", "-min-confidence", "50")
	if code != 0 || !strings.Contains(out, `"findings": []`) {
		t.Fatalf("benign build above 50: %s", out)
	}
}

func TestRunHostSnapshotRoundTrip(t *testing.T) {
	old := hostname
	hostname = func() (string, error) { return "test-host", nil }
	t.Cleanup(func() { hostname = old })
	root := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(root, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("42/stat", "42 (xmrig) S 1 1 1 0 -1 0 0 0 0 0 10 0 0 0 20 0 1 0 1 1 1\n")
	write("42/comm", "xmrig\n")
	const fakeSecret = "not-a-real-secret"
	write("42/cmdline", "xmrig\x00--donate-level=1\x00--pass="+fakeSecret+"\x00")
	out, code, stderr := runCmd(t, "host-snapshot", "-proc", root, "-sample", "0")
	if code != 0 {
		t.Fatalf("exit %d %s", code, stderr)
	}
	if strings.Contains(out, fakeSecret) || !strings.Contains(out, `"host": "test-host"`) {
		t.Fatalf("snapshot leaked a secret or lost the host name: %s", out)
	}
	snapPath := filepath.Join(t.TempDir(), "snap.json")
	os.WriteFile(snapPath, []byte(out), 0o600)
	scan, code, stderr := runCmd(t, "host-scan", "-file", snapPath)
	if code != 0 || !strings.Contains(scan, "miner_process_name") || !strings.Contains(scan, "miner_arguments") {
		t.Fatalf("scan of collected snapshot: %d %s %s", code, scan, stderr)
	}
}

func TestRunHostErrors(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, []byte(`{"processes":[]}`), 0o600)
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"scan no file":       {[]string{"host-scan"}, "-file is required"},
		"scan bad threshold": {[]string{"host-scan", "-file", bad, "-min-confidence", "101"}, "between 0 and 100"},
		"scan invalid":       {[]string{"host-scan", "-file", bad}, "collected_at is required"},
		"scan missing":       {[]string{"host-scan", "-file", bad + ".nope"}, "no such file"},
		"snapshot bad root":  {[]string{"host-snapshot", "-proc", filepath.Join(t.TempDir(), "nope"), "-sample", "0"}, "invalid host snapshot"},
		"snapshot neg":       {[]string{"host-snapshot", "-sample", "-1s"}, "must not be negative"},
		"snapshot extra":     {[]string{"host-snapshot", "x"}, "unexpected arguments"},
	} {
		t.Run(name, func(t *testing.T) {
			_, code, stderr := runCmd(t, tc.args...)
			if code != 2 || !strings.Contains(stderr, tc.want) {
				t.Fatalf("exit %d, stderr %q, want %q", code, stderr, tc.want)
			}
		})
	}
}

func TestRunHelpAndVersion(t *testing.T) {
	for _, arg := range []string{"help", "-h", "--help"} {
		out, code, _ := runCmd(t, arg)
		if code != 0 || !strings.Contains(out, "Usage: cad <command>") {
			t.Fatalf("%s: exit %d %q", arg, code, out)
		}
		// Every dispatched command must be listed.
		for _, cmd := range []string{"detect", "cloudtrail", "host-snapshot", "host-scan", "policy", "bedrock-queries", "bedrock-usage",
			"evidence-verify", "approvals", "approve, reject, revoke", "keygen", "version"} {
			if !strings.Contains(out, "  "+cmd) {
				t.Errorf("help does not list %q", cmd)
			}
		}
	}
	out, code, _ := runCmd(t, "version")
	var v versionOutput
	if code != 0 || json.Unmarshal([]byte(out), &v) != nil || v.Version != "dev" || v.PolicyVersion != policy.Version ||
		v.WeightsVersion != detect.WeightsVersion || v.HostWeightsVersion != host.WeightsVersion || v.Go == "" {
		t.Fatalf("version: %d %s", code, out)
	}
	// "policy" is an explicit name for the default command.
	out, code, _ = runCmd(t, "policy", "-confidence", "10")
	if code != 0 || !strings.Contains(out, policy.ReasonLowConfidence) {
		t.Fatalf("policy subcommand: %d %s", code, out)
	}
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const (
	exampleEC2Pricing = "../../examples/ec2-pricing.example.json"
	quietMining       = "../../internal/cloudtrail/testdata/attack_cryptojacking_quiet.json"
	trainingJob       = "../../internal/cloudtrail/testdata/benign_gpu_training_job.json"
	pivotLog          = "../../internal/cloudtrail/testdata/attack_identity_pivot.json"
)

func TestRunDetectEC2Pricing(t *testing.T) {
	got, code, stderr := runDetectCmd(t, "-file", quietMining, "-ec2-pricing", exampleEC2Pricing, "-allow-containment")
	if code != 0 {
		t.Fatalf("exit %d %s", code, stderr)
	}
	f := got.Findings[0]
	// 10 x g4dn.12xlarge in us-east-1 and us-west-2 at $4, 10 x g5.12xlarge in eu-west-1 at $6.5.
	if f.EC2Estimate == nil || f.HourlyCostUSD != 145 || len(f.EC2Estimate.Lines) != 3 || len(f.Launches) != 3 {
		t.Fatalf("EC2 estimate: %+v launches %+v", f.EC2Estimate, f.Launches)
	}
	if f.Decision == nil || f.Decision.ProjectedCostUSD != 145*24 || f.Decision.Action != policy.RecommendContainment {
		t.Fatalf("decision: %+v", f.Decision)
	}

	// An instance type missing from the table degrades the decision to alert-only.
	table := `{"version":"t1","provider":"aws-ec2","currency":"USD","effective_date":"2026-11-01T00:00:00Z","regions":{"us-east-1":{"g4dn.12xlarge":4}}}`
	got, code, stderr = runDetectCmd(t, "-file", quietMining, "-ec2-pricing", writeFile(t, "ec2.json", table), "-allow-containment")
	if code != 0 {
		t.Fatalf("exit %d %s", code, stderr)
	}
	d := got.Findings[0].Decision
	if d.Action != policy.Alert || d.Reason != policy.ReasonDegradedForecast || len(d.ForecastWarnings) != 2 {
		t.Fatalf("unpriced launches must degrade: %+v", d)
	}

	// Bedrock usage and EC2 launches add up.
	got, _, _ = runDetectCmd(t, "-file", quietMining, "-ec2-pricing", exampleEC2Pricing, "-usage", exampleUsage, "-pricing", examplePricing)
	if got.Findings[0].HourlyCostUSD != 145+56 {
		t.Fatalf("combined rate: %v", got.Findings[0].HourlyCostUSD)
	}
	// Stale EC2 pricing degrades too.
	got, _, _ = runDetectCmd(t, "-file", quietMining, "-ec2-pricing", exampleEC2Pricing, "-allow-containment", "-max-pricing-age", "1h")
	if got.Findings[0].Decision.Reason != policy.ReasonDegradedForecast {
		t.Fatalf("stale EC2 pricing: %+v", got.Findings[0].Decision)
	}
	if _, code, stderr := runDetectCmd(t, "-file", quietMining, "-ec2-pricing", examplePricing); code != 2 || !strings.Contains(stderr, "invalid cost input") {
		t.Fatalf("wrong table type: %d %s", code, stderr)
	}
}

func TestRunDetectSuppressions(t *testing.T) {
	rules := func(expires string) string {
		return writeFile(t, "s.json", `{"version":"sup-1","rules":[{"principal":"arn:aws:iam::123456789012:user/ml-platform",
			"indicators":["gpu_instance_launch","quota_increase_request"],"reason":"scheduled training","expires":"`+expires+`"}]}`)
	}
	got, code, stderr := runDetectCmd(t, "-file", trainingJob)
	if code != 0 || len(got.Findings) != 1 || got.Findings[0].Confidence != 72 {
		t.Fatalf("control: %d %+v %s", code, got.Findings, stderr)
	}
	got, code, stderr = runDetectCmd(t, "-file", trainingJob, "-suppressions", rules("2027-01-01T00:00:00Z"))
	if code != 0 || len(got.Findings) != 0 || len(got.Suppressed) != 2 || got.Suppressed[0].Reason != "scheduled training" {
		t.Fatalf("suppressed: %d %+v %s", code, got, stderr)
	}
	var out, errOut bytes.Buffer
	run([]string{"detect", "-file", trainingJob, "-suppressions", rules("2026-01-01T00:00:00Z")}, &out, &errOut, now)
	if !strings.Contains(errOut.String(), "1 suppression rule(s)") || !strings.Contains(out.String(), `"confidence": 72`) {
		t.Fatalf("expired rule: %s %s", errOut.String(), out.String())
	}
	bad := writeFile(t, "bad.json", `{"version":"s","rules":[{"principal":"*","indicators":["access_denied"],"reason":"r","expires":"2027-01-01T00:00:00Z"}]}`)
	if _, code, stderr := runDetectCmd(t, "-file", trainingJob, "-suppressions", bad); code != 2 || !strings.Contains(stderr, "bare wildcard") {
		t.Fatalf("bad rules: %d %s", code, stderr)
	}
}

func TestRunDetectConfigFile(t *testing.T) {
	cfg := writeFile(t, "cad.json", `{"ec2-pricing": "`+exampleEC2Pricing+`", "allow-containment": true, "threshold": 5000, "window": "2h"}`)
	got, code, stderr := runDetectCmd(t, "-file", quietMining, "-config", cfg)
	if code != 0 {
		t.Fatalf("exit %d %s", code, stderr)
	}
	// 145/h * 24h = 3480 < 5000 from the file.
	if d := got.Findings[0].Decision; d == nil || d.Reason != policy.ReasonBelowThreshold {
		t.Fatalf("config threshold not applied: %+v", d)
	}
	// The command line wins over the file.
	got, _, _ = runDetectCmd(t, "-file", quietMining, "-config", cfg, "-threshold", "100")
	if d := got.Findings[0].Decision; d.Action != policy.RecommendContainment {
		t.Fatalf("flag must override config: %+v", d)
	}
	for name, tc := range map[string]struct{ content, want string }{
		"unknown setting": {`{"treshold": 5}`, `"treshold" is not a setting`},
		"nested config":   {`{"config": "x"}`, `"config" is not a setting`},
		"bad value":       {`{"threshold": "lots"}`, "threshold"},
		"object value":    {`{"threshold": {"a": 1}}`, "must be a string, number or boolean"},
		"null value":      {`{"threshold": null}`, "must be a string, number or boolean"},
		"not an object":   {`[1]`, "must be a JSON object"},
	} {
		t.Run(name, func(t *testing.T) {
			_, code, stderr := runDetectCmd(t, "-file", quietMining, "-config", writeFile(t, "c.json", tc.content))
			if code != 2 || !strings.Contains(stderr, tc.want) {
				t.Fatalf("exit %d, stderr %q, want %q", code, stderr, tc.want)
			}
		})
	}
	if _, code, stderr := runDetectCmd(t, "-file", quietMining, "-config", "/nonexistent/cad.json"); code != 2 || !strings.Contains(stderr, "no such file") {
		t.Fatalf("missing config: %d %s", code, stderr)
	}
}

// Re-running detection over the same events must not re-record findings,
// or a polling watcher would reset approvals on every poll.
func TestRunDetectDoesNotReRecordUnchangedFindings(t *testing.T) {
	as(t, "alice-account")
	logPath, top, _ := approvalLog(t, "-approvals-required", "1")
	args := []string{"-file", incidentLog, "-evidence-log", logPath, "-usage", exampleUsage, "-pricing", examplePricing, "-allow-containment", "-approvals-required", "1"}
	first, _, _ := runDetectCmd(t, args...)
	if first.EvidenceHead.Records != 2 || first.Findings[0].EvidenceRecord == "" {
		t.Fatalf("identical rerun must append nothing: %+v", first.EvidenceHead)
	}
	if d, code, stderr := decide(t, "approve", "-evidence-log", logPath, "-incident", top, "-principal", ciDeploy,
		"-action", "deactivate-access-keys", "-expires", "1h", "-operator", "alice", "-reason", "r"); code != 0 || d.Status.State != incident.StateApproved {
		t.Fatalf("approve: %d %s", code, stderr)
	}
	again, _, _ := runDetectCmd(t, args...)
	if again.EvidenceHead.Records != 3 {
		t.Fatalf("rerun after approval must append nothing: %+v", again.EvidenceHead)
	}
	out, _, _ := runCmd(t, "approvals", "-evidence-log", logPath, "-incident", top)
	if !strings.Contains(out, `"state": "approved"`) {
		t.Fatalf("approval must survive an unchanged rerun: %s", out)
	}
	// A changed finding (different threshold changes the decision) is recorded and resets the approval.
	changed, _, _ := runDetectCmd(t, append(args, "-threshold", "1000000")...)
	// Only the top finding's decision changed; the low-confidence one is identical and is not re-recorded.
	if changed.EvidenceHead.Records != 4 {
		t.Fatalf("exactly the changed finding must be recorded: %+v", changed.EvidenceHead)
	}
	out, _, _ = runCmd(t, "approvals", "-evidence-log", logPath, "-incident", top)
	if !strings.Contains(out, `"state": "not_eligible"`) {
		t.Fatalf("a changed finding must reset the approval: %s", out)
	}
}

func TestRunDetectIdentityPivot(t *testing.T) {
	got, code, stderr := runDetectCmd(t, "-file", pivotLog, "-notify", "slack", "-notify-dry-run")
	if code != 0 || len(got.Findings) != 1 || got.Findings[0].Confidence != 96 || len(got.Findings[0].LinkedPrincipals) != 1 {
		t.Fatalf("pivot: %d %+v %s", code, got.Findings, stderr)
	}
	if !strings.Contains(string(got.Notifications[0].Payload), "Created identities") {
		t.Fatalf("alert must name the created identity: %s", got.Notifications[0].Payload)
	}
}

func TestRunHostScanNotifyAndEvidence(t *testing.T) {
	fail := false
	sent, done := hookServer(t, &fail)
	defer done()
	dir := t.TempDir()
	logPath, state := filepath.Join(dir, "evidence.jsonl"), filepath.Join(dir, "state.json")
	args := []string{"host-scan", "-file", hostFixtures + "attack_kinsing.json", "-notify", "webhook", "-alert-state", state, "-evidence-log", logPath}
	scan := func() hostScanOutput {
		t.Helper()
		out, code, stderr := runCmd(t, args...)
		var got hostScanOutput
		if code != 0 || json.Unmarshal([]byte(out), &got) != nil {
			t.Fatalf("exit %d %s %s", code, out, stderr)
		}
		return got
	}
	got := scan()
	// kdevtmpfsi (88.4) alerts; the idle kinsing dropper (51.0) also clears the default threshold of 50.
	if *sent != 2 || len(got.Notifications) != 2 || got.Notifications[0].Status != "sent" || got.Findings[0].EvidenceRecord == "" {
		t.Fatalf("first scan: sent %d %+v", *sent, got.Notifications)
	}
	if got.EvidenceHead.Records != 4 { // 2 host findings + 2 notifications
		t.Fatalf("evidence head: %+v", got.EvidenceHead)
	}
	if again := scan(); *sent != 2 || again.Notifications[0].Status != "suppressed_duplicate" {
		t.Fatalf("second scan must be de-duplicated: sent %d %+v", *sent, again.Notifications)
	}
	raw, _ := os.ReadFile(logPath)
	if !strings.Contains(string(raw), `"kind":"host_finding"`) || strings.Contains(string(raw), "/hook") {
		t.Fatalf("evidence log content: %s", raw)
	}
	// Host records do not disturb the approval view of the same log.
	if out, code, stderr := runCmd(t, "approvals", "-evidence-log", logPath); code != 0 || strings.TrimSpace(out) != "[]" {
		t.Fatalf("approvals over host records: %d %s %s", code, out, stderr)
	}
	if out, code, _ := runCmd(t, "evidence-verify", "-file", logPath); code != 0 || !strings.Contains(out, `"records"`) {
		t.Fatalf("verify: %d %s", code, out)
	}
	if _, code, stderr := runCmd(t, "host-scan", "-file", hostFixtures+"attack_kinsing.json", "-alert-state", state); code != 2 || !strings.Contains(stderr, "require -notify") {
		t.Fatalf("state without notify: %d %s", code, stderr)
	}
}

func TestRunSignedApprovals(t *testing.T) {
	dir := t.TempDir()
	keygen := func(name string) (string, incident.OperatorEntry) {
		t.Helper()
		keyPath := filepath.Join(dir, name+".key")
		out, code, stderr := runCmd(t, "keygen", "-operator", name, "-out", keyPath)
		var entry incident.OperatorEntry
		if code != 0 || json.Unmarshal([]byte(out), &entry) != nil || entry.Name != name {
			t.Fatalf("keygen: %d %s %s", code, out, stderr)
		}
		info, err := os.Stat(keyPath)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("key file mode: %v %v", info, err)
		}
		raw, _ := os.ReadFile(keyPath)
		var kf incident.KeyFile
		json.Unmarshal(raw, &kf)
		if strings.Contains(out, kf.PrivateKey) {
			t.Fatal("keygen printed the private key")
		}
		return keyPath, entry
	}
	aliceKey, alice := keygen("alice")
	bobKey, bob := keygen("bob")
	eveKey, _ := keygen("eve")
	if _, code, stderr := runCmd(t, "keygen", "-operator", "alice", "-out", aliceKey); code != 1 || !strings.Contains(stderr, "exists") {
		t.Fatalf("keygen must not overwrite: %d %s", code, stderr)
	}
	opsRaw, _ := json.Marshal(map[string]any{"operators": []incident.OperatorEntry{alice, bob}})
	ops := filepath.Join(dir, "operators.json")
	os.WriteFile(ops, opsRaw, 0o600)

	logPath, top, _ := approvalLog(t, "-require-signed-approvals")
	approve := func(extra ...string) (decisionOutput, int, string) {
		return decide(t, append([]string{"approve", "-evidence-log", logPath, "-incident", top, "-principal", ciDeploy,
			"-action", "deactivate-access-keys", "-expires", "2h", "-reason", "confirmed"}, extra...)...)
	}
	for name, tc := range map[string]struct {
		extra []string
		code  int
		want  string
	}{
		"unsigned":           {[]string{"-operator", "alice", "-operators", ops}, 1, "sign with the operator's key"},
		"no operators file":  {[]string{"-key", aliceKey}, 1, "not in the trusted operators file"},
		"untrusted operator": {[]string{"-key", eveKey, "-operators", ops}, 1, "not in the trusted operators file"},
		"name mismatch":      {[]string{"-key", aliceKey, "-operator", "bob", "-operators", ops}, 2, "does not match the key's operator"},
		"missing key file":   {[]string{"-key", aliceKey + ".nope", "-operators", ops}, 2, "no such file"},
		"bad key file":       {[]string{"-key", ops, "-operators", ops}, 2, "key file is not valid"},
		"bad operators file": {[]string{"-key", aliceKey, "-operators", aliceKey}, 2, "operators file"},
	} {
		t.Run(name, func(t *testing.T) {
			_, code, stderr := approve(tc.extra...)
			if code != tc.code || !strings.Contains(stderr, tc.want) {
				t.Fatalf("exit %d (want %d), stderr %q, want %q", code, tc.code, stderr, tc.want)
			}
		})
	}

	d, code, stderr := approve("-key", aliceKey, "-operators", ops)
	if code != 0 || d.Status.State != incident.StatePartiallyApproved || d.Status.Approvals[0].Signature == "" || d.Status.Approvals[0].Operator != "alice" {
		t.Fatalf("alice: %d %+v %s", code, d.Status, stderr)
	}
	d, code, stderr = approve("-key", bobKey, "-operators", ops)
	if code != 0 || d.Status.State != incident.StateApproved {
		t.Fatalf("bob: %d %+v %s", code, d.Status, stderr)
	}
	// Viewing without the operators file shows the approvals as unverified.
	out, _, _ := runCmd(t, "approvals", "-evidence-log", logPath, "-incident", top)
	if !strings.Contains(out, `"state": "pending"`) || !strings.Contains(out, `"unverified_approvals": 2`) {
		t.Fatalf("without operators: %s", out)
	}
	out, _, _ = runCmd(t, "approvals", "-evidence-log", logPath, "-incident", top, "-operators", ops)
	if !strings.Contains(out, `"state": "approved"`) {
		t.Fatalf("with operators: %s", out)
	}
	// One operator can still revoke without a key.
	if d, code, stderr := decide(t, "revoke", "-evidence-log", logPath, "-incident", top, "-operator", "carol", "-reason", "stop", "-operators", ops); code != 0 || d.Status.State != incident.StateRevoked {
		t.Fatalf("revoke: %d %+v %s", code, d.Status, stderr)
	}
	if _, code, stderr := runCmd(t, "keygen", "-operator", "x"); code != 2 || !strings.Contains(stderr, "are required") {
		t.Fatalf("keygen flags: %d %s", code, stderr)
	}
	if _, code, stderr := runDetectCmd(t, "-file", incidentLog, "-require-signed-approvals"); code != 2 || !strings.Contains(stderr, "require -evidence-log") {
		t.Fatalf("signed without log: %d %s", code, stderr)
	}
}

func TestRunDetectTextFormat(t *testing.T) {
	out, code, stderr := runCmd(t, "detect", "-file", incidentLog, "-ec2-pricing", exampleEC2Pricing, "-allow-containment", "-format", "text")
	if code != 0 {
		t.Fatalf("exit %d %s", code, stderr)
	}
	for _, want := range []string{"2 findings, highest confidence first.", "CONFIDENCE  DECISION", "98.6", "recommend_containment",
		"user/ci-deploy", "evidence: cryptojacking_chain", "6 events", "1 event,", "decision: alert (threat confidence below policy minimum)"} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q:\n%s", want, out)
		}
	}
	if strings.HasPrefix(strings.TrimSpace(out), "{") {
		t.Fatal("text format printed JSON")
	}
	out, _, _ = runCmd(t, "detect", "-file", trainingJob, "-format", "text", "-suppressions",
		writeFile(t, "s.json", `{"version":"s","rules":[{"principal":"arn:aws:iam::123456789012:user/ml-platform","indicators":["gpu_instance_launch","quota_increase_request"],"reason":"r","expires":"2027-01-01T00:00:00Z"}]}`))
	if !strings.Contains(out, "No findings.") || !strings.Contains(out, "Suppressed 2 indicator(s) on 2 event(s)") {
		t.Fatalf("suppressed text: %s", out)
	}
	out, _, _ = runCmd(t, "detect", "-file", incidentLog, "-format", "text", "-notify", "slack", "-notify-dry-run")
	if !strings.Contains(out, "Alerts: 1 dry_run, 1 skipped_below_threshold") {
		t.Fatalf("alert summary: %s", out)
	}
	if _, code, stderr := runCmd(t, "detect", "-file", incidentLog, "-format", "xml"); code != 2 || !strings.Contains(stderr, "-format must be") {
		t.Fatalf("bad format: %d %s", code, stderr)
	}
}

func TestRunHostScanTextFormat(t *testing.T) {
	out, code, stderr := runCmd(t, "host-scan", "-file", hostFixtures+"attack_kinsing.json", "-format", "text")
	if code != 0 || !strings.Contains(out, "Host db-03") || !strings.Contains(out, "2 suspicious process(es).") || !strings.Contains(out, "kdevtmpfsi") {
		t.Fatalf("host text: %d %s %s", code, out, stderr)
	}
	out, _, _ = runCmd(t, "host-scan", "-file", hostFixtures+"benign_web_server.json", "-format", "text")
	if !strings.Contains(out, "no suspicious processes.") {
		t.Fatalf("benign host text: %s", out)
	}
	if _, code, _ := runCmd(t, "host-scan", "-file", hostFixtures+"benign_web_server.json", "-format", "yaml"); code != 2 {
		t.Fatal("bad host format accepted")
	}
}

func TestRunNotifyTest(t *testing.T) {
	fail := false
	sent, done := hookServer(t, &fail)
	defer done()
	out, code, stderr := runCmd(t, "notify-test", "-notify", "slack")
	if code != 0 || *sent != 1 || !strings.Contains(out, "Test alert delivered") {
		t.Fatalf("notify-test: %d sent %d %s %s", code, *sent, out, stderr)
	}
	fail = true
	if _, code, stderr := runCmd(t, "notify-test", "-notify", "webhook"); code != 1 || !strings.Contains(stderr, "HTTP 400") {
		t.Fatalf("failed delivery: %d %s", code, stderr)
	}
	for name, tc := range map[string]struct {
		env  string
		args []string
		want string
	}{
		"no format": {"https://example.com/hook", nil, "unknown format"},
		"no url":    {"", []string{"-notify", "slack"}, "is not set"},
		"http url":  {"http://example.com/SECRETTOKEN", []string{"-notify", "slack"}, "must use https"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(webhookEnv, tc.env)
			_, code, stderr := runCmd(t, append([]string{"notify-test"}, tc.args...)...)
			if code != 2 || !strings.Contains(stderr, tc.want) || strings.Contains(stderr, "SECRETTOKEN") {
				t.Fatalf("exit %d, stderr %q, want %q", code, stderr, tc.want)
			}
		})
	}
}

func TestRunPricingImport(t *testing.T) {
	item := func(region, typ, usd string) string {
		p := map[string]any{
			"product": map[string]any{"productFamily": "Compute Instance", "attributes": map[string]string{
				"instanceType": typ, "regionCode": region, "operatingSystem": "Linux", "tenancy": "Shared", "preInstalledSw": "NA", "capacitystatus": "Used"}},
			"terms": map[string]any{"OnDemand": map[string]any{"T": map[string]any{"priceDimensions": map[string]any{
				"R": map[string]any{"unit": "Hrs", "pricePerUnit": map[string]string{"USD": usd}}}}}},
		}
		raw, _ := json.Marshal(p)
		return string(raw)
	}
	file := func(items ...string) string {
		raw, _ := json.Marshal(map[string]any{"PriceList": items})
		return writeFile(t, "pl.json", string(raw))
	}
	east := file(item("us-east-1", "g4dn.12xlarge", "3.912"), item("us-east-1", "g5.12xlarge", "5.672"))
	west := file(item("eu-west-1", "g5.12xlarge", "6.3"))
	out, code, stderr := runCmd(t, "pricing-import", "-file", east, "-file", west)
	if code != 0 || !strings.Contains(stderr, "imported 3 prices in 2 region(s)") {
		t.Fatalf("import: %d %s", code, stderr)
	}
	table, err := cost.LoadEC2Pricing(strings.NewReader(out))
	if err != nil || table.Version != "aws-ec2-2026-11-04" || table.Regions["eu-west-1"]["g5.12xlarge"] != 6.3 {
		t.Fatalf("imported table: %+v %v", table, err)
	}
	// The imported table prices the quiet-mining fixture: 10 x (3.912 + 3.912 + 6.3) is not
	// right because us-west-2 is missing, so the decision degrades instead of guessing.
	got, _, _ := runDetectCmd(t, "-file", quietMining, "-ec2-pricing", writeFile(t, "ec2.json", out), "-allow-containment")
	if d := got.Findings[0].Decision; d.Reason != policy.ReasonDegradedForecast {
		t.Fatalf("missing region must degrade: %+v", d)
	}
	out, _, _ = runCmd(t, "pricing-import", "-file", east, "-version", "prices-q4")
	if !strings.Contains(out, `"version": "prices-q4"`) {
		t.Fatalf("custom version: %s", out)
	}
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no file":      {nil, "-file is required"},
		"missing file": {[]string{"-file", "nope.json"}, "no such file"},
		"bad file":     {[]string{"-file", writeFile(t, "x.json", `{"x":1}`)}, "missing \"PriceList\""},
		"no prices":    {[]string{"-file", file(item("us-east-1", "g5.xlarge", "0"))}, "no regions"},
	} {
		t.Run(name, func(t *testing.T) {
			_, code, stderr := runCmd(t, append([]string{"pricing-import"}, tc.args...)...)
			if code != 2 || !strings.Contains(stderr, tc.want) {
				t.Fatalf("exit %d, stderr %q, want %q", code, stderr, tc.want)
			}
		})
	}
}

// The shipped example config must stay valid for cad detect, called the way
// the systemd unit's cad-watch calls it (with -notify and -alert-state).
func TestExampleConfig(t *testing.T) {
	got, code, stderr := runDetectCmd(t, "-file", incidentLog, "-config", "../../examples/cad.example.json",
		"-notify", "slack", "-notify-dry-run", "-alert-state", filepath.Join(t.TempDir(), "state.json"))
	if code != 0 || len(got.Findings) != 2 || len(got.Notifications) != 2 {
		t.Fatalf("example config: %d %s", code, stderr)
	}
}

// A directory laid out like a synced CloudTrail bucket is read as one log.
func TestDetectReadsDirectory(t *testing.T) {
	dir := t.TempDir()
	day := filepath.Join(dir, "AWSLogs", "123456789012", "CloudTrail", "us-east-1", "2026", "11", "04")
	os.MkdirAll(day, 0o755)
	raw, _ := os.ReadFile(incidentLog)
	var doc struct{ Records []json.RawMessage }
	json.Unmarshal(raw, &doc)
	half := len(doc.Records) / 2
	write := func(name string, recs []json.RawMessage, gz bool) {
		body, _ := json.Marshal(map[string]any{"Records": recs})
		if gz {
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			zw.Write(body)
			zw.Close()
			body = buf.Bytes()
		}
		os.WriteFile(filepath.Join(day, name), body, 0o600)
	}
	write("part1.json.gz", doc.Records[:half], true)
	write("part2.json", doc.Records[half-1:], false) // overlaps one event with part1
	// Files the reader must ignore: digests, hidden files and other extensions.
	os.MkdirAll(filepath.Join(dir, "AWSLogs", "123456789012", "CloudTrail-Digest"), 0o755)
	os.WriteFile(filepath.Join(dir, "AWSLogs", "123456789012", "CloudTrail-Digest", "d.json.gz"), []byte("not a log"), 0o600)
	os.WriteFile(filepath.Join(day, ".partial.json"), []byte("not a log"), 0o600)
	os.WriteFile(filepath.Join(day, "notes.txt"), []byte("x"), 0o600)

	fromDir, code, stderr := runDetectCmd(t, "-file", dir)
	if code != 0 {
		t.Fatalf("exit %d %s", code, stderr)
	}
	fromFile, _, _ := runDetectCmd(t, "-file", incidentLog)
	if !reflect.DeepEqual(fromDir.Findings, fromFile.Findings) {
		t.Fatalf("a split directory must give the same findings as the whole file:\n%+v\n%+v", fromDir.Findings, fromFile.Findings)
	}
	out, code, _ := runCmd(t, "cloudtrail", "-file", dir)
	if code != 0 || !strings.Contains(out, `"events": 10`) {
		t.Fatalf("cloudtrail over a directory must de-duplicate the overlap: %s", out)
	}

	empty := t.TempDir()
	if _, code, stderr := runDetectCmd(t, "-file", empty); code != 2 || !strings.Contains(stderr, "contains no .json") {
		t.Fatalf("empty directory: %d %s", code, stderr)
	}
	write("bad.json", nil, false)
	os.WriteFile(filepath.Join(day, "bad.json"), []byte("{"), 0o600)
	if _, code, stderr := runDetectCmd(t, "-file", dir); code != 2 || !strings.Contains(stderr, "bad.json") {
		t.Fatalf("a bad file must be named: %d %s", code, stderr)
	}
}
