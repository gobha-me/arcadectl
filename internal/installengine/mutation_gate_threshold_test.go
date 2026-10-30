// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package installengine

import (
	"strconv"
	"strings"
	"testing"
)

// Give every generated mutant its own location, including the large boundary
// fixtures. The existing subprocess harness writes each report in t.TempDir().
func mutationGateReport(killed, lived, notCovered int) gremlinsOutputResult {
	mutations := make([]gremlinsMutation, 0, killed+lived+notCovered)
	for _, group := range []struct {
		status string
		count  int
	}{
		{"KILLED", killed},
		{"LIVED", lived},
		{"NOT COVERED", notCovered},
	} {
		for range group.count {
			mutations = append(mutations, gremlinsMutation{
				Type:   "CONDITIONALS_BOUNDARY",
				Status: group.status,
				Line:   len(mutations) + 1,
				Column: 3,
			})
		}
	}
	return buildGremlinsReport([]gremlinsOutputFile{{
		Filename: "threshold_subject.go", Mutations: mutations,
	}})
}

func TestMutationGateThresholdBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		killed, lived, notCovered int
		wantCode                  int
		failingMetric             string
	}{
		{"efficacy_80", 8, 2, 0, 1, "test_efficacy"},
		{"coverage_80", 8, 0, 2, 1, "mutations_coverage"},
		{"efficacy_exact_90", 9, 1, 0, 0, ""},
		{"coverage_exact_90", 9, 0, 1, 0, ""},
		{"both_exact_90", 81, 9, 10, 0, ""},
		// 81818/90910*100 = 89.99890001099989, despite printing as 90.00.
		{"efficacy_89_9989", 81818, 9092, 0, 1, "test_efficacy"},
		{"coverage_89_9989", 81818, 0, 9092, 1, "mutations_coverage"},
		// A repeating fraction is valid when its summary retains full precision.
		{"honest_repeating_fractions", 59, 6, 4, 0, ""},
		{"zero_covered", 0, 0, 4, 1, "test_efficacy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := mutationGateReport(tc.killed, tc.lived, tc.notCovered)
			code, out := runMutationChecker(t, report)
			if code != tc.wantCode {
				t.Fatalf("exit code = %d, want %d; output:\n%s", code, tc.wantCode, out)
			}
			if tc.wantCode == 0 {
				if !strings.HasPrefix(out, "PASS ") {
					t.Fatalf("passing report missing PASS diagnostic:\n%s", out)
				}
				return
			}
			if !strings.HasPrefix(out, "FAIL ") || strings.Contains(out, "invalid") ||
				!strings.Contains(out, tc.failingMetric+": ") || !strings.Contains(out, "(required >= 90%)") {
				t.Fatalf("honest report missing threshold failure for %s:\n%s", tc.failingMetric, out)
			}
			if tc.killed > 0 {
				otherMetric := "mutations_coverage"
				if tc.failingMetric == otherMetric {
					otherMetric = "test_efficacy"
				}
				if strings.Contains(out, otherMetric+": ") {
					t.Fatalf("metric above threshold also failed (%s):\n%s", otherMetric, out)
				}
			}
		})
	}
}

func TestMutationGateForgedPercentages(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		killed, lived, notCovered int
		metric                    string
		claimed                   float64
	}{
		{"rounded_efficacy", 59, 6, 0, "test_efficacy", 90.77},
		{"rounded_coverage", 59, 0, 6, "mutations_coverage", 90.77},
		// Both derived metrics still pass: rejection must come from reconciliation.
		// The 2.5 point discrepancy distinguishes abs_tol=1 from abs_tol=25.
		{"efficacy_inflated_2_5_points", 19, 1, 0, "test_efficacy", 97.5},
		{"coverage_inflated_2_5_points", 19, 0, 1, "mutations_coverage", 97.5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := mutationGateReport(tc.killed, tc.lived, tc.notCovered)
			if tc.metric == "test_efficacy" {
				report.TestEfficacy = tc.claimed
			} else {
				report.MutationsCoverage = tc.claimed
			}
			code, out := runMutationChecker(t, report)
			if code != 1 {
				t.Fatalf("forged summary accepted: exit code = %d, want 1; output:\n%s", code, out)
			}
			if !strings.Contains(out, "invalid "+tc.metric+": expected ") ||
				!strings.Contains(out, "from mutation statuses") {
				t.Fatalf("missing summary-mismatch diagnostic for %s:\n%s", tc.metric, out)
			}
		})
	}
}

func TestMutationGateDistinctThresholds(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		killed, lived, notCovered int
		wantCode                  int
	}{
		// 95% efficacy, ~86.96% coverage: swapping 95/85 would fail coverage.
		{"passes_with_correct_metric_order", 19, 1, 3, 0},
		// 90% efficacy, 100% coverage: swapping 95/85 would wrongly pass.
		{"fails_with_correct_metric_order", 18, 2, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := mutationGateReport(tc.killed, tc.lived, tc.notCovered)
			code, out := runMutationCheckerWithThresholds(t, report, "95", "85")
			if code != tc.wantCode {
				t.Fatalf("thresholds efficacy=95 coverage=85: exit code = %d, want %d; output:\n%s", code, tc.wantCode, out)
			}
			if tc.wantCode == 0 {
				if !strings.HasPrefix(out, "PASS ") {
					t.Fatalf("passing report missing PASS diagnostic:\n%s", out)
				}
				return
			}
			if !strings.Contains(out, "test_efficacy: 90.00% (required >= 95%)") ||
				strings.Contains(out, "invalid") || strings.Contains(out, "mutations_coverage: ") {
				t.Fatalf("expected only efficacy threshold failure:\n%s", out)
			}
		})
	}
}

func TestMutationGateToleranceDoesNotRaiseDerivedMetric(t *testing.T) {
	for _, metric := range []string{"test_efficacy", "mutations_coverage"} {
		t.Run(metric, func(t *testing.T) {
			report := mutationGateReport(37, 3, 0)
			efficacy, coverage := "90", "90"
			if metric == "test_efficacy" {
				report.TestEfficacy += 1e-11
				efficacy = strconv.FormatFloat(report.TestEfficacy, 'g', -1, 64)
			} else {
				report = mutationGateReport(37, 0, 3)
				report.MutationsCoverage += 1e-11
				coverage = strconv.FormatFloat(report.MutationsCoverage, 'g', -1, 64)
			}
			code, out := runMutationCheckerWithThresholds(t, report, efficacy, coverage)
			if code != 1 {
				t.Fatalf("summary tolerance raised derived metric: exit code = %d, want 1; output:\n%s", code, out)
			}
			if !strings.HasPrefix(out, "FAIL ") || strings.Contains(out, "invalid") ||
				!strings.Contains(out, metric+": ") || !strings.Contains(out, "(required >= ") {
				t.Fatalf("expected threshold failure after accepting calculation noise:\n%s", out)
			}
		})
	}
}
