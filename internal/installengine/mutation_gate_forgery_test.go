// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package installengine

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMutationGateZeroKillForgeries(t *testing.T) {
	for _, tc := range []struct {
		name          string
		forgeEfficacy bool
		forgeCoverage bool
	}{
		{"F01_claims_100_100", true, true},
		// Coverage is honestly 100 for one LIVED mutant, even with no kills.
		{"claims_only_efficacy_100", true, false},
		{"honest_0K_1L_0NC", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := mutationGateReport(0, 1, 0)
			if tc.forgeEfficacy {
				report.TestEfficacy = 100
			}
			if tc.forgeCoverage {
				report.MutationsCoverage = 100
			}
			code, out := runMutationChecker(t, report)
			if code != 1 {
				t.Fatalf("zero-kill report accepted: exit code = %d, want 1; output:\n%s", code, out)
			}
			if tc.forgeEfficacy {
				if !strings.Contains(out, "FAIL: invalid test_efficacy: expected 0 from mutation statuses") {
					t.Fatalf("missing zero-kill summary-mismatch diagnostic:\n%s", out)
				}
				return
			}
			if !strings.HasPrefix(out, "FAIL ") || strings.Contains(out, "invalid") ||
				!strings.Contains(out, "test_efficacy: 0.00% (required >= 90%)") {
				t.Fatalf("honest zero-kill report missing threshold diagnostic:\n%s", out)
			}
		})
	}
}

func TestMutationGateDuplicateKeyForgeries(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		killed, lived, notCovered int
		metric                    string
	}{
		{"F07_efficacy", 8, 2, 0, "test_efficacy"},
		{"coverage", 8, 0, 2, "mutations_coverage"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := mutationGateReport(tc.killed, tc.lived, tc.notCovered)
			raw := mutationGateDuplicateSummary(t, report, tc.metric)
			code, out := runMutationCheckerRawReport(t, raw, "90", "90")
			if code != 1 {
				t.Fatalf("duplicate-key forgery accepted: exit code = %d, want 1; output:\n%s", code, out)
			}
			if !strings.Contains(out, "FAIL: invalid "+tc.metric+": expected 80 from mutation statuses") {
				t.Fatalf("missing duplicate-key summary-mismatch diagnostic for %s:\n%s", tc.metric, out)
			}
		})
	}
}

func mutationGateDuplicateSummary(t *testing.T, report gremlinsOutputResult, metric string) []byte {
	t.Helper()
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal honest report: %v", err)
	}
	// Splice bytes after marshaling: a map or struct cannot retain both keys.
	return append(raw[:len(raw)-1], []byte(`, "`+metric+`": 100}`)...)
}

// Raw-byte counterpart of runMutationCheckerWithThresholds: preserve duplicate
// keys while running the real checker with the same override and exit handling.
func runMutationCheckerRawReport(t *testing.T, raw []byte, efficacy, coverage string) (int, string) {
	t.Helper()
	checkerPath := "../../hack/check-mutation-report.py"
	if override := os.Getenv("ARCADECTL_MUTATION_CHECKER"); override != "" {
		checkerPath = override
	}
	reportPath := filepath.Join(t.TempDir(), "adminauth.json")
	if err := os.WriteFile(reportPath, raw, 0o600); err != nil {
		t.Fatalf("write raw report fixture: %v", err)
	}
	cmd := exec.Command("python3", checkerPath, reportPath, efficacy, coverage)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return 0, string(out)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("run real mutation checker: %v\n%s", err, out)
	}
	return exitErr.ExitCode(), string(out)
}
