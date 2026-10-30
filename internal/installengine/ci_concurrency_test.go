// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package installengine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v3"
)

const (
	// Assertion edit, independently remaking 1b8f67b for #113: PRs share a ref
	// and cancel; non-PR runs need run_id as well as SHA so even two queued
	// manual runs of the same commit cannot replace one another.
	wantWorkflowConcurrencyGroup            = "${{ github.workflow }}-${{ github.event_name == 'pull_request' && github.ref || format('{0}-{1}', github.sha, github.run_id) }}"
	wantWorkflowConcurrencyCancelInProgress = "${{ github.event_name == 'pull_request' }}"
)

func validWorkflowConcurrency(group string, cancelInProgress any) bool {
	cancelExpr, ok := cancelInProgress.(string)
	return ok && group == wantWorkflowConcurrencyGroup && cancelExpr == wantWorkflowConcurrencyCancelInProgress
}

func TestWorkflowConcurrencyCancelsPullRequestsOnly(t *testing.T) {
	if !validWorkflowConcurrency(wantWorkflowConcurrencyGroup, wantWorkflowConcurrencyCancelInProgress) {
		t.Fatal("PR-only workflow concurrency positive control refused")
	}
	for _, bad := range []struct {
		group            string
		cancelInProgress any
	}{
		{"", wantWorkflowConcurrencyCancelInProgress},
		{"${{ github.workflow }}-${{ github.ref }}", wantWorkflowConcurrencyCancelInProgress},
		{"${{ github.workflow }}-${{ github.sha }}", wantWorkflowConcurrencyCancelInProgress},
		{"ci-${{ github.workflow }}-${{ github.ref }}", wantWorkflowConcurrencyCancelInProgress},
		{"installer-performance-${{ github.ref }}", wantWorkflowConcurrencyCancelInProgress},
		{"ci-${{ github.workflow }}-${{ github.ref }}", true},
		{"installer-performance-${{ github.ref }}", true},
		{wantWorkflowConcurrencyGroup, nil},
		{wantWorkflowConcurrencyGroup, true},
		{wantWorkflowConcurrencyGroup, false},
		{wantWorkflowConcurrencyGroup, "true"},
		{wantWorkflowConcurrencyGroup, "${{ true }}"},
		{wantWorkflowConcurrencyGroup, "${{ github.event_name != 'push' }}"},
	} {
		if validWorkflowConcurrency(bad.group, bad.cancelInProgress) {
			t.Fatalf("unsafe workflow concurrency accepted: group=%q cancel-in-progress=%v", bad.group, bad.cancelInProgress)
		}
	}

	// Assertion edit: delegate the same file predicates to a directory checker
	// so fixture tests exercise the real enumeration and concurrency checks.
	if err := checkWorkflowConcurrencyDirectory("../../.github/workflows"); err != nil {
		t.Fatal(err)
	}
}

func checkWorkflowConcurrencyDirectory(dir string) error {
	// Assertion edit: enumerate both workflow extensions instead of pinning two
	// paths. #134's security.yml must not bypass #113's queued-run invariant.
	var paths []string
	for _, pattern := range []string{"*.yml", "*.yaml"} {
		matches, err := filepath.Glob(filepath.Join(dir, pattern))
		if err != nil {
			return fmt.Errorf("enumerate workflows in %s: %w", dir, err)
		}
		paths = append(paths, matches...)
	}
	if len(paths) == 0 {
		return fmt.Errorf("no workflow files in %s", dir)
	}
	found := make(map[string]bool, len(paths))
	for _, path := range paths {
		found[filepath.Base(path)] = true
	}
	for _, name := range []string{"ci.yml", "installer-performance.yml"} {
		if !found[name] {
			return fmt.Errorf("missing required workflow %s in %s", name, dir)
		}
	}
	for _, path := range paths {
		if err := checkWorkflowConcurrencyFile(path); err != nil {
			return err
		}
	}
	return nil
}

func checkWorkflowConcurrencyFile(path string) error {
	body, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("workflow source %s unavailable: %w", path, err)
	}
	var workflow struct {
		Concurrency struct {
			Group            string `yaml:"group"`
			CancelInProgress any    `yaml:"cancel-in-progress"`
		} `yaml:"concurrency"`
		Jobs map[string]struct {
			Concurrency any `yaml:"concurrency"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(body, &workflow); err != nil {
		return fmt.Errorf("workflow %s malformed: %w", path, err)
	}
	// Assertion edit: return the original group/cancellation rejection instead
	// of terminating here, so negative fixtures can assert the exact refusal.
	if !validWorkflowConcurrency(workflow.Concurrency.Group, workflow.Concurrency.CancelInProgress) {
		return fmt.Errorf("workflow %s concurrency must pin group=%q and cancel-in-progress=%q; got group=%q cancel-in-progress=%v",
			path, wantWorkflowConcurrencyGroup, wantWorkflowConcurrencyCancelInProgress,
			workflow.Concurrency.Group, workflow.Concurrency.CancelInProgress)
	}
	// Assertion edit: preserve the nonempty-jobs predicate through error return.
	if len(workflow.Jobs) == 0 {
		return fmt.Errorf("workflow %s declares no jobs", path)
	}
	for name, job := range workflow.Jobs {
		// Assertion edit: preserve the ban on every job-level override through
		// error return; fixture tests must observe this same check.
		if job.Concurrency != nil {
			return fmt.Errorf("workflow %s job %s overrides top-level concurrency: %v", path, name, job.Concurrency)
		}
	}
	return nil
}

func workflowConcurrencyFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"ci.yml", "installer-performance.yml"} {
		body, err := os.ReadFile(filepath.Join("../../.github/workflows", name))
		if err != nil {
			t.Fatal(err)
		}
		writeWorkflowConcurrencyFixture(t, dir, name, string(body))
	}
	return dir
}

func writeWorkflowConcurrencyFixture(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestWorkflowConcurrencyRejectsSecurityWorkflow(t *testing.T) {
	dir := workflowConcurrencyFixture(t)
	if err := checkWorkflowConcurrencyDirectory(dir); err != nil {
		t.Fatalf("valid workflow fixture refused: %v", err)
	}
	body, err := os.ReadFile("testdata/workflow-concurrency/security.yml")
	if err != nil {
		t.Fatal(err)
	}
	writeWorkflowConcurrencyFixture(t, dir, "security.yml", string(body))
	err = checkWorkflowConcurrencyDirectory(dir)
	if err == nil || !strings.Contains(err.Error(), "security.yml concurrency must pin group=") {
		t.Fatalf("unsafe third workflow security.yml must fail the concurrency assertion; got %v", err)
	}
}

func TestWorkflowConcurrencyDirectoryAdversarial(t *testing.T) {
	group := wantWorkflowConcurrencyGroup
	cancel := wantWorkflowConcurrencyCancelInProgress
	workflow := func(g, c string) string {
		return fmt.Sprintf("concurrency:\n  group: %q\n  cancel-in-progress: %s\njobs:\n  test:\n    runs-on: ubuntu-latest\n", g, c)
	}
	for _, tc := range []struct {
		name string
		file string
		body string
		want string
	}{
		{"missing top-level concurrency", "extra.yml", "jobs:\n  test: {}\n", "concurrency must pin group="},
		{"job-level concurrency only", "extra.yml", "jobs:\n  test:\n    concurrency:\n      group: job-only\n      cancel-in-progress: true\n", "concurrency must pin group="},
		{"yaml extension", "extra.yaml", workflow("${{ github.workflow }}-${{ github.ref }}", cancel), "concurrency must pin group="},
		{"group whitespace", "extra.yml", workflow(group+" ", cancel), "concurrency must pin group="},
		{"group prefix", "extra.yml", workflow("ci-"+group, cancel), "concurrency must pin group="},
		{"unconditional cancellation", "extra.yml", workflow(group, "true"), "concurrency must pin group="},
		{"non-PR SHA only", "extra.yml", workflow("${{ github.workflow }}-${{ github.event_name == 'pull_request' && github.ref || github.sha }}", cancel), "concurrency must pin group="},
		{"job override", "extra.yml", workflow(group, cancel) + "    concurrency: job-override\n", "job test overrides top-level concurrency"},
		{"no jobs", "extra.yml", fmt.Sprintf("concurrency:\n  group: %q\n  cancel-in-progress: %s\n", group, cancel), "declares no jobs"},
		{"malformed YAML", "extra.yml", "concurrency: [\n", "malformed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := workflowConcurrencyFixture(t)
			writeWorkflowConcurrencyFixture(t, dir, tc.file, tc.body)
			err := checkWorkflowConcurrencyDirectory(dir)
			if err == nil || !strings.Contains(err.Error(), tc.file) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("unsafe workflow %s must be rejected with %q; got %v", tc.file, tc.want, err)
			}
		})
	}
}

func TestWorkflowConcurrencyDirectoryDiscovery(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		err := checkWorkflowConcurrencyDirectory(t.TempDir())
		if err == nil || !strings.Contains(err.Error(), "no workflow files") {
			t.Fatalf("empty discovery must fail explicitly; got %v", err)
		}
	})
	for _, name := range []string{"ci.yml", "installer-performance.yml"} {
		t.Run("missing "+name, func(t *testing.T) {
			dir := workflowConcurrencyFixture(t)
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
			err := checkWorkflowConcurrencyDirectory(dir)
			if err == nil || !strings.Contains(err.Error(), "missing required workflow "+name) {
				t.Fatalf("missing required workflow %s must fail explicitly; got %v", name, err)
			}
		})
	}
	t.Run("safe yaml and ignored non-workflow", func(t *testing.T) {
		dir := workflowConcurrencyFixture(t)
		body, err := os.ReadFile(filepath.Join(dir, "ci.yml"))
		if err != nil {
			t.Fatal(err)
		}
		writeWorkflowConcurrencyFixture(t, dir, "extra.yaml", string(body))
		writeWorkflowConcurrencyFixture(t, dir, "README.md", "not YAML: [")
		if err := checkWorkflowConcurrencyDirectory(dir); err != nil {
			t.Fatalf("valid yaml workflow or non-workflow ignored file refused: %v", err)
		}
	})
}
