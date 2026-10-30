// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package lintpolicy

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	nonAuthorStackBase    = "beba5e12c81455768f0beceaca0b2cbd21125dc7"
	nonAuthorReviewedHead = "3424601ddd5e0c32874d7986f0ff4cc98a7cdee9"
)

// This acceptance probe uses complete committed source trees and the real gate.
// ARCADECTL_NONAUTHOR_GATE may select a real earlier gate for red-first review;
// it never substitutes a linter. Config overrides likewise support hand mutants.
func TestNonAuthorLintProbeHistory(t *testing.T) {
	tool, err := exec.LookPath("golangci-lint")
	if err != nil {
		if os.Getenv("ARCADECTL_REQUIRE_LINT_TOOL") == "1" {
			t.Fatal("required real golangci-lint unavailable:", err)
		}
		t.Skip("real golangci-lint unavailable")
	}
	root := strings.TrimSpace(nonAuthorMustRun(t, "", nil, "git", "rev-parse", "--show-toplevel"))
	t.Logf("real linter %s: %s", tool, nonAuthorMustRun(t, root, nil, tool, "version"))
	dir := t.TempDir()
	// The real linter locks its temporary directory; isolate this probe from
	// other real-tool tests and developer lint processes on the same host.
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("GOLANGCI_LINT_CACHE", t.TempDir())
	for _, ref := range []string{nonAuthorStackBase, nonAuthorReviewedHead} {
		archive := nonAuthorMustRun(t, root, nil, "git", "archive", ref)
		nonAuthorMustRun(t, dir, strings.NewReader(archive), "tar", "-xf", "-")
		if ref == nonAuthorStackBase {
			nonAuthorMustRun(t, dir, nil, "git", "init", "-q")
		}
		nonAuthorCommit(t, dir, ref)
	}
	head := strings.TrimSpace(nonAuthorMustRun(t, dir, nil, "git", "rev-parse", "HEAD"))
	base := strings.TrimSpace(nonAuthorMustRun(t, dir, nil, "git", "rev-parse", "HEAD^"))
	// Read the actual working-tree gate/config so local reviews exercise changes.
	for _, name := range []string{"hack/lint-new-findings.sh", ".golangci.yml", ".golangci-new.yml"} {
		source := filepath.Join(root, name)
		if name == ".golangci-new.yml" && os.Getenv("ARCADECTL_NONAUTHOR_NEW_CONFIG") != "" {
			source = os.Getenv("ARCADECTL_NONAUTHOR_NEW_CONFIG")
		}
		nonAuthorWrite(t, filepath.Join(dir, name), nonAuthorRead(t, source))
	}
	gate := os.Getenv("ARCADECTL_NONAUTHOR_GATE")
	if gate == "" {
		gate = filepath.Join(dir, "hack/lint-new-findings.sh")
	}
	// Preserve the real gate/config overlays across resetting fixture commits.
	nonAuthorCommit(t, dir, "gate under review")
	clean := strings.TrimSpace(nonAuthorMustRun(t, dir, nil, "git", "rev-parse", "HEAD"))
	env := []string{"LINT_BASE_SHA=" + base, "GITHUB_EVENT_NAME=pull_request"}

	t.Run("unchanged_head_keeps_every_baseline_exclusion", func(t *testing.T) {
		out, code := nonAuthorRun(t, dir, nil, nil, tool, "run", "--config=.golangci.yml", "--issues-exit-code=1", "./...")
		t.Logf("gate exit=%d: %s", code, out)
		if code != 0 || !strings.Contains(out, "0 issues.") {
			t.Fatalf("unchanged %s must retain zero baseline findings; exit=%d\n%s", head, code, out)
		}
	})
	t.Run("no_new_violation_passes", func(t *testing.T) {
		out, code := nonAuthorRun(t, dir, env, nil, "bash", gate)
		t.Logf("gate exit=%d: %s", code, out)
		if code != 0 || !strings.Contains(out, "0 issues.") {
			t.Fatalf("clean history rejected; exit=%d\n%s", code, out)
		}
	})

	for _, probe := range []struct {
		name, path, fixture, line string
		generic                   bool
	}{
		{"generic_baselined_file", "internal/installengine/admission_read_catalog_test.go", "channel_receive.go.txt", "\tcase <-done:", true},
		{"second_generic_baselined_file", "internal/installengine/baseline_access_concurrency_test.go", "channel_receive.go.txt", "\tcase <-done:", true},
		{"identical_body_close", "cmd/arcadectl-api/main_test.go", "body_close.go.txt", "\tresponse.Body.Close()", false},
		{"new_unbaselined_file", "cmd/arcadectl-api/non_author_probe_test.go", "new_file.go.txt", "\tresponse.Body.Close()", false},
	} {
		t.Run(probe.name, func(t *testing.T) {
			nonAuthorMustRun(t, dir, nil, "git", "reset", "--hard", clean)
			nonAuthorMustRun(t, dir, nil, "git", "clean", "-fd")
			path := filepath.Join(dir, probe.path)
			var original []byte
			identicalLine := probe.line
			if probe.name != "new_unbaselined_file" {
				original = nonAuthorRead(t, path)
				// Demand an actual identical old source line, not merely similar code.
				found := false
				for _, line := range strings.Split(string(original), "\n") {
					if strings.TrimSpace(line) == strings.TrimSpace(probe.line) {
						found = true
						identicalLine = line
						break
					}
				}
				if !found {
					t.Fatal("fixture no longer duplicates an existing baseline line")
				}
			}
			if probe.generic {
				baseline := string(nonAuthorRead(t, filepath.Join(dir, ".golangci.yml")))
				pathRule := "path: '^" + strings.ReplaceAll(probe.path, ".", `\.`) + "$'"
				start := strings.Index(baseline, pathRule)
				if start < 0 || !strings.Contains(strings.SplitN(baseline[start:], "source:", 2)[0], "text: '^Error return value is not checked$'") {
					t.Fatal("probe file lacks the required generic errcheck baseline rule")
				}
			}
			addition := nonAuthorRead(t, filepath.Join(root, "hack/lintpolicy/testdata/non_author", probe.fixture))
			addition = bytes.Replace(addition, []byte(probe.line), []byte(identicalLine), 1)
			line := bytes.Count(original, []byte("\n")) + strings.Count(strings.SplitN(string(addition), identicalLine, 2)[0], "\n") + 1
			nonAuthorWrite(t, path, append(original, addition...))
			nonAuthorCommit(t, dir, "independent unchecked error probe")
			out, code := nonAuthorRun(t, dir, env, nil, "bash", gate)
			location := fmt.Sprintf("%s:%d:", probe.path, line)
			if code != 1 {
				t.Errorf("new violation accepted or gate malfunctioned: want exit 1, got %d\n%s", code, out)
			}
			t.Logf("expected %s; gate exit=%d\n%s", location, code, out)
			found := false
			for _, reportLine := range strings.Split(out, "\n") {
				if strings.Contains(reportLine, location) && strings.Contains(reportLine, "(errcheck)") {
					found = true
				}
			}
			if !found {
				t.Errorf("report must identify new errcheck at %s\n%s", location, out)
			}
		})
	}

	t.Run("scheduled_sibling_anchor_is_not_ancestral", func(t *testing.T) {
		nonAuthorMustRun(t, dir, nil, "git", "reset", "--hard", clean)
		nonAuthorMustRun(t, dir, nil, "git", "clean", "-fd")
		// A sibling has a merge base but is not an ancestor. Without the explicit
		// ancestor check the real linter accepts the clean diff, exposing the bug.
		tree := strings.TrimSpace(nonAuthorMustRun(t, dir, nil, "git", "rev-parse", clean+"^{tree}"))
		sibling := strings.TrimSpace(nonAuthorMustRun(t, dir, nil, "git", "commit-tree", tree, "-p", base, "-m", "sibling anchor"))
		configPath := filepath.Join(dir, ".golangci-new.yml")
		lines := strings.Split(string(nonAuthorRead(t, configPath)), "\n")
		for i, line := range lines {
			if strings.HasPrefix(line, "# source-baseline:") {
				lines[i] = "# source-baseline: " + sibling
			}
		}
		nonAuthorWrite(t, configPath, []byte(strings.Join(lines, "\n")))
		out, code := nonAuthorRun(t, dir, []string{"LINT_BASE_SHA=", "GITHUB_EVENT_NAME=schedule"}, nil, "bash", gate)
		t.Logf("schedule exit=%d: %s", code, out)
		if code != 2 || !strings.Contains(out, "ancestral source baseline") {
			t.Fatalf("non-ancestral scheduled anchor must be refused before lint; exit=%d\n%s", code, out)
		}
	})
}

func nonAuthorRead(t *testing.T, path string) []byte {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func nonAuthorWrite(t *testing.T, path string, body []byte) {
	t.Helper()
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
}

func nonAuthorCommit(t *testing.T, dir, message string) {
	t.Helper()
	nonAuthorMustRun(t, dir, nil, "git", "add", "--all")
	nonAuthorMustRun(t, dir, nil, "git", "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm", message)
}

func nonAuthorMustRun(t *testing.T, dir string, input *strings.Reader, executable string, args ...string) string {
	t.Helper()
	out, code := nonAuthorRun(t, dir, nil, input, executable, args...)
	if code != 0 {
		t.Fatalf("%s %v exited %d\n%s", executable, args, code, out)
	}
	return out
}

func nonAuthorRun(t *testing.T, dir string, env []string, input *strings.Reader, executable string, args ...string) (string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	if executable == "git" {
		// Fixture commits must not depend on a developer or CI runner's identity.
		cmd.Env = append(cmd.Env,
			"GIT_AUTHOR_NAME=Projects Lead (agent)", "GIT_AUTHOR_EMAIL=agents@noreply.invalid",
			"GIT_COMMITTER_NAME=Projects Lead (agent)", "GIT_COMMITTER_EMAIL=agents@noreply.invalid")
	}
	if input != nil {
		cmd.Stdin = input
	}
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("%s timed out: %v", executable, ctx.Err())
	}
	if err == nil {
		return string(out), 0
	}
	if failure, ok := err.(*exec.ExitError); ok {
		return string(out), failure.ExitCode()
	}
	t.Fatalf("cannot execute %s: %v", executable, err)
	return "", -1
}
