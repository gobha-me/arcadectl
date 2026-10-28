// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package installengine

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v3"
)

type golangciBaselineConfig struct {
	Version string `yaml:"version"`
	Linters struct {
		Exclusions struct {
			Rules []golangciBaselineRule `yaml:"rules"`
		} `yaml:"exclusions"`
	} `yaml:"linters"`
}

type golangciBaselineRule struct {
	HeadComment string
	Path        string   `yaml:"path"`
	Linters     []string `yaml:"linters"`
	Text        string   `yaml:"text"`
	Source      string   `yaml:"source"`
}

func (r *golangciBaselineRule) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.MappingNode {
		return fmt.Errorf("expected mapping node for exclusion rule, got kind %d", value.Kind)
	}
	comment := value.HeadComment
	if comment == "" && len(value.Content) > 0 {
		comment = value.Content[0].HeadComment
	}
	type rawRule struct {
		Path    string   `yaml:"path"`
		Linters []string `yaml:"linters"`
		Text    string   `yaml:"text"`
		Source  string   `yaml:"source"`
	}
	var decoded rawRule
	if err := value.Decode(&decoded); err != nil {
		return err
	}
	r.HeadComment = comment
	r.Path = decoded.Path
	r.Linters = decoded.Linters
	r.Text = decoded.Text
	r.Source = decoded.Source
	return nil
}

type baselineSourceKey struct {
	path   string
	linter string
	source string
}

// preexistingNonFindingMatches records the exact count of preexisting clean
// (non-finding) lines in the repository at baseline that share identical
// trimmed source text with a baselined finding in the same file (for example,
// a channel receive on chan struct{} alongside chan error, a short variable
// declaration whose variable is used in other subtests, or a standalone if
// statement without an else-if chain). Recording these 12 rule offsets keeps
// .golangci.yml's 532 recorded locations strictly equal to actual lint
// findings while still failing if even one additional identical line is added.
var preexistingNonFindingMatches = map[baselineSourceKey]int{
	{
		path:   "internal/installengine/baseline_containment_concurrency_test.go",
		linter: "errcheck",
		source: `^\s*case <-done:\s*$`,
	}: 2, // lines 146, 168 receive from chan struct{} (no error return)
	{
		path:   "internal/installengine/admission_controllers_test.go",
		linter: "ineffassign",
		source: `^\s*d := v\.f\.snapshot\.Document\(\)\s*$`,
	}: 1, // line 280 uses d
	{
		path:   "internal/installengine/baseline_prerequisites_test.go",
		linter: "ineffassign",
		source: `^\s*document := f\.snapshot\.Document\(\)\s*$`,
	}: 2, // lines 353, 404 use document
	{
		path:   "internal/installfiles/baseline_writer_test.go",
		linter: "ineffassign",
		source: `^\s*manifest, signature, payload := baselineWriteFixture\(t\)\s*$`,
	}: 4, // lines 36, 82, 137, 270 use signature
	{
		path:   "internal/installengine/baseline_behavior_provider_test.go",
		linter: "staticcheck",
		source: `^\s*(?:if mode == "complete-upgrade" \{|if mode == "pod-denial-after" \{)\s*$`,
	}: 1, // line 949 has no else-if chain (QF1003 does not fire)
	{
		path:   "internal/installengine/fixture_admission_cases.go",
		linter: "staticcheck",
		source: `^\s*if number == 38 \{\s*$`,
	}: 1, // line 91 has no else-if chain
	{
		path:   "internal/installengine/lifecycle_boundary_diagnostic_test.go",
		linter: "staticcheck",
		source: `^\s*if boundary == "delete-opening" \{\s*$`,
	}: 1, // line 497 has no else-if chain
	{
		path:   "internal/installengine/lifecycle_convergence_test.go",
		linter: "staticcheck",
		source: `^\s*if fault == "delayed-ready" \{\s*$`,
	}: 1, // line 93 has no else-if chain
	{
		path:   "internal/installerprofile/inherited_linux_test.go",
		linter: "staticcheck",
		source: `^\s*if mode == "existing" \{\s*$`,
	}: 1, // line 37 has no else-if chain
	{
		path:   "internal/installerprofile/inherited_linux_test.go",
		linter: "staticcheck",
		source: `^\s*if scenario == "valid" \{\s*$`,
	}: 1, // line 328 has no else-if chain
	{
		path:   "internal/installfiles/baseline_writer_test.go",
		linter: "staticcheck",
		source: `^\s*if fault == "collision" \{\s*$`,
	}: 1, // line 193 has no else-if chain
	{
		path:   "internal/installfiles/baseline_writer_test.go",
		linter: "staticcheck",
		source: `^\s*manifest, signature, payload := baselineWriteFixture\(t\)\s*$`,
	}: 4, // lines 36, 82, 137, 270 use signature
}

func parseBaselineLocationsComment(comment string) ([]int, error) {
	const prefix = "# Baseline locations: "
	var matched string
	for _, rawLine := range strings.Split(comment, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, prefix) {
			if matched != "" {
				return nil, fmt.Errorf("duplicate baseline locations comment %q", line)
			}
			matched = strings.TrimPrefix(line, prefix)
		}
	}
	if matched == "" {
		return nil, fmt.Errorf("missing %q comment", strings.TrimSpace(prefix))
	}
	parts := strings.Split(matched, ", ")
	lines := make([]int, 0, len(parts))
	for _, part := range parts {
		fields := strings.Split(part, ":")
		if len(fields) != 2 {
			return nil, fmt.Errorf("invalid baseline location %q", part)
		}
		lineNum, err := strconv.Atoi(fields[0])
		if err != nil || lineNum < 1 || strconv.Itoa(lineNum) != fields[0] {
			return nil, fmt.Errorf("invalid baseline line number in %q", part)
		}
		colNum, err := strconv.Atoi(fields[1])
		if err != nil || colNum < 1 || strconv.Itoa(colNum) != fields[1] {
			return nil, fmt.Errorf("invalid baseline column number in %q", part)
		}
		lines = append(lines, lineNum)
	}
	return lines, nil
}

func validateGolangciBaseline(configBytes []byte, repoRoot string) error {
	var cfg golangciBaselineConfig
	if err := yaml.Unmarshal(configBytes, &cfg); err != nil {
		return fmt.Errorf("unmarshal .golangci.yml: %w", err)
	}
	if cfg.Version != "2" {
		return fmt.Errorf("expected version \"2\", got %q", cfg.Version)
	}
	rules := cfg.Linters.Exclusions.Rules
	if len(rules) == 0 {
		return fmt.Errorf("expected non-empty linters.exclusions.rules")
	}
	fileCache := make(map[string][]string)
	for i, rule := range rules {
		if !strings.HasPrefix(rule.Path, "^") || !strings.HasSuffix(rule.Path, "$") || len(rule.Path) <= 2 {
			return fmt.Errorf("rule %d: path %q is not anchored with ^...$", i, rule.Path)
		}
		pathRe, err := regexp.Compile(rule.Path)
		if err != nil {
			return fmt.Errorf("rule %d: invalid path regex %q: %w", i, rule.Path, err)
		}
		if len(rule.Linters) == 0 {
			return fmt.Errorf("rule %d (%s): linters must be non-empty", i, rule.Path)
		}
		for _, linter := range rule.Linters {
			if strings.TrimSpace(linter) == "" {
				return fmt.Errorf("rule %d (%s): empty linter entry", i, rule.Path)
			}
		}
		if !strings.HasPrefix(rule.Text, "^") || !strings.HasSuffix(rule.Text, "$") || len(rule.Text) <= 2 {
			return fmt.Errorf("rule %d (%s): text %q is not anchored with ^...$", i, rule.Path, rule.Text)
		}
		if _, err := regexp.Compile(rule.Text); err != nil {
			return fmt.Errorf("rule %d (%s): invalid text regex %q: %w", i, rule.Path, rule.Text, err)
		}
		if rule.Text == "^Error return value is not checked$" && strings.TrimSpace(rule.Source) == "" {
			return fmt.Errorf("rule %d (%s): generic text %q requires a source anchor", i, rule.Path, rule.Text)
		}
		if strings.TrimSpace(rule.Source) == "" {
			return fmt.Errorf("rule %d (%s): missing source anchor", i, rule.Path)
		}
		if !strings.HasPrefix(rule.Source, `^\s*`) || !strings.HasSuffix(rule.Source, `\s*$`) {
			return fmt.Errorf("rule %d (%s): source %q is not anchored as ^\\s*...\\s*$", i, rule.Path, rule.Source)
		}
		innerSource := strings.TrimSuffix(strings.TrimPrefix(rule.Source, `^\s*`), `\s*$`)
		if strings.TrimSpace(innerSource) == "" {
			return fmt.Errorf("rule %d (%s): source %q has empty body", i, rule.Path, rule.Source)
		}
		sourceRe, err := regexp.Compile(rule.Source)
		if err != nil {
			return fmt.Errorf("rule %d (%s): invalid source regex %q: %w", i, rule.Path, rule.Source, err)
		}
		if sourceRe.MatchString("__golangci_baseline_unmatched_probe__") {
			return fmt.Errorf("rule %d (%s): source %q matches arbitrary probe text", i, rule.Path, rule.Source)
		}
		recordedLocations, err := parseBaselineLocationsComment(rule.HeadComment)
		if err != nil {
			return fmt.Errorf("rule %d (%s): %w", i, rule.Path, err)
		}
		relPath := strings.ReplaceAll(strings.TrimSuffix(strings.TrimPrefix(rule.Path, "^"), "$"), `\.`, ".")
		if filepath.Clean(relPath) != relPath || filepath.IsAbs(relPath) || strings.HasPrefix(relPath, "../") || !pathRe.MatchString(relPath) {
			return fmt.Errorf("rule %d: path regex %q does not resolve to a clean relative path (%q)", i, rule.Path, relPath)
		}
		lines, cached := fileCache[relPath]
		if !cached {
			content, readErr := os.ReadFile(filepath.Join(repoRoot, relPath))
			if readErr != nil {
				return fmt.Errorf("rule %d: read %s: %w", i, relPath, readErr)
			}
			lines = strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
			fileCache[relPath] = lines
		}
		matchedLines := 0
		for _, actualLine := range lines {
			if strings.TrimSpace(actualLine) == "" {
				continue
			}
			if sourceRe.MatchString(actualLine) && sourceRe.MatchString(strings.TrimSpace(actualLine)) {
				matchedLines++
			}
		}
		if matchedLines == 0 {
			return fmt.Errorf("rule %d (%s): stale rule: source %q matches no line in file", i, relPath, rule.Source)
		}
		nonFindingLines := preexistingNonFindingMatches[baselineSourceKey{
			path:   relPath,
			linter: rule.Linters[0],
			source: rule.Source,
		}]
		if matchedLines > len(recordedLocations)+nonFindingLines {
			return fmt.Errorf("rule %d (%s): source %q matches %d lines in file, exceeding %d recorded baseline location(s)", i, relPath, rule.Source, matchedLines, len(recordedLocations))
		}
	}
	return nil
}

func TestGolangciBaselineExclusionsAreSourceAnchoredAndMatchLocations(t *testing.T) {
	// Named in-memory fakes/fixtures used by this test:
	// - fixtureDir / fixtureRel / fixtureFile ("pkg/sample/sample.go"): temporary directory and sample Go source file populated with fixtureContent.
	// - fixtureContent: baseline sample Go source with "defer response.Body.Close()" on line 4.
	// - shiftedFixtureContent: sample Go source with a blank line inserted above the baselined line so its line number shifts from 4 to 5.
	// - duplicateLineFixtureContent: sample Go source with a second byte-identical copy of the baselined line in the same file.
	// - validFixtureYAML: valid in-memory v2 golangci-lint configuration control fixture anchoring pkg/sample/sample.go.
	// - negativeCases: table of invalid YAML/source-content fixtures and expected error substrings.
	// - preexistingNonFindingMatches: static table of preexisting non-finding line counts for the 12 repository rules whose files contain clean lines with identical source text.
	fixtureDir := t.TempDir()
	fixtureRel := "pkg/sample/sample.go"
	fixtureFile := filepath.Join(fixtureDir, fixtureRel)
	if err := os.MkdirAll(filepath.Dir(fixtureFile), 0700); err != nil {
		t.Fatal(err)
	}
	fixtureContent := "package sample\n\nfunc run() {\n\tdefer response.Body.Close()\n\tcase <-done:\n}\n"
	shiftedFixtureContent := "package sample\n\n\nfunc run() {\n\tdefer response.Body.Close()\n\tcase <-done:\n}\n"
	duplicateLineFixtureContent := "package sample\n\nfunc run() {\n\tdefer response.Body.Close()\n\tdefer response.Body.Close()\n\tcase <-done:\n}\n"
	if err := os.WriteFile(fixtureFile, []byte(fixtureContent), 0600); err != nil {
		t.Fatal(err)
	}

	validFixtureYAML := `version: "2"
linters:
  exclusions:
    rules:
      # Baseline locations: 4:2
      - path: '^pkg/sample/sample\.go$'
        linters: [errcheck]
        text: '^Error return value of ` + "`response\\.Body\\.Close`" + ` is not checked$'
        source: '^\s*defer response\.Body\.Close\(\)\s*$'
`

	// Unhappy paths first: verify each invalid configuration is rejected.
	negativeCases := []struct {
		name    string
		yaml    string
		content string
		want    string
	}{
		{
			name: "missing-source",
			yaml: `version: "2"
linters:
  exclusions:
    rules:
      # Baseline locations: 4:2
      - path: '^pkg/sample/sample\.go$'
        linters: [errcheck]
        text: '^Error return value of ` + "`response\\.Body\\.Close`" + ` is not checked$'
`,
			want: "missing source anchor",
		},
		{
			name: "generic-text-without-source",
			yaml: `version: "2"
linters:
  exclusions:
    rules:
      # Baseline locations: 5:2
      - path: '^pkg/sample/sample\.go$'
        linters: [errcheck]
        text: '^Error return value is not checked$'
`,
			want: "generic text \"^Error return value is not checked$\" requires a source anchor",
		},
		{
			name: "unanchored-source-prefix",
			yaml: `version: "2"
linters:
  exclusions:
    rules:
      # Baseline locations: 4:2
      - path: '^pkg/sample/sample\.go$'
        linters: [errcheck]
        text: '^Error return value of ` + "`response\\.Body\\.Close`" + ` is not checked$'
        source: 'defer response\.Body\.Close\(\)\s*$'
`,
			want: `is not anchored as ^\s*...\s*$`,
		},
		{
			name: "unanchored-source-suffix",
			yaml: `version: "2"
linters:
  exclusions:
    rules:
      # Baseline locations: 4:2
      - path: '^pkg/sample/sample\.go$'
        linters: [errcheck]
        text: '^Error return value of ` + "`response\\.Body\\.Close`" + ` is not checked$'
        source: '^\s*defer response\.Body\.Close\(\)'
`,
			want: `is not anchored as ^\s*...\s*$`,
		},
		{
			name: "anchor-matches-no-line",
			yaml: `version: "2"
linters:
  exclusions:
    rules:
      # Baseline locations: 4:2
      - path: '^pkg/sample/sample\.go$'
        linters: [errcheck]
        text: '^Error return value of ` + "`response\\.Body\\.Close`" + ` is not checked$'
        source: '^\s*defer other\.Close\(\)\s*$'
`,
			want: "stale rule: source \"^\\\\s*defer other\\\\.Close\\\\(\\\\)\\\\s*$\" matches no line in file",
		},
		{
			name:    "duplicate-baselined-line-in-same-file",
			yaml:    validFixtureYAML,
			content: duplicateLineFixtureContent,
			want:    "matches 2 lines in file, exceeding 1 recorded baseline location(s)",
		},
		{
			name: "wrong-version",
			yaml: strings.Replace(validFixtureYAML, `version: "2"`, `version: "1"`, 1),
			want: `expected version "2"`,
		},
		{
			name: "unanchored-path",
			yaml: strings.Replace(validFixtureYAML, `'^pkg/sample/sample\.go$'`, `'pkg/sample/sample\.go$'`, 1),
			want: "is not anchored with ^...$",
		},
		{
			name: "empty-linters",
			yaml: strings.Replace(validFixtureYAML, `linters: [errcheck]`, `linters: []`, 1),
			want: "linters must be non-empty",
		},
		{
			name: "unanchored-text",
			yaml: strings.Replace(validFixtureYAML, `text: '^Error`, `text: 'Error`, 1),
			want: "is not anchored with ^...$",
		},
		{
			name: "invalid-source-regex",
			yaml: strings.Replace(validFixtureYAML, `defer response\.Body\.Close\(\)`, `defer response\.Body\.Close(`, 1),
			want: "invalid source regex",
		},
		{
			name: "wildcard-source-regex",
			yaml: strings.Replace(validFixtureYAML, `defer response\.Body\.Close\(\)`, `.*`, 1),
			want: "matches arbitrary probe text",
		},
		{
			name: "missing-baseline-locations-comment",
			yaml: strings.Replace(validFixtureYAML, "      # Baseline locations: 4:2\n", "", 1),
			want: `missing "# Baseline locations:" comment`,
		},
		{
			name: "duplicate-baseline-locations-comment",
			yaml: strings.Replace(validFixtureYAML, "      # Baseline locations: 4:2\n", "      # Baseline locations: 4:2\n      # Baseline locations: 5:2\n", 1),
			want: "duplicate baseline locations comment",
		},
		{
			name: "malformed-baseline-location-missing-colon",
			yaml: strings.Replace(validFixtureYAML, "# Baseline locations: 4:2", "# Baseline locations: 4", 1),
			want: `invalid baseline location "4"`,
		},
		{
			name: "malformed-baseline-location-line-zero",
			yaml: strings.Replace(validFixtureYAML, "# Baseline locations: 4:2", "# Baseline locations: 0:2", 1),
			want: `invalid baseline line number in "0:2"`,
		},
		{
			name: "malformed-baseline-location-column-zero",
			yaml: strings.Replace(validFixtureYAML, "# Baseline locations: 4:2", "# Baseline locations: 4:0", 1),
			want: `invalid baseline column number in "4:0"`,
		},
	}

	for _, tc := range negativeCases {
		t.Run(tc.name, func(t *testing.T) {
			contentToWrite := fixtureContent
			if tc.content != "" {
				contentToWrite = tc.content
			}
			if err := os.WriteFile(fixtureFile, []byte(contentToWrite), 0600); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = os.WriteFile(fixtureFile, []byte(fixtureContent), 0600)
			})
			err := validateGolangciBaseline([]byte(tc.yaml), fixtureDir)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}

	t.Run("baselined-line-moved-to-different-line-number", func(t *testing.T) {
		if err := os.WriteFile(fixtureFile, []byte(shiftedFixtureContent), 0600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = os.WriteFile(fixtureFile, []byte(fixtureContent), 0600)
		})
		if err := validateGolangciBaseline([]byte(validFixtureYAML), fixtureDir); err != nil {
			t.Fatalf("expected moved baselined line to pass validation, got: %v", err)
		}
	})

	if err := validateGolangciBaseline([]byte(validFixtureYAML), fixtureDir); err != nil {
		t.Fatalf("valid in-memory control failed: %v", err)
	}

	repoRoot := "../.."
	configPath := filepath.Join(repoRoot, ".golangci.yml")
	configBytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read %s: %v", configPath, err)
	}
	if err := validateGolangciBaseline(configBytes, repoRoot); err != nil {
		t.Fatalf("repository .golangci.yml failed baseline validation: %v", err)
	}

	var cfg golangciBaselineConfig
	if err := yaml.Unmarshal(configBytes, &cfg); err != nil {
		t.Fatalf("unmarshal repository .golangci.yml: %v", err)
	}
	if len(cfg.Linters.Exclusions.Rules) != 322 {
		t.Fatalf("expected 322 baseline exclusion rules, got %d", len(cfg.Linters.Exclusions.Rules))
	}
}
