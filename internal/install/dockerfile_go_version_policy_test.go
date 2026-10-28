// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	fullGoPatchVersionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	goImageTagVersionPattern  = regexp.MustCompile(`^([0-9]+\.[0-9]+\.[0-9]+)(-[A-Za-z0-9._-]+)?$`)
	dockerfileDigestPattern   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

type dockerfileGoPolicyReport struct {
	ExpectedGoVersion string
	Dockerfiles       []string
	GoFromCount       int
	Violations        []string
}

func checkRepositoryDockerfileGoPolicy(root string) (dockerfileGoPolicyReport, error) {
	var report dockerfileGoPolicyReport

	expectedVersion, err := parseGoModExpectedVersion(filepath.Join(root, "go.mod"))
	if err != nil {
		return report, err
	}
	report.ExpectedGoVersion = expectedVersion

	dockerfiles, err := discoverRepositoryDockerfiles(root)
	if err != nil {
		return report, err
	}
	report.Dockerfiles = dockerfiles
	if len(dockerfiles) == 0 {
		report.Violations = append(report.Violations, fmt.Sprintf("no Dockerfiles discovered under %s (expected Go version %s)", root, expectedVersion))
		return report, nil
	}

	for _, relPath := range dockerfiles {
		fullPath := filepath.Join(root, filepath.FromSlash(relPath))
		goFroms, violations, err := checkSingleDockerfileGoPolicy(fullPath, relPath, expectedVersion)
		if err != nil {
			return report, err
		}
		report.GoFromCount += goFroms
		report.Violations = append(report.Violations, violations...)
	}

	if report.GoFromCount < 1 {
		report.Violations = append(report.Violations, fmt.Sprintf("discovered %d Dockerfile(s) (%s) but found 0 Go FROM instructions; expected at least 1 Go FROM matching go.mod version %s", len(dockerfiles), strings.Join(dockerfiles, ", "), expectedVersion))
	}

	return report, nil
}

func parseGoModExpectedVersion(goModPath string) (string, error) {
	raw, err := os.ReadFile(goModPath)
	if err != nil {
		return "", fmt.Errorf("read go.mod (%s): %w", goModPath, err)
	}

	var (
		goVersion        string
		goLine           int
		toolchainVersion string
		toolchainLine    int
	)

	lines := strings.Split(string(raw), "\n")
	for idx, rawLine := range lines {
		lineNum := idx + 1
		line := rawLine
		if commentIdx := strings.Index(line, "//"); commentIdx >= 0 {
			line = line[:commentIdx]
		}
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "go":
			if len(fields) != 2 {
				return "", fmt.Errorf("go.mod:%d: malformed go directive %q", lineNum, strings.TrimSpace(rawLine))
			}
			if goVersion != "" {
				return "", fmt.Errorf("go.mod:%d: duplicate go directive (previous at line %d)", lineNum, goLine)
			}
			goVersion = fields[1]
			goLine = lineNum
		case "toolchain":
			if len(fields) != 2 {
				return "", fmt.Errorf("go.mod:%d: malformed toolchain directive %q", lineNum, strings.TrimSpace(rawLine))
			}
			if toolchainVersion != "" {
				return "", fmt.Errorf("go.mod:%d: duplicate toolchain directive (previous at line %d)", lineNum, toolchainLine)
			}
			if !strings.HasPrefix(fields[1], "go") {
				return "", fmt.Errorf("go.mod:%d: toolchain directive %q must have form goX.Y.Z", lineNum, fields[1])
			}
			toolchainVersion = strings.TrimPrefix(fields[1], "go")
			toolchainLine = lineNum
		}
	}

	if toolchainVersion != "" {
		if !fullGoPatchVersionPattern.MatchString(toolchainVersion) {
			return "", fmt.Errorf("go.mod:%d: toolchain version %q is not a full X.Y.Z patch version", toolchainLine, toolchainVersion)
		}
		return toolchainVersion, nil
	}
	if goVersion == "" {
		return "", fmt.Errorf("go.mod: missing go or toolchain version directive")
	}
	if !fullGoPatchVersionPattern.MatchString(goVersion) {
		return "", fmt.Errorf("go.mod:%d: go version %q is not a full X.Y.Z patch version", goLine, goVersion)
	}
	return goVersion, nil
}

func isSkippedRepositoryDir(name string) bool {
	switch strings.ToLower(name) {
	case ".git", "vendor", "node_modules", "third_party":
		return true
	default:
		return false
	}
}

func isDockerfileName(name string) bool {
	lower := strings.ToLower(name)
	return lower == "dockerfile" ||
		strings.HasPrefix(lower, "dockerfile.") ||
		strings.HasSuffix(lower, ".dockerfile")
}

func discoverRepositoryDockerfiles(root string) ([]string, error) {
	var dockerfiles []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == root {
			return nil
		}
		name := entry.Name()
		if entry.IsDir() {
			if isSkippedRepositoryDir(name) {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		if isDockerfileName(name) {
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			dockerfiles = append(dockerfiles, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk repository root %s: %w", root, err)
	}
	slices.Sort(dockerfiles)
	return dockerfiles, nil
}

type logicalDockerfileLine struct {
	line int
	text string
}

func parseLogicalDockerfileLines(contents string) []logicalDockerfileLine {
	rawLines := strings.Split(contents, "\n")
	var (
		logical       []logicalDockerfileLine
		inCont        bool
		startLine     int
		currentBuffer strings.Builder
	)

	for idx, raw := range rawLines {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(strings.TrimRight(raw, "\r"))

		if !inCont {
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			startLine = lineNum
			currentBuffer.Reset()
		} else if strings.HasPrefix(trimmed, "#") {
			// Comment lines inside backslash-continued Dockerfile instructions are ignored.
			continue
		}

		if strings.HasSuffix(trimmed, `\`) {
			segment := strings.TrimSpace(strings.TrimSuffix(trimmed, `\`))
			if currentBuffer.Len() > 0 && segment != "" {
				currentBuffer.WriteByte(' ')
			}
			currentBuffer.WriteString(segment)
			inCont = true
			continue
		}

		if currentBuffer.Len() > 0 && trimmed != "" {
			currentBuffer.WriteByte(' ')
		}
		currentBuffer.WriteString(trimmed)
		logical = append(logical, logicalDockerfileLine{
			line: startLine,
			text: strings.TrimSpace(currentBuffer.String()),
		})
		inCont = false
		currentBuffer.Reset()
	}

	if inCont && currentBuffer.Len() > 0 {
		logical = append(logical, logicalDockerfileLine{
			line: startLine,
			text: strings.TrimSpace(currentBuffer.String()),
		})
	}

	return logical
}

func checkSingleDockerfileGoPolicy(fullPath, relPath, expectedGoVersion string) (int, []string, error) {
	raw, err := os.ReadFile(fullPath)
	if err != nil {
		return 0, nil, fmt.Errorf("read %s: %w", relPath, err)
	}

	logicalLines := parseLogicalDockerfileLines(string(raw))
	var (
		fromCount   int
		goFromCount int
		violations  []string
		stagesSeen  = make(map[string]bool)
	)

	for _, entry := range logicalLines {
		fields := strings.Fields(entry.text)
		if len(fields) == 0 || !strings.EqualFold(fields[0], "FROM") {
			continue
		}
		fromCount++

		tokens := fields[1:]
		for len(tokens) > 0 && strings.HasPrefix(tokens[0], "--") {
			flag := tokens[0]
			lowerFlag := strings.ToLower(flag)
			if !strings.HasPrefix(lowerFlag, "--platform=") || len(flag) <= len("--platform=") {
				violations = append(violations, fmt.Sprintf("%s:%d: unsupported or malformed FROM flag %q (found version <none>, found digest <none>, expected Go version %s)", relPath, entry.line, flag, expectedGoVersion))
			}
			tokens = tokens[1:]
		}

		if len(tokens) == 0 {
			violations = append(violations, fmt.Sprintf("%s:%d: malformed FROM instruction missing image reference (found version <none>, found digest <none>, expected Go version %s)", relPath, entry.line, expectedGoVersion))
			continue
		}

		imageRef := tokens[0]
		rest := tokens[1:]

		var stageAlias string
		if len(rest) > 0 {
			if len(rest) == 2 && strings.EqualFold(rest[0], "AS") && rest[1] != "" {
				stageAlias = rest[1]
			} else {
				violations = append(violations, fmt.Sprintf("%s:%d: malformed FROM stage clause %q for image %q (found version <none>, found digest <none>, expected Go version %s)", relPath, entry.line, strings.Join(rest, " "), imageRef, expectedGoVersion))
			}
		}

		isEarlierStage := !strings.ContainsAny(imageRef, ":@/$") && stagesSeen[strings.ToLower(imageRef)]
		isScratch := strings.EqualFold(imageRef, "scratch")

		if !isEarlierStage && !isScratch {
			// Fail closed on any ARG/variable-templated FROM image reference: static policy
			// verification requires literal pinned image references rather than runtime ARG expansion.
			if strings.Contains(imageRef, "$") {
				goFromCount++
				violations = append(violations, fmt.Sprintf("%s:%d: ARG-templated FROM image %q is forbidden (failing closed: found version %q, found digest <templated>, expected Go version %s with @sha256:<64 hex>)", relPath, entry.line, imageRef, imageRef, expectedGoVersion))
			} else if isGoBaseImage(imageRef) {
				goFromCount++
				if violation := validateGoFromImage(relPath, entry.line, imageRef, expectedGoVersion); violation != "" {
					violations = append(violations, violation)
				}
			}
		}

		if stageAlias != "" {
			stagesSeen[strings.ToLower(stageAlias)] = true
		}
	}

	if fromCount == 0 {
		violations = append(violations, fmt.Sprintf("%s:1: Dockerfile contains no FROM instructions (found version <none>, found digest <none>, expected Go version %s)", relPath, expectedGoVersion))
	}

	return goFromCount, violations, nil
}

func splitImageRepoTagAndDigest(imageRef string) (repoPath, tag, digest string, hasDigest bool) {
	nameAndTag, digestPart, hasAt := strings.Cut(imageRef, "@")
	lastSlash := strings.LastIndexByte(nameAndTag, '/')
	afterSlash := nameAndTag[lastSlash+1:]
	if colonOffset := strings.IndexByte(afterSlash, ':'); colonOffset >= 0 {
		colonIdx := lastSlash + 1 + colonOffset
		return nameAndTag[:colonIdx], nameAndTag[colonIdx+1:], digestPart, hasAt
	}
	return nameAndTag, "", digestPart, hasAt
}

func isGoBaseImage(imageRef string) bool {
	repoPath, _, _, _ := splitImageRepoTagAndDigest(imageRef)
	lowerRepo := strings.ToLower(strings.TrimSpace(repoPath))
	if lowerRepo == "" {
		return false
	}
	baseName := lowerRepo
	if slashIdx := strings.LastIndexByte(lowerRepo, '/'); slashIdx >= 0 {
		baseName = lowerRepo[slashIdx+1:]
	}
	return baseName == "golang" || baseName == "go"
}

func validateGoFromImage(relPath string, line int, imageRef, expectedGoVersion string) string {
	_, tag, digest, hasDigest := splitImageRepoTagAndDigest(imageRef)

	foundDigestDisplay := "<missing>"
	if hasDigest {
		foundDigestDisplay = "@" + digest
	}

	var foundVersion string
	versionValid := false
	if matches := goImageTagVersionPattern.FindStringSubmatch(tag); len(matches) > 1 {
		foundVersion = matches[1]
		versionValid = true
	}

	foundVersionDisplay := foundVersion
	if !versionValid {
		if tag == "" {
			foundVersionDisplay = "<missing tag>"
		} else {
			foundVersionDisplay = fmt.Sprintf("<unparseable tag %q>", tag)
		}
	}

	digestValid := hasDigest && dockerfileDigestPattern.MatchString(digest)

	var reasons []string
	if !versionValid {
		reasons = append(reasons, fmt.Sprintf("Go image tag %q lacks a full X.Y.Z patch version (found version %s, expected Go version %s)", tag, foundVersionDisplay, expectedGoVersion))
	} else if foundVersion != expectedGoVersion {
		reasons = append(reasons, fmt.Sprintf("Go version mismatch: found version %s, expected Go version %s", foundVersion, expectedGoVersion))
	}

	if !hasDigest || digest == "" {
		reasons = append(reasons, "missing @sha256:<64 lowercase hex> digest")
	} else if !digestValid {
		reasons = append(reasons, fmt.Sprintf("malformed digest %q (must match @sha256:<64 lowercase hex>)", foundDigestDisplay))
	}

	if len(reasons) == 0 {
		return ""
	}

	return fmt.Sprintf(
		"%s:%d: FROM %s: %s (found version %s, found digest %s, expected Go version %s)",
		relPath,
		line,
		imageRef,
		strings.Join(reasons, "; "),
		foundVersionDisplay,
		foundDigestDisplay,
		expectedGoVersion,
	)
}

func TestRepositoryDockerfilesMatchGoModVersionAndPinDigests(t *testing.T) {
	root := repositoryRoot(t)
	report, err := checkRepositoryDockerfileGoPolicy(root)
	if err != nil {
		t.Fatalf("checkRepositoryDockerfileGoPolicy(%s) unexpected error: %v", root, err)
	}
	if report.GoFromCount < 1 {
		t.Fatalf("expected at least 1 Go FROM instruction in repository %s, found %d (discovered Dockerfiles: %v)", root, report.GoFromCount, report.Dockerfiles)
	}
	if len(report.Violations) > 0 {
		t.Fatalf("repository Dockerfile Go version/digest policy failed (%d violation(s)):\n%s", len(report.Violations), strings.Join(report.Violations, "\n"))
	}
}

func TestCheckRepositoryDockerfileGoPolicyUnit(t *testing.T) {
	const validDigest = "sha256:34414731924cf2263160f0021f5cf6e1807382d85248f7cb419d4187b96d5e43"
	const otherDigest = "sha256:4ec5fea2e06bd78ec84f7d1820ab9dbfc50cb1e19f0c7a1fb316dec1d7e5f5ca"

	tests := []struct {
		name            string
		goMod           string
		files           map[string]string
		wantErrContains string
		wantGoFromCount int
		wantViolations  []string
	}{
		{
			name:  "valid discovery across naming forms registries stages and continuations",
			goMod: "module example.com/test\n\ngo 1.26.10\n",
			files: map[string]string{
				"Dockerfile": `ARG SOURCE_DATE_EPOCH
FROM restic/restic@` + otherDigest + ` AS restic
FROM --platform=$BUILDPLATFORM golang:1.26.10-alpine3.23@` + validDigest + ` AS build
FROM build AS secondary
FROM scratch
COPY --from=secondary /out /out
`,
				"Dockerfile.api": `from --platform=linux/amd64 docker.io/library/golang:1.26.10@` + validDigest + ` as build
from scratch
`,
				"images/conformance/Dockerfile": `FROM \
	--platform=$BUILDPLATFORM \
	# comment inside continuation
	library/golang:1.26.10-bookworm@` + validDigest + ` \
	AS build
FROM scratch
`,
				"images/factorio/Dockerfile": `FROM factoriotools/factorio@` + otherDigest + "\n",
				"tools/custom.dockerfile":    `FROM ghcr.io/example/golang:1.26.10-alpine3.23@` + validDigest + "\n",
				".git/hooks/Dockerfile":      "FROM golang:1.20.0\n",
				"vendor/example/Dockerfile":  "FROM golang:1.20.0\n",
			},
			wantGoFromCount: 4,
		},
		{
			name:  "toolchain directive takes precedence over go directive",
			goMod: "module example.com/test\n\ngo 1.26.0\ntoolchain go1.26.10\n",
			files: map[string]string{
				"Dockerfile": `FROM golang:1.26.10-alpine3.23@` + validDigest + "\n",
			},
			wantGoFromCount: 1,
		},
		{
			name:  "toolchain directive rejects Dockerfile matching only go directive",
			goMod: "module example.com/test\n\ngo 1.26.0\ntoolchain go1.26.10\n",
			files: map[string]string{
				"Dockerfile": "# header\nFROM golang:1.26.0-alpine3.23@" + validDigest + " AS build\n",
			},
			wantGoFromCount: 1,
			wantViolations: []string{
				"Dockerfile:2:",
				"found version 1.26.0",
				"found digest @" + validDigest,
				"expected Go version 1.26.10",
			},
		},
		{
			name:  "lower Go patch version fails",
			goMod: "module example.com/test\n\ngo 1.26.10\n",
			files: map[string]string{
				"images/conformance/Dockerfile": "# line 1\n# line 2\nFROM --platform=$BUILDPLATFORM golang:1.26.9-alpine3.23@" + validDigest + " AS build\n",
			},
			wantGoFromCount: 1,
			wantViolations: []string{
				"images/conformance/Dockerfile:3:",
				"found version 1.26.9",
				"found digest @" + validDigest,
				"expected Go version 1.26.10",
			},
		},
		{
			name:  "higher Go patch version fails",
			goMod: "module example.com/test\n\ngo 1.26.10\n",
			files: map[string]string{
				"Dockerfile.api": "FROM golang:1.26.11-alpine3.23@" + validDigest + " AS build\n",
			},
			wantGoFromCount: 1,
			wantViolations: []string{
				"Dockerfile.api:1:",
				"found version 1.26.11",
				"found digest @" + validDigest,
				"expected Go version 1.26.10",
			},
		},
		{
			name:  "tags without full patch version fail",
			goMod: "module example.com/test\n\ngo 1.26.10\n",
			files: map[string]string{
				"Dockerfile":              "FROM golang:1.26-alpine@" + validDigest + "\n",
				"Dockerfile.alpine":       "FROM golang:alpine@" + validDigest + "\n",
				"Dockerfile.latest":       "FROM golang:latest@" + validDigest + "\n",
				"sub/untagged.dockerfile": "FROM golang@" + validDigest + "\n",
			},
			wantGoFromCount: 4,
			wantViolations: []string{
				`Dockerfile:1: FROM golang:1.26-alpine@`,
				`lacks a full X.Y.Z patch version`,
				`Dockerfile.alpine:1: FROM golang:alpine@`,
				`Dockerfile.latest:1: FROM golang:latest@`,
				`sub/untagged.dockerfile:1: FROM golang@`,
				`found version <missing tag>`,
				`expected Go version 1.26.10`,
			},
		},
		{
			name:  "missing and malformed digests fail",
			goMod: "module example.com/test\n\ngo 1.26.10\n",
			files: map[string]string{
				"Dockerfile":        "FROM golang:1.26.10-alpine3.23 AS build\n",
				"Dockerfile.short":  "FROM golang:1.26.10-alpine3.23@sha256:deadbeef AS build\n",
				"Dockerfile.upper":  "FROM golang:1.26.10-alpine3.23@sha256:" + strings.ToUpper(strings.TrimPrefix(validDigest, "sha256:")) + "\n",
				"Dockerfile.sha512": "FROM golang:1.26.10-alpine3.23@sha512:" + strings.TrimPrefix(validDigest, "sha256:") + "\n",
			},
			wantGoFromCount: 4,
			wantViolations: []string{
				"Dockerfile:1: FROM golang:1.26.10-alpine3.23: missing @sha256:<64 lowercase hex> digest (found version 1.26.10, found digest <missing>, expected Go version 1.26.10)",
				"Dockerfile.short:1:",
				"malformed digest \"@sha256:deadbeef\"",
				"Dockerfile.upper:1:",
				"Dockerfile.sha512:1:",
			},
		},
		{
			name:  "ARG-templated Go FROM fails closed even when default ARG is present",
			goMod: "module example.com/test\n\ngo 1.26.10\n",
			files: map[string]string{
				"Dockerfile": "ARG GO_VERSION=1.26.10\nFROM golang:${GO_VERSION}-alpine3.23@" + validDigest + " AS build\n",
			},
			wantGoFromCount: 1,
			wantViolations: []string{
				"Dockerfile:2:",
				"ARG-templated FROM image",
				"failing closed",
				"expected Go version 1.26.10",
			},
		},
		{
			name:  "vacuous pass guard fails when no Go FROM exists",
			goMod: "module example.com/test\n\ngo 1.26.10\n",
			files: map[string]string{
				"Dockerfile": "FROM factoriotools/factorio@" + otherDigest + "\nFROM scratch\n",
			},
			wantGoFromCount: 0,
			wantViolations: []string{
				"found 0 Go FROM instructions; expected at least 1 Go FROM matching go.mod version 1.26.10",
			},
		},
		{
			name:  "earlier stage named golang is not treated as external Go image when referenced as stage",
			goMod: "module example.com/test\n\ngo 1.26.10\n",
			files: map[string]string{
				"Dockerfile": "FROM --platform=$BUILDPLATFORM golang:1.26.10-alpine3.23@" + validDigest + " AS golang\nFROM golang AS final\n",
			},
			wantGoFromCount: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte(tc.goMod), 0o600); err != nil {
				t.Fatalf("write go.mod: %v", err)
			}
			for rel, content := range tc.files {
				full := filepath.Join(root, filepath.FromSlash(rel))
				if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
					t.Fatalf("mkdir %s: %v", rel, err)
				}
				if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
					t.Fatalf("write %s: %v", rel, err)
				}
			}

			report, err := checkRepositoryDockerfileGoPolicy(root)
			if tc.wantErrContains != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErrContains) {
					t.Fatalf("expected error containing %q, got %v", tc.wantErrContains, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if report.GoFromCount != tc.wantGoFromCount {
				t.Errorf("GoFromCount = %d; want %d", report.GoFromCount, tc.wantGoFromCount)
			}
			if len(tc.wantViolations) == 0 {
				if len(report.Violations) != 0 {
					t.Fatalf("expected 0 violations, got:\n%s", strings.Join(report.Violations, "\n"))
				}
				return
			}
			if len(report.Violations) == 0 {
				t.Fatalf("expected violations containing %v, got none", tc.wantViolations)
			}
			joined := strings.Join(report.Violations, "\n")
			for _, substr := range tc.wantViolations {
				if !strings.Contains(joined, substr) {
					t.Errorf("violations missing %q:\n%s", substr, joined)
				}
			}
		})
	}
}
