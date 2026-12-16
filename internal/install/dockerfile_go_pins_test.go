// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

var minimumGoBuilderVersion = [3]int{1, 26, 10}

func TestDockerfileGoBuilderPins(t *testing.T) {
	t.Parallel()

	root := repositoryRoot(t)
	dockerfiles := []string{
		"images/conformance/Dockerfile",
		"images/minio-fixture/Dockerfile",
		"Dockerfile",
		"Dockerfile.api",
	}

	for _, relPath := range dockerfiles {
		fullPath := filepath.Join(root, filepath.FromSlash(relPath))
		contents, err := os.ReadFile(fullPath)
		if err != nil {
			t.Errorf("%s: read failed: %v", relPath, err)
			continue
		}
		if errs := validateDockerfileGoBuilderPins(relPath, string(contents), minimumGoBuilderVersion); len(errs) != 0 {
			for _, vErr := range errs {
				t.Errorf("%v", vErr)
			}
		}
	}
}

func TestValidateDockerfileGoBuilderPins(t *testing.T) {
	t.Parallel()

	const validDigest = "sha256:34414731924cf2263160f0021f5cf6e1807382d85248f7cb419d4187b96d5e43"

	tests := []struct {
		name       string
		dockerfile string
		wantErr    string
	}{
		{
			name:       "exact minimum 1.26.10 with sha256 digest passes",
			dockerfile: "FROM --platform=$BUILDPLATFORM golang:1.26.10-alpine3.23@" + validDigest + " AS build\nFROM scratch\n",
		},
		{
			name:       "higher patch 1.26.11 passes",
			dockerfile: "FROM golang:1.26.11-alpine3.23@" + validDigest + " AS build\n",
		},
		{
			name:       "higher minor 1.27.0 passes",
			dockerfile: "FROM golang:1.27.0-alpine3.23@" + validDigest + " AS build\n",
		},
		{
			name:       "numeric semver rejects 1.26.9 below 1.26.10",
			dockerfile: "FROM --platform=$BUILDPLATFORM golang:1.26.9-alpine3.23@" + validDigest + " AS build\n",
			wantErr:    "golang builder version 1.26.9 is below minimum 1.26.10",
		},
		{
			name:       "rejects 1.26.0 below 1.26.10",
			dockerfile: "FROM --platform=$BUILDPLATFORM golang:1.26.0-alpine3.23@" + validDigest + " AS build\n",
			wantErr:    "golang builder version 1.26.0 is below minimum 1.26.10",
		},
		{
			name:       "rejects missing sha256 digest pin",
			dockerfile: "FROM --platform=$BUILDPLATFORM golang:1.26.10-alpine3.23 AS build\n",
			wantErr:    "missing @sha256 digest pin",
		},
		{
			name:       "rejects invalid sha256 digest pin",
			dockerfile: "FROM --platform=$BUILDPLATFORM golang:1.26.10-alpine3.23@sha256:deadbeef AS build\n",
			wantErr:    "invalid @sha256 digest pin",
		},
		{
			name:       "rejects digest-only golang image without version tag",
			dockerfile: "FROM golang@" + validDigest + " AS build\n",
			wantErr:    "missing golang version tag",
		},
		{
			name:       "rejects missing golang builder stage",
			dockerfile: "FROM scratch\nUSER 65532:65532\n",
			wantErr:    "no golang builder FROM stage found",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			errs := validateDockerfileGoBuilderPins("images/conformance/Dockerfile", tc.dockerfile, minimumGoBuilderVersion)
			if tc.wantErr == "" {
				if len(errs) != 0 {
					t.Fatalf("unexpected validation errors: %v", errs)
				}
				return
			}
			if len(errs) == 0 {
				t.Fatalf("expected error containing %q, got none", tc.wantErr)
			}
			joined := ""
			for _, err := range errs {
				joined += err.Error() + "\n"
			}
			if !strings.Contains(joined, tc.wantErr) {
				t.Fatalf("errors %q do not contain %q", joined, tc.wantErr)
			}
		})
	}
}

func validateDockerfileGoBuilderPins(relPath, contents string, minVersion [3]int) []error {
	var errs []error
	golangStages := 0

	lines := strings.Split(contents, "\n")
	for idx, rawLine := range lines {
		lineNum := idx + 1
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 || !strings.EqualFold(fields[0], "FROM") {
			continue
		}
		argIdx := 1
		for argIdx < len(fields) && strings.HasPrefix(fields[argIdx], "--") {
			argIdx++
		}
		if argIdx >= len(fields) {
			errs = append(errs, fmt.Errorf("%s:%d: malformed FROM instruction", relPath, lineNum))
			continue
		}
		imageRef := fields[argIdx]
		if !isGolangBuilderImage(imageRef) {
			continue
		}
		golangStages++
		if err := validateGolangImageRef(relPath, lineNum, imageRef, minVersion); err != nil {
			errs = append(errs, err)
		}
	}

	if golangStages == 0 {
		errs = append(errs, fmt.Errorf("%s: no golang builder FROM stage found", relPath))
	}
	return errs
}

func isGolangBuilderImage(imageRef string) bool {
	namePart := imageRef
	if beforeDigest, _, hasDigest := strings.Cut(namePart, "@"); hasDigest {
		namePart = beforeDigest
	}
	if beforeTag, _, hasTag := strings.Cut(namePart, ":"); hasTag {
		namePart = beforeTag
	}
	return namePart == "golang" || strings.HasSuffix(namePart, "/golang")
}

func validateGolangImageRef(relPath string, lineNum int, imageRef string, minVersion [3]int) error {
	beforeDigest, digest, hasDigest := strings.Cut(imageRef, "@")
	if !hasDigest || !strings.HasPrefix(digest, "sha256:") {
		return fmt.Errorf("%s:%d: golang builder image %q is missing @sha256 digest pin", relPath, lineNum, imageRef)
	}
	hexDigest := strings.TrimPrefix(digest, "sha256:")
	if !isLowerHex64(hexDigest) {
		return fmt.Errorf("%s:%d: golang builder image %q has invalid @sha256 digest pin", relPath, lineNum, imageRef)
	}

	_, tag, hasTag := strings.Cut(beforeDigest, ":")
	if !hasTag || tag == "" {
		return fmt.Errorf("%s:%d: golang builder image %q is missing golang version tag", relPath, lineNum, imageRef)
	}

	versionToken, _, _ := strings.Cut(tag, "-")
	gotVersion, err := parseGoSemver(versionToken)
	if err != nil {
		return fmt.Errorf("%s:%d: golang builder image %q has invalid Go version %q: %w", relPath, lineNum, imageRef, versionToken, err)
	}

	if compareGoSemver(gotVersion, minVersion) < 0 {
		return fmt.Errorf(
			"%s:%d: golang builder version %d.%d.%d is below minimum %d.%d.%d (image %s)",
			relPath, lineNum,
			gotVersion[0], gotVersion[1], gotVersion[2],
			minVersion[0], minVersion[1], minVersion[2],
			imageRef,
		)
	}
	return nil
}

func parseGoSemver(raw string) ([3]int, error) {
	var parsed [3]int
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return parsed, fmt.Errorf("want major.minor.patch, got %q", raw)
	}
	for i, part := range parts {
		if part == "" {
			return parsed, fmt.Errorf("empty numeric component in %q", raw)
		}
		for j := 0; j < len(part); j++ {
			if part[j] < '0' || part[j] > '9' {
				return parsed, fmt.Errorf("non-numeric component %q in %q", part, raw)
			}
		}
		val, err := strconv.Atoi(part)
		if err != nil {
			return parsed, err
		}
		parsed[i] = val
	}
	return parsed, nil
}

func compareGoSemver(a, b [3]int) int {
	for i := range 3 {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
