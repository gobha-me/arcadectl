// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/gobha-me/arcadectl/internal/games/conformance"
)

func TestReportCommand(t *testing.T) {
	t.Parallel()
	for _, adapter := range []string{"factorio", "conformance-echo", "seven-days-to-die"} {
		args := []string{"--adapter", adapter, "--platform-revision", strings.Repeat("a", 40), "--image-digest", "sha256:" + strings.Repeat("a", 64)}
		var first, second bytes.Buffer
		if err := run(args, &first); err != nil {
			t.Fatal(err)
		}
		if err := run(args, &second); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(first.Bytes(), second.Bytes()) {
			t.Fatal("command reports differ")
		}
		var report conformance.Report
		if err := json.Unmarshal(first.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		if report.State != conformance.Experimental || report.AdapterID != adapter || report.Candidate.GameVersion != "unknown" || report.Candidate.PlatformVersion != "unknown" {
			t.Fatalf("unexpected report: %+v", report)
		}
	}
}

func TestCommandRejectsInvalidArgumentsAndIdentity(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{}, {"--adapter", "unknown"}, {"--adapter", "factorio", "extra"}, {"--unsupported", "credential-canary"}, {"--adapter", "factorio", "--image-digest", "latest"}} {
		var output bytes.Buffer
		if err := run(args, &output); err == nil {
			t.Fatalf("accepted args %q", args)
		}
		if bytes.Contains(output.Bytes(), []byte("credential-canary")) {
			t.Fatal("arguments reflected into report")
		}
		if output.Len() > 0 {
			var report conformance.Report
			if err := json.Unmarshal(output.Bytes(), &report); err != nil || report.State != conformance.Rejected {
				t.Fatal("failed command emitted a successful report")
			}
		}
	}
}

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) { return 0, errors.New("writer unavailable") }

func TestOutputFailurePropagates(t *testing.T) {
	t.Parallel()
	if err := run([]string{"--adapter", "conformance-echo", "--platform-revision", strings.Repeat("a", 40), "--image-digest", "sha256:" + strings.Repeat("a", 64)}, failedWriter{}); err == nil {
		t.Fatal("write failure ignored")
	}
}
