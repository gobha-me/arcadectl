// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gobha-me/arcadectl/internal/cli"
)

// Unlike the explicit-context tests, exercise the documented short invocation
// with no --context flag. Viewing status must not require or create the local
// state directory used to persist mutation attempts.
func TestUICommandUsesCurrentContextWithoutAttemptState(t *testing.T) {
	fixture := newUIFixture(t)
	if code, _, _ := fixture.run(t, "context", "use", "ui-fixture"); code != 0 {
		t.Fatal("could not select the saved UI context")
	}
	stateDir := filepath.Join(filepath.Dir(fixture.state), "unused-ui-state")
	assertNoState := func() {
		t.Helper()
		if _, err := os.Stat(stateDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("read-only UI did not leave the attempt state directory absent")
		}
	}
	assertNoState()
	before := len(fixture.snapshot())
	ctx, cancel := context.WithCancel(t.Context())
	out := &uiOutput{ready: make(chan string, 1)}
	var stderr bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- cli.Run(ctx, []string{"ui"}, cli.Options{
			In: strings.NewReader(""), Out: out, Err: &stderr,
			ConfigDir: fixture.config, StateDir: stateDir,
		})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case code := <-done:
			if code != 130 {
				t.Errorf("interrupted UI exit = %d, want 130", code)
			}
			fixture.assertSafe(t, out.text()+stderr.String())
			assertNoState()
		case <-time.After(5 * time.Second):
			t.Error("UI did not stop on cancellation")
		}
	})

	var listenerURL string
	select {
	case announcement := <-out.ready:
		listenerURL = "http://" + uiAnnouncedAddress(t, "human", announcement) + "/"
	case <-time.After(5 * time.Second):
		t.Fatal("UI did not announce a listener using the current context")
	}
	if !slices.Equal(fixture.snapshot()[before:], []string{"GET /v1/auth/self"}) {
		t.Fatal("UI startup did not verify the selected saved context exactly once")
	}
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		before := len(fixture.snapshot())
		status, headers, body := uiRequest(t, method, listenerURL, "")
		assertUIHeaders(t, headers)
		fixture.assertSafe(t, body+fmt.Sprint(headers))
		if status != http.StatusOK {
			t.Fatalf("%s returned %d, want 200", method, status)
		}
		if method == http.MethodGet && !strings.Contains(body, "factory") {
			t.Error("current context status page omitted the fixture server")
		}
		if method == http.MethodHead && body != "" {
			t.Error("HEAD returned a response body")
		}
		if !slices.Equal(fixture.snapshot()[before:], []string{"GET /v1/servers"}) {
			t.Errorf("%s did not read exactly the selected context's server list", method)
		}
		assertNoState()
	}
	if fixture.mutationCount() != 0 || len(fixture.store.receipts()) != 0 {
		t.Error("viewing status admitted a mutation")
	}
}

func TestUICommandRejectsUnexpectedArgumentsBeforeAPIAccess(t *testing.T) {
	fixture := newUIFixture(t)
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"positional argument", []string{"ui", integrationRawCanary}},
		{"unknown flag", []string{"ui", "--unexpected", integrationRawCanary}},
		{"zero timeout", []string{"--timeout", "0s", "ui"}},
		{"wildcard listen", []string{"ui", "--listen", "0.0.0.0:0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(fixture.snapshot())
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var out, stderr bytes.Buffer
			args := append([]string{"--context", "ui-fixture", "--output", "json"}, tc.args...)
			code := cli.Run(ctx, args, cli.Options{
				Out: &out, Err: &stderr, ConfigDir: fixture.config, StateDir: fixture.state,
			})
			fixture.assertSafe(t, out.String()+stderr.String())
			if code != 2 || !strings.Contains(stderr.String(), `"code":"invalid_arguments"`) {
				t.Errorf("invalid UI invocation exit = %d, want 2 with invalid_arguments", code)
			}
			if out.Len() != 0 || len(fixture.snapshot()) != before {
				t.Error("invalid UI invocation announced a listener or contacted the API")
			}
		})
	}
}

// The UI is another client of server status, not a separate context selector.
// An unknown explicit context must fail even when a valid current one exists.
func TestUICommandMissingContextMatchesServerStatus(t *testing.T) {
	fixture := newUIFixture(t)
	if code, _, _ := fixture.run(t, "context", "use", "ui-fixture"); code != 0 {
		t.Fatal("could not select the current context")
	}
	before := len(fixture.snapshot())
	prefix := []string{"--context", "missing-ui-context", "--output", "json", "--timeout", "2s"}
	wantExit, wantOut, wantDiagnostic := fixture.run(t, append(slices.Clone(prefix), "server", "status")...)
	if wantExit == 0 || wantOut != "" || wantDiagnostic == "" {
		t.Fatal("server status did not reject the missing context")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var out, stderr bytes.Buffer
	gotExit := cli.Run(ctx, append(slices.Clone(prefix), "ui"), cli.Options{
		Out: &out, Err: &stderr, ConfigDir: fixture.config, StateDir: fixture.state,
	})
	fixture.assertSafe(t, out.String()+stderr.String())
	if gotExit != wantExit || stderr.String() != wantDiagnostic {
		t.Errorf("UI missing-context exit = %d, want same exit and diagnostic as server status (%d)", gotExit, wantExit)
	}
	if out.Len() != 0 || len(fixture.snapshot()) != before {
		t.Fatal("missing explicit context announced a listener or fell back to the current context")
	}
}
