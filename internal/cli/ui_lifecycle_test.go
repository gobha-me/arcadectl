// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gobha-me/arcadectl/internal/cli"
)

func TestUICommandReportsInterruptionWithRestartGuidance(t *testing.T) {
	fixture := newUIFixture(t)
	for _, format := range []string{"human", "json"} {
		t.Run(format, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			out := &uiOutput{ready: make(chan string, 1)}
			var stderr bytes.Buffer
			done := make(chan int, 1)
			go func() {
				done <- cli.Run(ctx, []string{"--context", "ui-fixture", "--output", format, "ui"}, cli.Options{
					Out: out, Err: &stderr, ConfigDir: fixture.config, StateDir: fixture.state,
				})
			}()
			select {
			case <-out.ready:
			case code := <-done:
				t.Fatalf("UI exited with %d before announcing its listener", code)
			case <-time.After(5 * time.Second):
				t.Fatal("UI did not announce its listener")
			}

			cancel()
			select {
			case code := <-done:
				if code != 130 {
					t.Errorf("interrupted UI exit = %d, want 130", code)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("UI did not stop after interruption")
			}

			stdout, diagnostic := out.text(), stderr.String()
			fixture.assertSafe(t, stdout+diagnostic)
			uiAnnouncedAddress(t, format, stdout)
			code, guidance, _ := strings.Cut(diagnostic, "\n")
			if format == "json" {
				code = integrationField(t, diagnostic, "code")
				guidance = integrationField(t, diagnostic, "suggestedAction")
			}
			if code != "interrupted" {
				t.Error("UI did not report the interrupted code")
			}
			if !strings.Contains(guidance, "arcadectl ui") || !strings.Contains(guidance, "same context") {
				t.Error("UI interruption must explain how to restart with the same context")
			}
		})
	}
}

type uiOutputFunc func([]byte) (int, error)

func (write uiOutputFunc) Write(data []byte) (int, error) { return write(data) }

func TestUICommandReleasesListenerWhenAnnouncementFails(t *testing.T) {
	fixture := newUIFixture(t)
	var address string
	writer := uiOutputFunc(func(data []byte) (int, error) {
		address = uiAnnouncedAddress(t, "json", string(data))
		probe, err := net.Listen("tcp4", address)
		if err == nil {
			_ = probe.Close()
			t.Error("UI announced an address before binding it")
		} else if !errors.Is(err, syscall.EADDRINUSE) {
			t.Error("could not confirm the announced address was bound")
		}
		return 0, errors.New(integrationRawCanary)
	})
	var stderr bytes.Buffer
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	code := cli.Run(ctx, []string{"--context", "ui-fixture", "--output", "json", "ui"}, cli.Options{
		Out: writer, Err: &stderr, ConfigDir: fixture.config, StateDir: fixture.state,
	})
	fixture.assertSafe(t, stderr.String())
	if code != 1 || integrationField(t, stderr.String(), "code") != "local_io" {
		t.Errorf("UI announcement failure exit = %d, want 1 with local_io", code)
	}
	if address == "" {
		t.Fatal("UI did not attempt to announce its listener")
	}
	probe, err := net.Listen("tcp4", address)
	if err != nil {
		t.Fatal("could not rebind the listener address after UI failed to announce it")
	}
	if err := probe.Close(); err != nil {
		t.Fatal("could not close the rebound listener")
	}
}

func uiAnnouncedAddress(t *testing.T, format, output string) string {
	t.Helper()
	if format == "json" {
		var announcement map[string]string
		if json.Unmarshal([]byte(output), &announcement) != nil || len(announcement) != 2 || announcement["version"] != "v1" {
			t.Fatal("UI stdout must contain a single versioned URL announcement")
		}
		output = announcement["url"]
	}
	endpoint, err := url.Parse(strings.TrimSpace(output))
	if err != nil || endpoint.Scheme != "http" || endpoint.Path != "/" || endpoint.User != nil || endpoint.ForceQuery || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		t.Fatal("UI did not announce a single HTTP root URL")
	}
	address, err := netip.ParseAddrPort(endpoint.Host)
	if err != nil || address.Addr().String() != "127.0.0.1" || address.Port() == 0 {
		t.Fatal("UI did not announce a bound IPv4 loopback address")
	}
	return endpoint.Host
}

// Use the first invocation's OS-selected port rather than a hardcoded port,
// then exercise the documented explicit-listen invocation on restart.
func TestUICommandRestartsOnRequestedPort(t *testing.T) {
	fixture := newUIFixture(t)
	var address, listenerURL string
	before := len(fixture.snapshot())
	checkPage := func(t *testing.T, endpoint string) {
		t.Helper()
		status, headers, body := uiRequest(t, http.MethodGet, endpoint, "")
		assertUIHeaders(t, headers)
		fixture.assertSafe(t, body+fmt.Sprint(headers))
		if status != http.StatusOK || !strings.Contains(body, "<td>factory</td>") {
			t.Fatalf("status page returned %d, want 200 with the fixture server", status)
		}
	}
	if !t.Run("initial listener", func(t *testing.T) {
		listenerURL = fixture.start(t, false)
		address = uiAnnouncedAddress(t, "human", listenerURL)
		checkPage(t, listenerURL)
		// The fixture's subtest cleanup interrupts and joins the command.
	}) {
		return
	}

	if !t.Run("restart on the original port", func(t *testing.T) {
		restartedURL := fixture.start(t, true, "--listen", address)
		if restartedURL != listenerURL {
			t.Fatal("restarted UI did not honor the explicit listen address")
		}
		checkPage(t, restartedURL)
	}) {
		return
	}
	if want := []string{"GET /v1/auth/self", "GET /v1/servers", "GET /v1/auth/self", "GET /v1/servers"}; !slices.Equal(fixture.snapshot()[before:], want) {
		t.Error("each invocation must verify the saved context once and read the list only on demand")
	}
	if fixture.mutationCount() != 0 {
		t.Error("restarting the read-only listener mutated the API")
	}
}
