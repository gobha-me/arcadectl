// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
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
