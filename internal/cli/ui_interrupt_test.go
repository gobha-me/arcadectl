// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"syscall"
	"testing"
	"time"
)

func TestUICommandCancelsPendingAPIReadOnInterrupt(t *testing.T) {
	fixture := newUIFixture(t)
	started := make(chan context.Context, 1)
	release := make(chan struct{})
	defer close(release)
	fixture.mu.Lock()
	fixture.serverListResponse = func(_ http.ResponseWriter, r *http.Request) {
		select {
		case started <- r.Context():
		case <-release:
			return
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}
	fixture.mu.Unlock()

	// Keep the browser request alive across the subtest that owns the command.
	browserContext, cancelBrowser := context.WithCancel(t.Context())
	defer cancelBrowser()
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	browserDone := make(chan struct{})
	var address string
	var upstreamContext context.Context
	if !t.Run("interrupt with an active read", func(t *testing.T) {
		listenerURL := fixture.start(t, false, "--timeout", "1m")
		request, err := http.NewRequestWithContext(browserContext, http.MethodGet, listenerURL, nil)
		if err != nil {
			t.Fatal("UI did not announce a valid URL")
		}
		address = request.URL.Host
		before := len(fixture.snapshot())
		go func() {
			defer close(browserDone)
			if response, err := client.Do(request); err == nil {
				_ = response.Body.Close()
			}
		}()
		select {
		case upstreamContext = <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("browser request did not reach the TLS fixture")
		}
		if upstreamContext.Err() != nil {
			t.Fatal("TLS request ended before the command was interrupted")
		}
		if !slices.Equal(fixture.snapshot()[before:], []string{"GET /v1/servers"}) {
			t.Error("browser request did not make exactly one GET /v1/servers request")
		}
		// fixture.start cancels the command and checks its exit in subtest cleanup.
	}) {
		return
	}
	select {
	case <-upstreamContext.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("interrupt did not cancel the active TLS request")
	}
	select {
	case <-browserDone:
	case <-time.After(5 * time.Second):
		t.Fatal("browser request remained open after the command exited")
	}
	connection, err := net.DialTimeout("tcp", address, time.Second)
	if err == nil {
		_ = connection.Close()
		t.Fatal("listener accepted a connection after the command exited")
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("dial after UI exit = %v, want connection refused", err)
	}
}
