// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
)

func TestUICommandRecoversAfterAPIReadTimeout(t *testing.T) {
	fixture := newUIFixture(t)
	url := fixture.start(t, false, "--timeout", "2s")
	before := len(fixture.snapshot())

	status, headers, body := uiRequest(t, http.MethodGet, url, "")
	fixture.assertSafe(t, body+fmt.Sprint(headers))
	assertUIHeaders(t, headers)
	if status != http.StatusOK || !strings.Contains(body, "factory") {
		t.Fatalf("initial status page returned %d, want 200 with the fixture server", status)
	}

	release := make(chan struct{})
	defer close(release)
	canceled := make(chan struct{}, 1)
	fixture.mu.Lock()
	fixture.serverListResponse = func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			select {
			case canceled <- struct{}{}:
			default:
			}
		case <-release:
		}
	}
	fixture.mu.Unlock()

	status, headers, body = uiRequest(t, http.MethodGet, url, "")
	fixture.assertSafe(t, body+fmt.Sprint(headers))
	assertUIHeaders(t, headers)
	if status != http.StatusBadGateway || !strings.Contains(body, "Error: request_timeout</p>") || strings.Contains(body, "factory") {
		t.Fatalf("timed-out status page returned %d, want 502 with request_timeout and no stale rows", status)
	}
	assertUIErrorDocument(t, body)
	select {
	case <-canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("timed-out UI read did not cancel the TLS fixture request")
	}

	fixture.mu.Lock()
	fixture.serverListResponse = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(adminv1.ServerList{Version: "v1", Items: []adminv1.Server{}}); err != nil {
			t.Error("could not write empty server list")
		}
	}
	fixture.mu.Unlock()

	status, headers, body = uiRequest(t, http.MethodGet, url, "")
	fixture.assertSafe(t, body+fmt.Sprint(headers))
	assertUIHeaders(t, headers)
	if status != http.StatusOK || !strings.Contains(body, "No servers yet") || strings.Contains(body, "factory") {
		t.Fatalf("recovered status page returned %d, want 200 with a fresh empty list", status)
	}
	if want := []string{"GET /v1/servers", "GET /v1/servers", "GET /v1/servers"}; !slices.Equal(fixture.snapshot()[before:], want) {
		t.Error("each browser GET should make exactly one GET /v1/servers request")
	}
}
