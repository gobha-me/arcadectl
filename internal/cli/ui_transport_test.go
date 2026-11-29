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

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
)

func TestUICommandDoesNotFollowUpstreamRedirects(t *testing.T) {
	fixture := newUIFixture(t)
	url := fixture.start(t, false)

	fixture.mu.Lock()
	fixture.serverListResponse = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Location", "/v1/auth/self")
		w.WriteHeader(http.StatusTemporaryRedirect)
		if err := json.NewEncoder(w).Encode(adminv1.Error{
			Version: "v1", Code: "unavailable", SuggestedAction: integrationRawCanary,
		}); err != nil {
			t.Error("could not write upstream redirect response")
		}
	}
	fixture.mu.Unlock()

	// Ignore the identity check performed during startup. A page read may call
	// only the status route, even when the API redirects to another valid route.
	before := len(fixture.snapshot())
	status, headers, body := uiRequest(t, http.MethodGet, url, "")
	if !slices.Equal(fixture.snapshot()[before:], []string{"GET /v1/servers"}) {
		t.Error("UI status read did not make exactly one GET /v1/servers request")
	}
	if status != http.StatusBadGateway || !strings.Contains(body, "Error: unavailable</p>") {
		t.Errorf("UI returned status %d, want 502 with a stable error code", status)
	}
	if headers.Get("Location") != "" {
		t.Error("UI forwarded the upstream redirect header")
	}
	assertUIHeaders(t, headers)
	fixture.assertSafe(t, body+fmt.Sprint(headers))
}
