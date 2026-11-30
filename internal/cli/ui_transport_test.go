// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
)

func TestUICommandIsolatesBrowserRequestsFromAdminAPI(t *testing.T) {
	fixture := newUIFixture(t)
	listenerURL := fixture.start(t, false)
	endpoint, err := url.Parse(listenerURL)
	if err != nil {
		t.Fatal("UI did not announce a valid URL")
	}
	fixture.auth.mu.Lock()
	savedBearer := fixture.auth.credential.Token
	fixture.auth.mu.Unlock()

	browserHeaders := map[string]string{
		"Cookie":                 "browser=fixture",
		"If-Match":               `"browser-fixture"`,
		"Idempotency-Key":        "browser-fixture",
		"X-Http-Method-Override": http.MethodDelete,
		"X-Forwarded-Host":       endpoint.Host,
	}
	fixture.mu.Lock()
	fixture.serverListResponse = func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+savedBearer {
			t.Error("upstream request did not use the saved credential")
		}
		for name := range browserHeaders {
			if len(r.Header.Values(name)) != 0 {
				t.Errorf("UI forwarded the browser's %s header", name)
			}
		}
		if body, err := io.ReadAll(r.Body); err != nil || len(body) != 0 {
			t.Error("upstream status request carried a body or could not be read")
		}
		fixture.server.Config.Handler.ServeHTTP(w, r)
	}
	fixture.mu.Unlock()

	for _, tc := range []struct {
		name         string
		host         string
		wantStatus   int
		wantRequests []string
	}{
		{"alternate loopback address", net.JoinHostPort("127.0.0.2", endpoint.Port()), http.StatusForbidden, nil},
		{"bound address", endpoint.Host, http.StatusOK, []string{"GET /v1/servers"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request, err := http.NewRequest(http.MethodGet, listenerURL, strings.NewReader("browser fixture body"))
			if err != nil {
				t.Fatal("could not create browser request")
			}
			request.Host = tc.host
			request.Header.Set("Authorization", "Bearer browser-fixture")
			for name, value := range browserHeaders {
				request.Header.Set(name, value)
			}

			before := len(fixture.snapshot())
			status, headers, body := uiRoundTrip(t, request)
			fixture.assertSafe(t, body+fmt.Sprint(headers))
			assertUIHeaders(t, headers)
			if status != tc.wantStatus {
				t.Errorf("status = %d, want %d", status, tc.wantStatus)
			}
			if !slices.Equal(fixture.snapshot()[before:], tc.wantRequests) {
				t.Errorf("API request sequence differed from %v", tc.wantRequests)
			}
			if tc.wantStatus == http.StatusOK && !strings.Contains(body, "factory") {
				t.Error("status page omitted the fixture server")
			}
		})
	}
}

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
