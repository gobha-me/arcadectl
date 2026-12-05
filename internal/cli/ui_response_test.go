// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
)

// Exercise the saved-context TLS client and real UI listener together. The
// browser must see a validated snapshot or a stable error, never a partial
// list or an upstream response presented as a successful status page.
func TestUICommandHandlesServerListResponseBoundaries(t *testing.T) {
	fixture := newUIFixture(t)
	listenerURL := fixture.start(t, false)

	servers := make([]adminv1.Server, 101)
	for i := range servers {
		servers[i] = adminv1.Server{
			Version: "v1", Name: fmt.Sprintf("status-node-%03d", i),
			UID: fmt.Sprintf("status-uid-%03d", i), Generation: 1,
			Game: "factorio", ImageDigest: "sha256:" + strings.Repeat("1", 64),
			DesiredState: "Stopped", Phase: "Stopped",
		}
	}
	encode := func(version string, items []adminv1.Server) string {
		t.Helper()
		data, err := json.Marshal(adminv1.ServerList{Version: version, Items: items})
		if err != nil {
			t.Fatal("could not encode fixture server list")
		}
		return string(data)
	}

	const jsonType = "application/json"
	validList := encode("v1", servers[:100])
	for _, tc := range []struct {
		name        string
		contentType string
		payload     string
		wantStatus  int
		wantRows    int
	}{
		{"list at API item limit", jsonType, validList, http.StatusOK, 100},
		{"list above API item limit", jsonType, encode("v1", servers), http.StatusBadGateway, 0},
		{"truncated JSON", jsonType, validList[:len(validList)-1], http.StatusBadGateway, 0},
		{"unexpected API version", jsonType, encode("v2", servers[:1]), http.StatusBadGateway, 0},
		{"unexpected media type", "text/plain", validList, http.StatusBadGateway, 0},
		{"empty response", jsonType, "", http.StatusBadGateway, 0},
		{"fresh smaller list", jsonType, encode("v1", servers[100:]), http.StatusOK, 1},
		{"fresh empty list", jsonType, encode("v1", []adminv1.Server{}), http.StatusOK, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture.mu.Lock()
			fixture.serverListResponse = func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				if _, err := io.WriteString(w, tc.payload); err != nil {
					t.Error("could not write fixture response")
				}
			}
			fixture.mu.Unlock()

			for _, method := range []string{http.MethodGet, http.MethodHead} {
				before := len(fixture.snapshot())
				status, headers, body := uiRequest(t, method, listenerURL, "")
				fixture.assertSafe(t, body+fmt.Sprint(headers))
				assertUIHeaders(t, headers)
				if !slices.Equal(fixture.snapshot()[before:], []string{"GET /v1/servers"}) {
					t.Fatalf("%s must make exactly one GET /v1/servers request", method)
				}
				if status != tc.wantStatus {
					t.Fatalf("%s returned %d, want %d", method, status, tc.wantStatus)
				}
				if method == http.MethodHead {
					if body != "" {
						t.Error("HEAD returned a response body")
					}
					continue
				}
				if tc.wantStatus == http.StatusBadGateway {
					if !strings.Contains(body, "Error: invalid_response</p>") ||
						!strings.Contains(body, "arcadectl server status") ||
						strings.Contains(body, "status-node-") {
						t.Fatal("invalid list did not render stable recovery guidance without server rows")
					}
					assertUIErrorDocument(t, body)
					continue
				}

				rows := strings.Count(body, "<td>status-node-")
				if rows != tc.wantRows {
					t.Errorf("rendered %d server names, want %d", rows, tc.wantRows)
				}
				switch tc.wantRows {
				case 100:
					for _, server := range servers[:100] {
						if !strings.Contains(body, "<td>"+server.Name+"</td>") {
							t.Error("status snapshot omitted a fixture server")
						}
					}
					if strings.Contains(body, "status-node-100") {
						t.Error("status page displayed a server outside the returned list")
					}
				case 1:
					if !strings.Contains(body, "<td>status-node-100</td>") ||
						strings.Contains(body, "status-node-000") {
						t.Error("recovered snapshot did not show only the replacement server")
					}
				case 0:
					if !strings.Contains(body, "No servers yet") {
						t.Error("empty snapshot omitted the empty-state guidance")
					}
				}
			}
		})
	}
	if fixture.mutationCount() != 0 {
		t.Error("status page mutated the API")
	}
}
