// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
)

func TestUIReceiptHandlerDoesNotWriteHeadBodies(t *testing.T) {
	id := "ao-" + strings.Repeat("a", 52)
	detail := "/operations/" + id
	receipt := adminv1.Operation{
		Version: "v1", OperationID: id, Action: "server.stop", Phase: "Running",
		Generation: 1, ObservedGeneration: 1,
	}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("upstream method = %s, want GET", r.Method)
		}
		encoder := json.NewEncoder(w)
		switch r.RequestURI {
		case "/v1/operations":
			_ = encoder.Encode(adminv1.OperationList{Version: "v1", Items: []adminv1.Operation{receipt}})
		case "/v1" + detail:
			_ = encoder.Encode(receipt)
		default:
			t.Error("handler requested an unexpected upstream route")
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(upstream.Close)
	reader := &uiTLSReadFixture{server: upstream}
	handler := &uiHandler{client: reader, host: "127.0.0.1:8080", timeout: time.Second}

	for _, tc := range []struct {
		name, path string
		status     int
		reads      []string
	}{
		{"operations list", "/operations", http.StatusOK, []string{"/v1/operations"}},
		{"receipt detail", detail, http.StatusOK, []string{"/v1" + detail}},
		{"invalid receipt", detail + "a", http.StatusNotFound, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				before := reader.count()
				request := httptest.NewRequest(method, tc.path, nil)
				request.Host = handler.host
				// A real HTTP server suppresses HEAD bodies even if the handler writes one.
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, request)
				if response.Code != tc.status {
					t.Errorf("%s status = %d, want %d", method, response.Code, tc.status)
				}
				reader.mu.Lock()
				reads := slices.Clone(reader.paths[before:])
				reader.mu.Unlock()
				if !slices.Equal(reads, tc.reads) {
					t.Errorf("%s read paths = %q, want %q", method, reads, tc.reads)
				}
				if method == http.MethodHead {
					if response.Body.Len() != 0 {
						t.Errorf("HEAD handler wrote %d body bytes", response.Body.Len())
					}
				} else if tc.status == http.StatusOK {
					assertUIReceiptStructure(t, response.Body.String(), tc.path)
				} else {
					assertUIErrorStructure(t, response.Body.String())
				}
			}
		})
	}
}
