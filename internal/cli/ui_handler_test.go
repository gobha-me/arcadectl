// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/adminclient"
)

func TestUIHandler(t *testing.T) {
	const host = "127.0.0.1:8123"
	calls := 0
	handler := uiHandler(host, time.Second, func(ctx context.Context, path string, out any) (string, error) {
		calls++
		if path != "/v1/servers" {
			t.Fatal("unexpected API path")
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Error("unbounded API read")
		}
		if calls == 1 {
			out.(*adminv1.ServerList).Items = []adminv1.Server{{Name: "factory"}}
			return "", nil
		}
		return "", &adminclient.Error{Code: "unavailable", OperationID: "private-canary"}
	})
	for _, tc := range []struct {
		method, path, authority string
		status                  int
		content                 string
	}{
		{"POST", "/", host, 405, ""}, {"PUT", "/", host, 405, ""}, {"DELETE", "/", host, 405, ""},
		{"GET", "/x", host, 404, ""}, {"GET", "/v1/servers", host, 404, ""},
		{"GET", "/", "localhost:8123", 403, ""}, {"GET", "/", "127.0.0.1:8124", 403, ""},
		{"GET", "/", host, 200, "<td>factory</td>"}, {"GET", "/", host, 502, "<code>unavailable</code>"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Host = tc.authority
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.content) || strings.Contains(w.Body.String(), "private-canary") {
			t.Errorf("%s %s %s: unexpected response, status %d", tc.method, tc.authority, tc.path, w.Code)
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Content-Security-Policy") != "default-src 'none'; frame-ancestors 'none'" {
			t.Error("missing UI security headers")
		}
	}
	if calls != 2 {
		t.Errorf("got %d reads, want 2", calls)
	}
}
