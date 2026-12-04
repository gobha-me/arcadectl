// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
)

func TestUIReceiptViewsOfferManualRefreshDuringUpstreamOutage(t *testing.T) {
	const listPath = "/operations"
	const privateUID = "fixture-recovery-receipt-uid"
	const privateDiagnostic = "fixture-recovery-private-diagnostic"
	id := "ao-" + strings.Repeat("a", 52)
	detailPath := listPath + "/" + id
	receipt := adminv1.Operation{
		Version: "v1", OperationID: id, UID: privateUID, Generation: 2, ObservedGeneration: 1,
		Action: "server.stop", Phase: "Succeeded", CompletedAt: "2026-11-23T12:00:01Z", PollURL: "/v1" + detailPath,
	}
	fixture := &uiFixture{integrationFixture: newIntegrationFixture(t)}
	var outage atomic.Bool
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fixture.mu.Lock()
		fixture.requests = append(fixture.requests, r.Method+" "+r.RequestURI)
		fixture.mu.Unlock()
		if r.RequestURI == "/v1/auth/self" {
			fixture.server.Config.Handler.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodGet || (r.RequestURI != "/v1"+listPath && r.RequestURI != receipt.PollURL) {
			t.Error("unexpected upstream request during receipt recovery")
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		encoder := json.NewEncoder(w)
		switch {
		case outage.Load():
			w.Header().Set("X-Private-Diagnostic", privateDiagnostic)
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = encoder.Encode(adminv1.Error{
				Version: "v1", Code: "unavailable",
				SuggestedAction: "https://example.invalid/" + privateDiagnostic,
			})
		case r.RequestURI == receipt.PollURL:
			w.Header().Set("ETag", `"operation:`+privateUID+`:2"`)
			_ = encoder.Encode(receipt)
		default:
			_ = encoder.Encode(adminv1.OperationList{Version: "v1", Items: []adminv1.Operation{receipt}})
		}
	}))
	t.Cleanup(upstream.Close)
	code, _, stderr := fixture.run(t, "login", "ui-fixture", "--api", upstream.URL, "--ca-file", fixture.caFile, "--credential-file", fixture.credentialFile)
	if code != 0 || stderr != "" {
		t.Fatal("receipt recovery fixture login failed")
	}
	origin := strings.TrimSuffix(fixture.start(t, false), "/")
	read := func(t *testing.T, path string, wantStatus int, wantReads []string) string {
		t.Helper()
		before := len(fixture.snapshot())
		status, headers, body := uiRequest(t, http.MethodGet, origin+path, "")
		if got := fixture.snapshot()[before:]; !slices.Equal(got, wantReads) {
			t.Errorf("upstream requests = %q, want %q", got, wantReads)
		}
		if status != wantStatus {
			t.Fatalf("GET %s = %d, want %d", path, status, wantStatus)
		}
		assertUIHeaders(t, headers)
		assertReceiptCanariesAbsent(t, fixture, body+fmt.Sprint(headers), []string{
			privateUID, privateDiagnostic, upstream.URL, receipt.PollURL,
		})
		return body
	}
	for _, view := range []struct{ name, path string }{{"list", listPath}, {"detail", detailPath}} {
		t.Run(view.name, func(t *testing.T) {
			wantReads := []string{"GET /v1" + view.path}
			assertView := func(body string) {
				t.Helper()
				if view.path == listPath {
					assertReceiptPageLinks(t, body, "tbody", []receiptPageLink{{label: id, path: detailPath}})
					assertReceiptListPhase(t, body, id, "Succeeded (stale generation)")
				} else {
					assertReceiptField(t, body, "Operation ID", id)
					assertReceiptStatus(t, body, "Completion unconfirmed")
				}
			}
			assertView(read(t, view.path, http.StatusOK, wantReads))
			outage.Store(true)
			defer outage.Store(false)
			failed := read(t, view.path, http.StatusBadGateway, wantReads)
			if strings.Contains(failed, receipt.CompletedAt) {
				t.Error("outage page rendered previously observed receipt data")
			}
			invalid := read(t, view.path+"/extra", http.StatusNotFound, nil)
			assertReceiptErrorRecovery(t, invalid, "not_found")
			refreshPath := assertReceiptErrorPage(t, failed, "unavailable", view.path)
			outage.Store(false)
			assertView(read(t, refreshPath, http.StatusOK, wantReads))
		})
	}
}
