// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
)

func TestUIReceiptReadsRejectIncompleteUpstreamBody(t *testing.T) {
	const privateUID = "fixture-incomplete-receipt-uid"
	const privateDiagnostic = "fixture-incomplete-transfer-diagnostic"
	id := "ao-" + strings.Repeat("m", 52)
	detailPath := "/operations/" + id
	listPath := "/operations"
	receipt := adminv1.Operation{
		Version: "v1", OperationID: id, UID: privateUID, Generation: 1, ObservedGeneration: 1,
		Action: "server.stop", Phase: "Succeeded", CompletedAt: "2026-11-23T12:00:01Z", PollURL: "/v1" + detailPath,
	}
	encode := func(value any) []byte {
		t.Helper()
		body, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	bodies := map[string][]byte{
		"/v1" + listPath:   encode(adminv1.OperationList{Version: "v1", Items: []adminv1.Operation{receipt}}),
		"/v1" + detailPath: encode(receipt),
	}

	fixture := &uiFixture{integrationFixture: newIntegrationFixture(t)}
	reads := make(map[string]int) // Protected by fixture.mu with the request log.
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fixture.mu.Lock()
		fixture.requests = append(fixture.requests, r.Method+" "+r.RequestURI)
		reads[r.URL.Path]++
		shortBody := reads[r.URL.Path] == 2
		fixture.mu.Unlock()

		if r.URL.Path == "/v1/auth/self" {
			fixture.server.Config.Handler.ServeHTTP(w, r)
			return
		}
		body, ok := bodies[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Private-Diagnostic", privateDiagnostic)
		if r.URL.Path == receipt.PollURL {
			w.Header().Set("ETag", `"operation:`+privateUID+`:1"`)
		}
		length := len(body)
		if shortBody {
			// The JSON alone is valid. The declared final byte never arrives.
			length++
		}
		w.Header().Set("Content-Length", strconv.Itoa(length))
		_, _ = w.Write(body)
	}))
	t.Cleanup(upstream.Close)
	code, _, stderr := fixture.run(t, "login", "ui-fixture", "--api", upstream.URL, "--ca-file", fixture.caFile, "--credential-file", fixture.credentialFile)
	if code != 0 || stderr != "" {
		t.Fatal("receipt response fixture login failed")
	}
	origin := strings.TrimSuffix(fixture.start(t, false), "/")
	for _, route := range []struct{ name, path string }{{"list", listPath}, {"detail", detailPath}} {
		t.Run(route.name, func(t *testing.T) {
			read := func(wantStatus int) string {
				t.Helper()
				before := len(fixture.snapshot())
				status, headers, body := uiRequest(t, http.MethodGet, origin+route.path, "")
				if got := fixture.snapshot()[before:]; !slices.Equal(got, []string{"GET /v1" + route.path}) {
					t.Errorf("upstream requests = %q, want one exact GET", got)
				}
				if status != wantStatus {
					t.Fatalf("local GET returned %d, want %d", status, wantStatus)
				}
				assertUIHeaders(t, headers)
				assertReceiptCanariesAbsent(t, fixture, body+fmt.Sprint(headers), []string{privateUID, privateDiagnostic, upstream.URL, receipt.PollURL})
				return body
			}
			assertReceipt := func(body string) {
				t.Helper()
				if route.path == listPath {
					assertReceiptPageLinks(t, body, "tbody", []receiptPageLink{{label: id, path: detailPath}})
					return
				}
				assertReceiptField(t, body, "Operation ID", id)
				assertReceiptField(t, body, "Started", "Not recorded")
				assertReceiptField(t, body, "Completed", receipt.CompletedAt)
				assertReceiptStatus(t, body, "Completed successfully")
			}
			assertReceipt(read(http.StatusOK))
			failed := read(http.StatusBadGateway)
			assertReceiptErrorRecovery(t, failed, "invalid_response")
			if strings.Contains(failed, id) || strings.Contains(failed, "Completed successfully") {
				t.Error("error page rendered part of the incomplete receipt response")
			}
			assertReceipt(read(http.StatusOK))
		})
	}
}
