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
	"testing"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"golang.org/x/net/html"
)

func TestUIReceiptShowsSafeGuidanceForFailureCodeAndRetryability(t *testing.T) {
	const rawMessage = "fixture-receipt-raw-failure-canary"
	const rawGuidance = "fixture-receipt-upstream-guidance-canary"
	const privateUID = "fixture-guidance-receipt-uid"
	cases := []struct {
		name, idCharacter, code string
		retryable               bool
		wantGuidance            string
	}{
		{
			name: "verification failure preserves the original world", idCharacter: "a", code: "verification_failed",
			wantGuidance: "preserve the original world",
		},
		{
			name: "missing secret directs the user to the repository credential", idCharacter: "b", code: "secret_unavailable",
			wantGuidance: "check the referenced repository credential",
		},
		{
			name: "retryable verification keeps the admitted receipt", idCharacter: "c", code: "verification_failed",
			retryable: true, wantGuidance: "do not submit a replacement key",
		},
	}
	receipts := make(map[string]adminv1.Operation, len(cases))
	for _, test := range cases {
		id := "ao-" + strings.Repeat(test.idCharacter, 52)
		path := "/v1/operations/" + id
		receipt := adminv1.Operation{
			Version: "v1", OperationID: id, UID: privateUID + "-" + test.idCharacter,
			Generation: 1, ObservedGeneration: 1, PollURL: path,
			Action: "server.stop", Phase: "Failed", CompletedAt: "2026-11-23T12:00:01Z",
			Failure: &adminv1.Failure{
				Code: test.code, Retryable: test.retryable, Message: rawMessage, SuggestedAction: rawGuidance,
			},
		}
		if test.retryable {
			receipt.Phase, receipt.CompletedAt = "Running", ""
		}
		receipts[path] = receipt
	}

	fixture := &uiFixture{integrationFixture: newIntegrationFixture(t)}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fixture.mu.Lock()
		fixture.requests = append(fixture.requests, r.Method+" "+r.RequestURI)
		fixture.mu.Unlock()
		if r.URL.Path == "/v1/auth/self" {
			fixture.server.Config.Handler.ServeHTTP(w, r)
			return
		}
		receipt, ok := receipts[r.URL.Path]
		if !ok || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", fmt.Sprintf(`"operation:%s:%d"`, receipt.UID, receipt.Generation))
		if err := json.NewEncoder(w).Encode(receipt); err != nil {
			t.Error("could not write the fixture receipt")
		}
	}))
	t.Cleanup(upstream.Close)
	code, _, stderr := fixture.run(t, "login", "ui-fixture", "--api", upstream.URL, "--ca-file", fixture.caFile, "--credential-file", fixture.credentialFile)
	if code != 0 || stderr != "" {
		t.Fatal("receipt guidance fixture login failed")
	}
	origin := strings.TrimSuffix(fixture.start(t, false), "/")
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			id := "ao-" + strings.Repeat(test.idCharacter, 52)
			path := "/operations/" + id
			before := len(fixture.snapshot())
			status, headers, body := uiRequest(t, http.MethodGet, origin+path, "")
			if got := fixture.snapshot()[before:]; !slices.Equal(got, []string{"GET /v1" + path}) {
				t.Error("receipt page did not make one GET for its exact upstream receipt")
			}
			if status != http.StatusOK {
				t.Fatalf("receipt GET returned %d, want 200", status)
			}
			assertUIHeaders(t, headers)
			assertReceiptCanariesAbsent(t, fixture, body+fmt.Sprint(headers), []string{rawMessage, rawGuidance, privateUID})
			assertReceiptField(t, body, "Operation ID", id)
			wantStatus, wantFailure := "Failed", test.code+"; not retryable"
			if test.retryable {
				wantStatus, wantFailure = "Running", test.code+"; retryable"
			}
			assertReceiptStatus(t, body, wantStatus)

			doc, err := html.Parse(strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			var words []string
			for node := range doc.Descendants() {
				if node.Type == html.ElementNode && node.Data == "main" {
					for text := range node.Descendants() {
						if text.Type == html.TextNode {
							words = append(words, strings.Fields(text.Data)...)
						}
					}
				}
			}
			content := strings.ToLower(strings.Join(words, " "))
			if !strings.Contains(content, wantFailure) {
				t.Errorf("receipt detail omits failure state %q", wantFailure)
			}
			for _, other := range cases {
				if got, want := strings.Contains(content, other.wantGuidance), other.name == test.name; got != want {
					t.Errorf("receipt detail contains guidance %q = %t, want %t", other.wantGuidance, got, want)
				}
			}
		})
	}
}
