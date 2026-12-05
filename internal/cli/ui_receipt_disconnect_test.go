// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
)

func TestUIReceiptDisconnectKeepsOtherReadsAvailable(t *testing.T) {
	const signalTimeout = 2 * time.Second
	firstID := "ao-" + strings.Repeat("a", 52)
	secondID := "ao-" + strings.Repeat("b", 52)
	firstPath := "/operations/" + firstID
	secondPath := "/operations/" + secondID
	firstAPIPath := "/v1" + firstPath
	secondAPIPath := "/v1" + secondPath
	receipts := map[string]adminv1.Operation{
		firstAPIPath: {
			Version: "v1", OperationID: firstID, UID: "fixture-disconnect-first-uid",
			Generation: 1, ObservedGeneration: 1, Action: "server.start",
			Phase: "Running", PollURL: firstAPIPath,
		},
		secondAPIPath: {
			Version: "v1", OperationID: secondID, UID: "fixture-disconnect-second-uid",
			Generation: 1, ObservedGeneration: 1, Action: "server.stop",
			Phase: "Succeeded", CompletedAt: "2026-11-23T12:00:01Z", PollURL: secondAPIPath,
		},
	}
	fixture := &uiFixture{integrationFixture: newIntegrationFixture(t)}
	browserContext, disconnect := context.WithCancel(context.Background())
	defer disconnect()
	firstStarted := make(chan struct{})
	firstCanceled := make(chan struct{})
	release := make(chan struct{})
	firstSeen := false // Protected by fixture.mu with the upstream request log.
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fixture.mu.Lock()
		fixture.requests = append(fixture.requests, r.Method+" "+r.RequestURI)
		blockFirst := r.URL.Path == firstAPIPath && !firstSeen
		firstSeen = firstSeen || blockFirst
		fixture.mu.Unlock()

		if r.URL.Path == "/v1/auth/self" {
			fixture.server.Config.Handler.ServeHTTP(w, r)
			return
		}
		receipt, ok := receipts[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if blockFirst {
			close(firstStarted)
			select {
			case <-r.Context().Done():
				close(firstCanceled)
			case <-release:
			}
			return
		}
		if r.URL.Path == secondAPIPath {
			// Both reads have reached TLS. Disconnect the first browser while
			// the second response is still pending.
			disconnect()
			select {
			case <-firstCanceled:
			case <-r.Context().Done():
				return
			case <-time.After(signalTimeout):
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"operation:`+receipt.UID+`:1"`)
		_ = json.NewEncoder(w).Encode(receipt)
	}))
	t.Cleanup(upstream.Close)
	t.Cleanup(func() { close(release) })
	code, _, stderr := fixture.run(t, "login", "ui-fixture", "--api", upstream.URL, "--ca-file", fixture.caFile, "--credential-file", fixture.credentialFile)
	if code != 0 || stderr != "" {
		t.Fatal("receipt disconnect fixture login failed")
	}
	origin := strings.TrimSuffix(fixture.start(t, false), "/")
	before := len(fixture.snapshot())
	mutations := fixture.mutationCount()

	request, err := http.NewRequestWithContext(browserContext, http.MethodGet, origin+firstPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	browser := &http.Client{Transport: &http.Transport{Proxy: nil}}
	t.Cleanup(browser.CloseIdleConnections)
	abandoned := make(chan error, 1)
	go func() {
		response, err := browser.Do(request)
		if response != nil {
			_ = response.Body.Close()
		}
		abandoned <- err
	}()
	select {
	case <-firstStarted:
	case err := <-abandoned:
		t.Fatalf("first browser request returned before the receipt read started: %v", err)
	case <-time.After(signalTimeout):
		t.Fatal("first upstream receipt read did not start")
	}

	checkReceipt := func(path, id, wantStatus, otherID string) {
		t.Helper()
		status, headers, body := uiRequest(t, http.MethodGet, origin+path, "")
		if status != http.StatusOK {
			t.Fatalf("receipt GET %s returned %d, want 200", path, status)
		}
		assertUIHeaders(t, headers)
		assertReceiptCanariesAbsent(t, fixture, body+fmt.Sprint(headers), []string{
			receipts[firstAPIPath].UID, receipts[secondAPIPath].UID, otherID,
		})
		assertReceiptField(t, body, "Operation ID", id)
		assertReceiptStatus(t, body, wantStatus)
		assertReceiptPageLinks(t, body, "main", []receiptPageLink{{label: "Refresh receipt", path: path}})
	}
	checkReceipt(secondPath, secondID, "Completed successfully", firstID)
	select {
	case err := <-abandoned:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("first browser request ended with %v, want cancellation", err)
		}
	case <-time.After(signalTimeout):
		t.Fatal("first browser request did not end after disconnect")
	}
	checkReceipt(firstPath, firstID, "Running", secondID)

	want := []string{"GET " + firstAPIPath, "GET " + secondAPIPath, "GET " + firstAPIPath}
	if got := fixture.snapshot()[before:]; !slices.Equal(got, want) || fixture.mutationCount() != mutations {
		t.Fatalf("receipt reads = %q, want %q with no upstream mutations", got, want)
	}
}
