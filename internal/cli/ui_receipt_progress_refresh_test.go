// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	arcade "github.com/gobha-me/arcadectl/api/v1alpha1"
	"golang.org/x/net/html"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestUIReceiptRefreshReordersNewlyObservedWorkAndClearsRetryGuidance(t *testing.T) {
	fixture := newUIFixture(t)
	pendingID := "ao-" + strings.Repeat("a", 52)
	failedID := "ao-" + strings.Repeat("z", 52)
	const pendingUID = "fixture-progress-receipt-uid"
	const failedUID = "fixture-earlier-failure-uid"
	const diagnostic = "fixture-progress-private-diagnostic"
	const guidance = "fixture-progress-private-guidance"
	const retryText = "api_unavailable; retryable; Continue polling this exact receipt; do not submit a replacement key."
	const failureText = "target_changed; not retryable; Inspect this exact receipt and native child before another intent."
	older := metav1.NewTime(time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC))
	olderEnd := metav1.NewTime(older.Add(time.Second))
	started := metav1.NewTime(older.Add(time.Minute))
	completed := metav1.NewTime(started.Add(time.Second))
	pending := &arcade.ArcadeOperation{
		ObjectMeta: metav1.ObjectMeta{Name: pendingID, Namespace: integrationNamespace, UID: pendingUID, Generation: 1},
		Spec:       arcade.ArcadeOperationSpec{Version: "v1", Action: arcade.OperationServerStart},
		Status:     arcade.ArcadeOperationStatus{Phase: arcade.OperationPhaseAccepted},
	}
	failed := &arcade.ArcadeOperation{
		ObjectMeta: metav1.ObjectMeta{Name: failedID, Namespace: integrationNamespace, UID: failedUID, Generation: 1},
		Spec:       arcade.ArcadeOperationSpec{Version: "v1", Action: arcade.OperationServerStop},
		Status: arcade.ArcadeOperationStatus{
			Phase: arcade.OperationPhaseFailed, ObservedGeneration: 1, StartedAt: &older, CompletedAt: &olderEnd,
			Failure: &arcade.OperationFailure{Code: "target_changed", Message: diagnostic, SuggestedAction: guidance},
		},
	}
	// Publish receipt snapshots at the store boundary, not controller/workload actions.
	for _, receipt := range []*arcade.ArcadeOperation{pending, failed} {
		if err := fixture.store.Client.Create(context.Background(), receipt); err != nil {
			t.Fatal(err)
		}
	}
	origin := strings.TrimSuffix(fixture.start(t, false), "/")
	before := len(fixture.snapshot())
	read := func(path string) string {
		t.Helper()
		status, headers, body := uiRequest(t, http.MethodGet, origin+path, "")
		if status != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, status)
		}
		assertUIHeaders(t, headers)
		assertReceiptCanariesAbsent(t, fixture, body+fmt.Sprint(headers), []string{pendingUID, failedUID, diagnostic, guidance})
		return body
	}
	const listPath = "/operations"
	pendingPath, failedPath := listPath+"/"+pendingID, listPath+"/"+failedID
	pendingLink, failedLink := receiptPageLink{label: pendingID, path: pendingPath}, receiptPageLink{label: failedID, path: failedPath}
	list := read(listPath)
	// The unobserved admission has no recorded start. It follows the dated failure,
	// even though its ID sorts earlier than the failed receipt's ID.
	assertReceiptPageLinks(t, list, "tbody", []receiptPageLink{failedLink, pendingLink})
	listRefresh := assertReceiptPageLinks(t, list, "main", []receiptPageLink{{label: "Refresh operations", path: listPath}, failedLink, pendingLink})[0]
	assertProgressReceiptRow(t, list, pendingID, []string{pendingID, "server.start", "Accepted (stale generation)", "Not recorded", "Not recorded", "None"})
	failedRow := []string{failedID, "server.stop", "Failed", older.Format(time.RFC3339), olderEnd.Format(time.RFC3339), failureText}
	assertProgressReceiptRow(t, list, failedID, failedRow)

	detail := read(pendingPath)
	assertReceiptStatus(t, detail, "Queued")
	assertReceiptField(t, detail, "Currentness", "Stale or unavailable")
	assertReceiptField(t, detail, "Started", "Not recorded")
	assertReceiptField(t, detail, "Failure", "None")
	refresh := assertReceiptPageLinks(t, detail, "main", []receiptPageLink{{label: "Refresh receipt", path: pendingPath}})[0]

	pending.Status = arcade.ArcadeOperationStatus{
		Phase: arcade.OperationPhaseRunning, ObservedGeneration: 1, StartedAt: &started,
		Failure: &arcade.OperationFailure{Code: "api_unavailable", Retryable: true, Message: diagnostic, SuggestedAction: guidance},
	}
	if err := fixture.store.Client.Update(context.Background(), pending); err != nil {
		t.Fatal(err)
	}
	detail = read(refresh.path)
	assertReceiptField(t, detail, "Operation ID", pendingID)
	assertReceiptStatus(t, detail, "Running")
	assertReceiptField(t, detail, "Currentness", "Current generation")
	assertReceiptField(t, detail, "Started", started.Format(time.RFC3339))
	assertReceiptField(t, detail, "Completed", "Not recorded")
	assertReceiptField(t, detail, "Failure", retryText)
	list = read(listRefresh.path)
	assertReceiptPageLinks(t, list, "tbody", []receiptPageLink{pendingLink, failedLink})
	assertProgressReceiptRow(t, list, pendingID, []string{pendingID, "server.start", "Running", started.Format(time.RFC3339), "Not recorded", retryText})
	assertProgressReceiptRow(t, list, failedID, failedRow)

	pending.Status.Phase, pending.Status.CompletedAt, pending.Status.Failure = arcade.OperationPhaseSucceeded, &completed, nil
	if err := fixture.store.Client.Update(context.Background(), pending); err != nil {
		t.Fatal(err)
	}
	refresh = assertReceiptPageLinks(t, detail, "main", []receiptPageLink{{label: "Refresh receipt", path: pendingPath}})[0]
	detail = read(refresh.path)
	assertReceiptField(t, detail, "Operation ID", pendingID)
	assertReceiptStatus(t, detail, "Completed successfully")
	assertReceiptField(t, detail, "Completed", completed.Format(time.RFC3339))
	assertReceiptField(t, detail, "Failure", "None")
	list = read(listRefresh.path)
	assertReceiptPageLinks(t, list, "tbody", []receiptPageLink{pendingLink, failedLink})
	assertProgressReceiptRow(t, list, pendingID, []string{pendingID, "server.start", "Succeeded", started.Format(time.RFC3339), completed.Format(time.RFC3339), "None"})
	assertProgressReceiptRow(t, list, failedID, failedRow)

	failedDetail := read(failedPath)
	assertReceiptField(t, failedDetail, "Operation ID", failedID)
	assertReceiptStatus(t, failedDetail, "Failed")
	assertReceiptField(t, failedDetail, "Failure", failureText)
	want := []string{"GET /v1" + listPath, "GET /v1" + pendingPath, "GET /v1" + pendingPath,
		"GET /v1" + listPath, "GET /v1" + pendingPath, "GET /v1" + listPath, "GET /v1" + failedPath}
	if got := fixture.snapshot()[before:]; !slices.Equal(got, want) || fixture.mutationCount() != 0 {
		t.Fatalf("manual refresh made %v upstream requests, want %v and no mutations", got, want)
	}
}

func assertProgressReceiptRow(t *testing.T, body, id string, want []string) {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	matches := 0
	for row := range doc.Descendants() {
		if row.Type != html.ElementNode || row.Data != "tr" || row.Parent.Data != "tbody" {
			continue
		}
		var cells []string
		for cell := range row.ChildNodes() {
			if cell.Type != html.ElementNode || cell.Data != "td" {
				continue
			}
			var text strings.Builder
			for node := range cell.Descendants() {
				if node.Type == html.TextNode {
					text.WriteString(node.Data)
				}
			}
			cells = append(cells, strings.TrimSpace(text.String()))
		}
		if len(cells) == 0 || cells[0] != id {
			continue
		}
		matches++
		if !slices.Equal(cells, want) {
			t.Errorf("receipt row = %q, want %q", cells, want)
		}
	}
	if matches != 1 {
		t.Errorf("receipt %s appears in %d rows, want exactly one", id, matches)
	}
}
