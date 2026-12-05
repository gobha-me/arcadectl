// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	arcade "github.com/gobha-me/arcadectl/api/v1alpha1"
	"golang.org/x/net/html"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func TestUIReceiptCommandUsesRealSavedContextAndAPI(t *testing.T) {
	fixture := newUIFixture(t)
	fixture.store.outcomes("", 0)
	code, output, stderr := fixture.run(t, "--context", "ui-fixture", "--output", "json", "--no-wait", "server", "stop", "factory")
	if code != 0 || stderr != "" {
		t.Fatal("receipt setup failed")
	}
	id := integrationField(t, output, "operationID")
	origin := strings.TrimSuffix(fixture.start(t, false), "/")
	before := len(fixture.snapshot())
	mutations := fixture.mutationCount()
	readPage := func(t *testing.T, path string) string {
		t.Helper()
		status, headers, body := uiRequest(t, http.MethodGet, origin+path, "")
		if status != http.StatusOK {
			t.Fatalf("GET %s returned %d, want 200", path, status)
		}
		assertUIHeaders(t, headers)
		fixture.assertSafe(t, body+fmt.Sprint(headers))
		return body
	}
	const operationsPath = "/operations"
	listPath := operationsPath
	detailPath := operationsPath + "/" + id
	wantRowLink := []receiptPageLink{{label: id, path: detailPath}}
	var wantRequests []string
	for _, state := range []struct {
		name            string
		phase           arcade.ArcadeOperationPhase
		observed        int64
		wantListPhase   string
		wantCurrentness string
		wantStatus      string
	}{
		{"newly admitted", "", 0, "", "Stale or unavailable", "Queued"},
		{"stale success", arcade.OperationPhaseSucceeded, 0, "Succeeded (stale generation)", "Stale or unavailable", "Completion unconfirmed"},
		{"current success", arcade.OperationPhaseSucceeded, 1, "Succeeded", "Current generation", "Completed successfully"},
	} {
		if state.phase != "" {
			fixture.publish(t, id, state.phase, state.observed)
		}
		t.Run(state.name, func(t *testing.T) {
			list := readPage(t, listPath)
			if state.wantListPhase != "" {
				assertReceiptListPhase(t, list, id, state.wantListPhase)
			}
			row := assertReceiptPageLinks(t, list, "tbody", wantRowLink)[0]
			detail := readPage(t, row.path)
			assertReceiptField(t, detail, "Operation ID", id)
			assertReceiptField(t, detail, "Currentness", state.wantCurrentness)
			assertReceiptStatus(t, detail, state.wantStatus)
			listPath = assertReceiptPageLinks(t, list, "main", []receiptPageLink{
				{label: "Refresh operations", path: operationsPath}, wantRowLink[0],
			})[0].path
		})
		wantRequests = append(wantRequests, "GET /v1/operations", "GET /v1"+detailPath)
	}
	if !slices.Equal(fixture.snapshot()[before:], wantRequests) || fixture.mutationCount() != mutations {
		t.Fatal("receipt navigation changed upstream read boundary")
	}
}

func assertReceiptListPhase(t *testing.T, body, id, want string) {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var phases []string
	for row := range doc.Descendants() {
		if row.Type != html.ElementNode || row.Data != "tr" || row.Parent.Data != "tbody" {
			continue
		}
		var cells []string
		for cell := range row.ChildNodes() {
			if cell.Type == html.ElementNode && cell.Data == "td" {
				var label strings.Builder
				for text := range cell.Descendants() {
					if text.Type == html.TextNode {
						label.WriteString(text.Data)
					}
				}
				cells = append(cells, strings.TrimSpace(label.String()))
			}
		}
		if len(cells) >= 3 && cells[0] == id {
			phases = append(phases, cells[2])
		}
	}
	if !slices.Equal(phases, []string{want}) {
		t.Errorf("receipt %s has list phases %q, want exactly one %q", id, phases, want)
	}
}

func assertReceiptStatus(t *testing.T, body, want string) {
	t.Helper()
	assertReceiptField(t, body, "Status", want)
}

func assertReceiptField(t *testing.T, body, label, want string) {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var values []string
	for node := range doc.Descendants() {
		if node.Type != html.ElementNode || node.Data != "dt" || node.FirstChild == nil || node.FirstChild.Data != label {
			continue
		}
		value := node.NextSibling
		for value != nil && value.Type != html.ElementNode {
			value = value.NextSibling
		}
		if value != nil && value.Data == "dd" && value.FirstChild != nil {
			values = append(values, strings.TrimSpace(value.FirstChild.Data))
		}
	}
	if !slices.Equal(values, []string{want}) {
		t.Errorf("receipt %q fields = %q, want exactly one %q", label, values, want)
	}
}

func TestUIReceiptRefreshWaitsForCompletionEvidence(t *testing.T) {
	fixture := newUIFixture(t)
	id := "ao-" + strings.Repeat("q", 52)
	// The final increment must remain distinguishable after JSON decoding.
	const generation = math.MaxInt64 - 1
	started := metav1.NewTime(time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC))
	beforeStart := metav1.NewTime(started.Add(-time.Second))
	completed := metav1.NewTime(started.Add(time.Second))
	receipt := &arcade.ArcadeOperation{
		ObjectMeta: metav1.ObjectMeta{Name: id, Namespace: integrationNamespace, UID: "fixture-completion-receipt-uid", Generation: generation},
		Spec: arcade.ArcadeOperationSpec{
			Version: "v1", Action: arcade.OperationServerStart,
			Request: arcade.OperationRequest{ServerName: "factory"},
		},
		Status: arcade.ArcadeOperationStatus{
			Phase: arcade.OperationPhaseSucceeded, ObservedGeneration: generation, StartedAt: &started,
		},
	}
	if err := fixture.store.Client.Create(context.Background(), receipt); err != nil {
		t.Fatal(err)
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
		assertReceiptCanariesAbsent(t, fixture, body+fmt.Sprint(headers), []string{string(receipt.UID)})
		return body
	}
	path := "/operations/" + id
	wantRows := []receiptPageLink{{label: id, path: path}}
	links := assertReceiptPageLinks(t, read("/operations"), "tbody", wantRows)
	initial := read(links[0].path)
	assertReceiptField(t, initial, "Reported phase", "Succeeded")
	assertReceiptField(t, initial, "Currentness", "Current generation")
	assertReceiptField(t, initial, "Completed", "Not recorded")
	assertReceiptStatus(t, initial, "Completion unconfirmed")
	refresh := assertReceiptPageLinks(t, initial, "main", []receiptPageLink{{label: "Refresh receipt", path: path}})

	// The presence of a timestamp alone cannot establish a completed timeline.
	receipt.Status.CompletedAt = &beforeStart
	if err := fixture.store.Client.Update(context.Background(), receipt); err != nil {
		t.Fatal(err)
	}
	contradictory := read(refresh[0].path)
	t.Run("completion precedes start", func(t *testing.T) {
		assertReceiptField(t, contradictory, "Operation ID", id)
		assertReceiptField(t, contradictory, "Reported phase", "Succeeded")
		assertReceiptField(t, contradictory, "Currentness", "Current generation")
		assertReceiptField(t, contradictory, "Started", started.Format(time.RFC3339))
		assertReceiptField(t, contradictory, "Completed", beforeStart.Format(time.RFC3339))
		assertReceiptStatus(t, contradictory, "Completion unconfirmed")
	})
	refresh = assertReceiptPageLinks(t, contradictory, "main", []receiptPageLink{{label: "Refresh receipt", path: path}})

	receipt.Status.CompletedAt = &completed
	if err := fixture.store.Client.Update(context.Background(), receipt); err != nil {
		t.Fatal(err)
	}
	updated := read(refresh[0].path)
	assertReceiptField(t, updated, "Operation ID", id)
	assertReceiptField(t, updated, "Completed", completed.Format(time.RFC3339))
	assertReceiptStatus(t, updated, "Completed successfully")

	navigation := assertReceiptPageLinks(t, updated, "nav", []receiptPageLink{
		{label: "Servers", path: "/"}, {label: "Operations", path: "/operations"},
	})
	currentList := read(navigation[1].path)
	assertReceiptListPhase(t, currentList, id, "Succeeded")
	listRefresh := assertReceiptPageLinks(t, currentList, "main", []receiptPageLink{
		{label: "Refresh operations", path: "/operations"}, wantRows[0],
	})[0]
	serverPage := read(navigation[0].path)
	assertReceiptCanariesAbsent(t, fixture, serverPage, []string{"server-uid", "CLI world"})
	doc, err := html.Parse(strings.NewReader(serverPage))
	if err != nil {
		t.Fatal(err)
	}
	var cells []string
	for node := range doc.Descendants() {
		if node.Type == html.ElementNode && node.Data == "td" {
			var value strings.Builder
			for text := range node.Descendants() {
				if text.Type == html.TextNode {
					value.WriteString(text.Data)
				}
			}
			cells = append(cells, strings.TrimSpace(value.String()))
		}
	}
	if len(cells) != 6 || cells[0] != "factory" || cells[2] != "Stopped" || cells[4] != "Ready: Unknown" {
		t.Error("Servers did not show the factory server's independent stopped state and unknown readiness")
	}

	// A successful observation cannot be carried forward to a new generation.
	receipt.Generation++
	if err := fixture.store.Client.Update(context.Background(), receipt); err != nil {
		t.Fatal(err)
	}
	refresh = assertReceiptPageLinks(t, updated, "main", []receiptPageLink{{label: "Refresh receipt", path: path}})
	stale := read(refresh[0].path)
	assertReceiptField(t, stale, "Reported phase", "Succeeded")
	assertReceiptField(t, stale, "Completed", completed.Format(time.RFC3339))
	assertReceiptField(t, stale, "Currentness", "Stale or unavailable")
	assertReceiptStatus(t, stale, "Completion unconfirmed")
	staleList := read(listRefresh.path)
	assertReceiptListPhase(t, staleList, id, "Succeeded (stale generation)")
	assertReceiptPageLinks(t, staleList, "tbody", wantRows)

	// The same refresh link must show progress once the new generation is observed.
	newStart := metav1.NewTime(completed.Add(time.Second))
	receipt.Status.ObservedGeneration = receipt.Generation
	receipt.Status.Phase = arcade.OperationPhaseRunning
	receipt.Status.StartedAt = &newStart
	receipt.Status.CompletedAt = nil
	if err := fixture.store.Client.Update(context.Background(), receipt); err != nil {
		t.Fatal(err)
	}
	refresh = assertReceiptPageLinks(t, stale, "main", []receiptPageLink{{label: "Refresh receipt", path: path}})
	running := read(refresh[0].path)
	assertReceiptField(t, running, "Operation ID", id)
	assertReceiptField(t, running, "Currentness", "Current generation")
	assertReceiptField(t, running, "Started", newStart.Format(time.RFC3339))
	assertReceiptField(t, running, "Completed", "Not recorded")
	assertReceiptStatus(t, running, "Running")

	want := []string{
		"GET /v1/operations", "GET /v1" + path, "GET /v1" + path, "GET /v1" + path,
		"GET /v1/operations", "GET /v1/servers", "GET /v1" + path, "GET /v1/operations",
		"GET /v1" + path,
	}
	if got := fixture.snapshot()[before:]; !slices.Equal(got, want) || fixture.mutationCount() != 0 {
		t.Fatalf("receipt refresh made %v upstream calls, want %v and no mutations", got, want)
	}
}

func TestUIReceiptDistinguishesFailureFromCancellation(t *testing.T) {
	fixture := newUIFixture(t)
	started := metav1.NewTime(time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC))
	completed := metav1.NewTime(started.Add(time.Second))
	const rawFailure = "fixture-terminal-failure-message"
	const rawGuidance = "fixture-terminal-upstream-guidance"
	failed := &arcade.OperationFailure{
		Code: "target_changed", Message: rawFailure, SuggestedAction: rawGuidance,
	}
	cases := []struct {
		id, uid               string
		phase                 arcade.ArcadeOperationPhase
		failure               *arcade.OperationFailure
		wantFailure, guidance string
	}{
		{
			id: "ao-" + strings.Repeat("a", 52), uid: "fixture-failed-receipt-uid",
			phase: arcade.OperationPhaseFailed, failure: failed,
			wantFailure: "target_changed; not retryable; Inspect this exact receipt and native child before another intent.",
			guidance:    "Review the stable failure code and guidance",
		},
		{
			id: "ao-" + strings.Repeat("b", 52), uid: "fixture-cancelled-receipt-uid",
			phase: arcade.OperationPhaseCancelled, wantFailure: "None",
			guidance: "Cancellation is not a rollback",
		},
	}
	for _, test := range cases {
		receipt := &arcade.ArcadeOperation{
			ObjectMeta: metav1.ObjectMeta{Name: test.id, Namespace: integrationNamespace, UID: types.UID(test.uid), Generation: 1},
			Spec:       arcade.ArcadeOperationSpec{Version: "v1", Action: arcade.OperationServerStop},
			Status: arcade.ArcadeOperationStatus{
				Phase: test.phase, ObservedGeneration: 1, StartedAt: &started, CompletedAt: &completed, Failure: test.failure,
			},
		}
		// Seed terminal observations without running a controller or a workload.
		if err := fixture.store.Client.Create(context.Background(), receipt); err != nil {
			t.Fatal(err)
		}
	}

	origin := strings.TrimSuffix(fixture.start(t, false), "/")
	for _, test := range cases {
		t.Run(string(test.phase), func(t *testing.T) {
			path := "/operations/" + test.id
			before := len(fixture.snapshot())
			status, headers, body := uiRequest(t, http.MethodGet, origin+path, "")
			if status != http.StatusOK {
				t.Fatalf("receipt status = %d, want 200", status)
			}
			assertUIHeaders(t, headers)
			assertReceiptCanariesAbsent(t, fixture, body+fmt.Sprint(headers), []string{
				cases[0].uid, cases[1].uid, rawFailure, rawGuidance,
			})
			assertReceiptField(t, body, "Operation ID", test.id)
			assertReceiptField(t, body, "Reported phase", string(test.phase))
			assertReceiptField(t, body, "Currentness", "Current generation")
			assertReceiptField(t, body, "Completed", completed.Format(time.RFC3339))
			assertReceiptStatus(t, body, string(test.phase))
			assertReceiptField(t, body, "Failure", test.wantFailure)
			if !strings.Contains(body, test.guidance) {
				t.Error("receipt omitted status-specific guidance")
			}
			if reads := fixture.snapshot()[before:]; !slices.Equal(reads, []string{"GET /v1" + path}) {
				t.Errorf("upstream reads = %q, want one GET for the exact receipt", reads)
			}
		})
	}
	if fixture.mutationCount() != 0 {
		t.Error("reading terminal receipts sent an upstream mutation")
	}
}

func TestUIReceiptRefreshRequiresConsistentSuccessEvidence(t *testing.T) {
	fixture := newUIFixture(t)
	const generation = 2
	const privateUID = "fixture-conflicting-receipt-uid"
	const rawMessage = "fixture-conflicting-failure-message"
	const rawGuidance = "fixture-conflicting-failure-guidance"
	id := "ao-" + strings.Repeat("w", 52)
	path := "/operations/" + id
	started := metav1.NewTime(time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC))
	completed := metav1.NewTime(started.Add(time.Second))
	receipt := &arcade.ArcadeOperation{
		ObjectMeta: metav1.ObjectMeta{Name: id, Namespace: integrationNamespace, UID: privateUID, Generation: generation},
		Spec:       arcade.ArcadeOperationSpec{Version: "v1", Action: arcade.OperationServerStop},
		Status: arcade.ArcadeOperationStatus{
			Phase: arcade.OperationPhaseSucceeded, StartedAt: &started, CompletedAt: &completed,
		},
	}
	// These snapshots exercise the browser's reading of inconsistent evidence.
	// The receipt writer ordinarily clears Failure when it records success.
	if err := fixture.store.Client.Create(context.Background(), receipt); err != nil {
		t.Fatal(err)
	}
	origin := strings.TrimSuffix(fixture.start(t, false), "/")
	before := len(fixture.snapshot())
	read := func(t *testing.T, requestPath string) string {
		t.Helper()
		status, headers, body := uiRequest(t, http.MethodGet, origin+requestPath, "")
		if status != http.StatusOK {
			t.Fatalf("GET %s returned %d, want 200", requestPath, status)
		}
		assertUIHeaders(t, headers)
		assertReceiptCanariesAbsent(t, fixture, body+fmt.Sprint(headers), []string{privateUID, rawMessage, rawGuidance})
		return body
	}
	waiting := &arcade.OperationFailure{Code: "api_unavailable", Retryable: true, Message: rawMessage, SuggestedAction: rawGuidance}
	failed := &arcade.OperationFailure{Code: "target_changed", Message: rawMessage, SuggestedAction: rawGuidance}
	cases := []struct {
		name, currentness, status, failureText string
		observed                               int64
		failure                                *arcade.OperationFailure
	}{
		{
			name: "stale success with active failure", observed: generation - 1, failure: waiting,
			currentness: "Stale or unavailable", status: "Completion unconfirmed", failureText: "api_unavailable; retryable;",
		},
		{
			name: "current success with active failure", observed: generation, failure: waiting,
			currentness: "Current generation", status: "Completion unconfirmed", failureText: "api_unavailable; retryable;",
		},
		{
			name: "current success with terminal failure", observed: generation, failure: failed,
			currentness: "Current generation", status: "Completion unconfirmed", failureText: "target_changed; not retryable;",
		},
		{
			name: "current success after failure clears", observed: generation,
			currentness: "Current generation", status: "Completed successfully",
		},
	}
	list := read(t, "/operations")
	next := assertReceiptPageLinks(t, list, "tbody", []receiptPageLink{{label: id, path: path}})[0].path
	wantReads := []string{"GET /v1/operations"}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			receipt.Status.ObservedGeneration, receipt.Status.Failure = tc.observed, tc.failure
			if err := fixture.store.Client.Update(context.Background(), receipt); err != nil {
				t.Fatal(err)
			}
			page := read(t, next)
			assertReceiptField(t, page, "Operation ID", id)
			assertReceiptField(t, page, "Reported phase", "Succeeded")
			assertReceiptField(t, page, "Currentness", tc.currentness)
			assertReceiptField(t, page, "Completed", completed.Format(time.RFC3339))
			assertReceiptStatus(t, page, tc.status)
			if tc.failure == nil {
				assertReceiptField(t, page, "Failure", "None")
			} else if !strings.Contains(page, tc.failureText) {
				t.Error("receipt omitted the stable failure code or retryability")
			}
			next = assertReceiptPageLinks(t, page, "main", []receiptPageLink{{label: "Refresh receipt", path: path}})[0].path
		})
		wantReads = append(wantReads, "GET /v1"+path)
	}
	if got := fixture.snapshot()[before:]; !slices.Equal(got, wantReads) || fixture.mutationCount() != 0 {
		t.Fatalf("receipt refresh made %v upstream calls, want %v and no mutations", got, wantReads)
	}
}

func TestUIReceiptNavigationFollowsRowsAndRefreshesExactReceipt(t *testing.T) {
	fixture := newUIFixture(t)
	olderID := "ao-" + strings.Repeat("a", 52)
	newerID := "ao-" + strings.Repeat("z", 51) + "q"
	olderStart := metav1.NewTime(time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC))
	newerStart := metav1.NewTime(olderStart.Add(time.Minute))
	for _, receipt := range []*arcade.ArcadeOperation{
		{
			ObjectMeta: metav1.ObjectMeta{Name: olderID, Namespace: integrationNamespace, UID: "fixture-older-receipt-uid", Generation: 1},
			Spec:       arcade.ArcadeOperationSpec{Version: "v1", Action: arcade.OperationServerStop},
			Status: arcade.ArcadeOperationStatus{
				Phase: arcade.OperationPhaseFailed, ObservedGeneration: 1, StartedAt: &olderStart, CompletedAt: &newerStart,
				Failure: &arcade.OperationFailure{Code: "verification_failed", Message: integrationRawCanary},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: newerID, Namespace: integrationNamespace, UID: "fixture-newer-receipt-uid", Generation: 1},
			Spec:       arcade.ArcadeOperationSpec{Version: "v1", Action: arcade.OperationServerStart},
			Status:     arcade.ArcadeOperationStatus{Phase: arcade.OperationPhaseRunning, ObservedGeneration: 1, StartedAt: &newerStart},
		},
	} {
		if err := fixture.store.Client.Create(context.Background(), receipt); err != nil {
			t.Fatal(err)
		}
	}

	origin := strings.TrimSuffix(fixture.start(t, false), "/")
	before := len(fixture.snapshot())
	readPage := func(path string) string {
		t.Helper()
		status, headers, body := uiRequest(t, http.MethodGet, origin+path, "")
		if status != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, status)
		}
		assertUIHeaders(t, headers)
		output := body + fmt.Sprint(headers)
		fixture.assertSafe(t, output)
		if strings.Contains(output, "fixture-older-receipt-uid") || strings.Contains(output, "fixture-newer-receipt-uid") {
			t.Error("UI exposed a receipt UID or its upstream ETag")
		}
		return body
	}
	servers := readPage("/")
	navigation := []receiptPageLink{
		{label: "Servers", path: "/"}, {label: "Operations", path: "/operations"},
	}
	operations := readPage(assertReceiptPageLinks(t, servers, "nav", navigation)[1].path)
	wantRows := []receiptPageLink{
		{label: newerID, path: "/operations/" + newerID},
		{label: olderID, path: "/operations/" + olderID},
	}
	rows := assertReceiptPageLinks(t, operations, "tbody", wantRows)
	newer := readPage(rows[0].path)
	assertReceiptField(t, newer, "Operation ID", newerID)
	assertReceiptStatus(t, newer, "Running")
	older := readPage(rows[1].path)
	assertReceiptField(t, older, "Operation ID", olderID)
	assertReceiptStatus(t, older, "Failed")
	assertReceiptField(t, older, "Failure", "verification_failed; not retryable; Inspect this exact receipt and native child before another intent.")

	fixture.publish(t, newerID, arcade.OperationPhaseCancelled, 1)
	refresh := assertReceiptPageLinks(t, newer, "main", []receiptPageLink{{label: "Refresh receipt", path: wantRows[0].path}})
	refreshed := readPage(refresh[0].path)
	assertReceiptField(t, refreshed, "Operation ID", newerID)
	assertReceiptStatus(t, refreshed, "Cancelled")
	returned := readPage(assertReceiptPageLinks(t, refreshed, "nav", navigation)[1].path)
	assertReceiptPageLinks(t, returned, "tbody", wantRows)

	wantRequests := []string{
		"GET /v1/servers", "GET /v1/operations", "GET /v1/operations/" + newerID,
		"GET /v1/operations/" + olderID, "GET /v1/operations/" + newerID, "GET /v1/operations",
	}
	if got := fixture.snapshot()[before:]; !slices.Equal(got, wantRequests) || fixture.mutationCount() != 0 {
		t.Fatalf("navigation made %v upstream requests, want %v and no mutations", got, wantRequests)
	}
}

func TestUIReceiptRefreshShowsActiveDestroyPhases(t *testing.T) {
	fixture := newUIFixture(t)
	id := fixture.destroyParent(t)
	path := "/operations/" + id
	origin := strings.TrimSuffix(fixture.start(t, false), "/")
	before := len(fixture.snapshot())
	read := func(path string) string {
		t.Helper()
		status, headers, body := uiRequest(t, http.MethodGet, origin+path, "")
		if status != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, status)
		}
		assertUIHeaders(t, headers)
		fixture.assertSafe(t, body+fmt.Sprint(headers))
		return body
	}

	list := read("/operations")
	row := assertReceiptPageLinks(t, list, "tbody", []receiptPageLink{{label: id, path: path}})[0]
	detail := read(row.path)
	assertReceiptStatus(t, detail, "Awaiting confirmation")
	for _, phase := range []arcade.ArcadeOperationPhase{arcade.OperationPhaseVerifying, arcade.OperationPhaseDeleting} {
		// Publish the phase the controller would journal without executing it.
		fixture.publish(t, id, phase, 1)
		refresh := assertReceiptPageLinks(t, detail, "main", []receiptPageLink{{label: "Refresh receipt", path: path}})[0]
		detail = read(refresh.path)
		t.Run(string(phase), func(t *testing.T) {
			assertReceiptField(t, detail, "Operation ID", id)
			assertReceiptField(t, detail, "Reported phase", string(phase))
			assertReceiptField(t, detail, "Currentness", "Current generation")
			assertReceiptField(t, detail, "Completed", "Not recorded")
			assertReceiptStatus(t, detail, "Running")
		})
	}

	want := []string{"GET /v1/operations", "GET /v1" + path, "GET /v1" + path, "GET /v1" + path}
	if got := fixture.snapshot()[before:]; !slices.Equal(got, want) || fixture.mutationCount() != 0 {
		t.Fatalf("receipt navigation made %v upstream calls, want %v and no mutations", got, want)
	}
}

func TestUIReceiptRefreshAfterRemovalIsRedacted(t *testing.T) {
	fixture := newUIFixture(t)
	id := fixture.destroyParent(t)
	code, output, stderr := fixture.run(t, "--context", "ui-fixture", "--output", "json", "operation", "status", id)
	var receipt adminv1.Operation
	if code != 0 || stderr != "" || json.Unmarshal([]byte(output), &receipt) != nil || receipt.OperationID != id ||
		receipt.DestroyPreview == nil || receipt.Child == nil || receipt.DestroyPreview.Challenge == "" {
		t.Fatal("fixture did not expose a destroy preview through the authenticated API")
	}
	canaries := []string{
		receipt.UID, receipt.Child.UID, receipt.Child.Name, receipt.PollURL,
		receipt.DestroyPreview.Challenge, receipt.DestroyPreview.BackupRef.UID,
		receipt.DestroyPreview.Target.DataIdentity, fixture.credentialFile, fixture.caFile,
	}
	for _, canary := range canaries {
		if canary == "" {
			t.Fatal("receipt privacy fixture has an empty canary")
		}
	}

	origin := strings.TrimSuffix(fixture.start(t, false), "/")
	before := len(fixture.snapshot())
	read := func(path string, wantStatus int) string {
		t.Helper()
		status, headers, body := uiRequest(t, http.MethodGet, origin+path, "")
		if status != wantStatus {
			t.Fatalf("GET %s = %d, want %d", path, status, wantStatus)
		}
		assertUIHeaders(t, headers)
		output := body + fmt.Sprint(headers)
		fixture.assertSafe(t, output)
		for i, canary := range canaries {
			if strings.Contains(output, canary) {
				t.Errorf("receipt privacy canary %d appeared in the local response", i)
			}
		}
		return body
	}

	list := read("/operations", http.StatusOK)
	path := "/operations/" + id
	rows := assertReceiptPageLinks(t, list, "tbody", []receiptPageLink{{label: id, path: path}})
	detail := read(rows[0].path, http.StatusOK)
	assertReceiptStatus(t, detail, "Awaiting confirmation")
	refresh := assertReceiptPageLinks(t, detail, "main", []receiptPageLink{{label: "Refresh receipt", path: path}})

	// Change the fixture store between reads without sending a mutation through the UI.
	if err := fixture.store.Client.Delete(context.Background(), &arcade.ArcadeOperation{
		ObjectMeta: metav1.ObjectMeta{Name: id, Namespace: integrationNamespace},
	}); err != nil {
		t.Fatal(err)
	}
	missing := read(refresh[0].path, http.StatusNotFound)
	assertReceiptErrorRecovery(t, missing, "not_found")
	returnLinks := assertReceiptPageLinks(t, missing, "nav", []receiptPageLink{
		{label: "Servers", path: "/"}, {label: "Operations", path: "/operations"},
	})
	assertEmptyList := func(page string) {
		t.Helper()
		assertReceiptPageLinks(t, page, "tbody", nil)
		if !strings.Contains(page, "No operations yet.") || strings.Contains(page, id) {
			t.Error("operations page did not show the empty list after receipt removal")
		}
	}
	empty := read(returnLinks[1].path, http.StatusOK)
	assertEmptyList(empty)
	listRefresh := assertReceiptPageLinks(t, empty, "main", []receiptPageLink{{label: "Refresh operations", path: "/operations"}})
	assertEmptyList(read(listRefresh[0].path, http.StatusOK))

	want := []string{"GET /v1/operations", "GET /v1" + path, "GET /v1" + path, "GET /v1/operations", "GET /v1/operations"}
	if got := fixture.snapshot()[before:]; !slices.Equal(got, want) || fixture.mutationCount() != 0 {
		t.Fatalf("receipt navigation made %v upstream calls, want %v and no mutations", got, want)
	}
}

type receiptPageLink struct {
	label string
	path  string
}

func assertReceiptPageLinks(t *testing.T, body, container string, want []receiptPageLink) []receiptPageLink {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var links []receiptPageLink
	for section := range doc.Descendants() {
		if section.Type != html.ElementNode || section.Data != container {
			continue
		}
		for node := range section.Descendants() {
			if node.Type != html.ElementNode || node.Data != "a" {
				continue
			}
			var link receiptPageLink
			for _, attr := range node.Attr {
				if attr.Key == "href" {
					link.path = attr.Val
				}
				if attr.Key == "tabindex" && attr.Val == "-1" {
					t.Error("navigation link is excluded from keyboard tab order")
				}
			}
			var label strings.Builder
			for text := range node.Descendants() {
				if text.Type == html.TextNode {
					label.WriteString(text.Data)
				}
			}
			link.label = strings.TrimSpace(label.String())
			links = append(links, link)
		}
	}
	if !slices.Equal(links, want) {
		t.Fatalf("links in <%s> = %v, want %v", container, links, want)
	}
	return links
}
