// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	arcade "github.com/gobha-me/arcadectl/api/v1alpha1"
	"golang.org/x/net/html"
)

func TestUIReceiptCommandUsesRealSavedContextAndAPI(t *testing.T) {
	fixture := newUIFixture(t)
	fixture.store.outcomes("", 0)
	code, output, stderr := fixture.run(t, "--context", "ui-fixture", "--output", "json", "--no-wait", "server", "stop", "factory")
	if code != 0 || stderr != "" {
		t.Fatal("receipt setup failed")
	}
	id := integrationField(t, output, "operationID")
	url := fixture.start(t, false)
	before := len(fixture.snapshot())
	mutations := fixture.mutationCount()
	status, headers, body := uiRequest(t, http.MethodGet, url+"operations", "")
	if status != http.StatusOK || !strings.Contains(body, id) {
		t.Fatal("operation list unavailable through real context/API")
	}
	assertUIHeaders(t, headers)
	fixture.assertSafe(t, body+fmt.Sprint(headers))

	wantRequests := []string{"GET /v1/operations"}
	for _, state := range []struct {
		name       string
		phase      arcade.ArcadeOperationPhase
		observed   int64
		wantStatus string
	}{
		{"newly admitted", "", 0, "Queued"},
		{"stale success", arcade.OperationPhaseSucceeded, 0, "Completion unconfirmed"},
		{"current success", arcade.OperationPhaseSucceeded, 1, "Completed successfully"},
	} {
		if state.phase != "" {
			fixture.publish(t, id, state.phase, state.observed)
		}
		t.Run(state.name, func(t *testing.T) {
			status, headers, body := uiRequest(t, http.MethodGet, url+"operations/"+id, "")
			if status != http.StatusOK || !strings.Contains(body, id) {
				t.Fatalf("receipt unavailable through real context/API, status %d", status)
			}
			assertUIHeaders(t, headers)
			fixture.assertSafe(t, body+fmt.Sprint(headers))
			assertReceiptStatus(t, body, state.wantStatus)
		})
		wantRequests = append(wantRequests, "GET /v1/operations/"+id)
	}
	if !slices.Equal(fixture.snapshot()[before:], wantRequests) || fixture.mutationCount() != mutations {
		t.Fatal("receipt navigation changed upstream read boundary")
	}
}

func assertReceiptStatus(t *testing.T, body, want string) {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var statuses []string
	for node := range doc.Descendants() {
		if node.Type != html.ElementNode || node.Data != "dt" || node.FirstChild == nil || node.FirstChild.Data != "Status" {
			continue
		}
		value := node.NextSibling
		for value != nil && value.Type != html.ElementNode {
			value = value.NextSibling
		}
		if value != nil && value.Data == "dd" && value.FirstChild != nil {
			statuses = append(statuses, strings.TrimSpace(value.FirstChild.Data))
		}
	}
	if !slices.Equal(statuses, []string{want}) {
		t.Errorf("receipt status fields = %q, want exactly one %q", statuses, want)
	}
}
