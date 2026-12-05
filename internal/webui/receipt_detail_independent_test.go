// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"strings"
	"testing"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
)

func TestOperationDetailDistinguishesNewAdmissionFromStaleObservation(t *testing.T) {
	tests := []struct {
		name, phase, completed, status string
		generation, observed           int64
	}{
		{"newly accepted", "Accepted", "", "Queued", 1, 0},
		{"accepted with stale observation", "Accepted", "", "Completion unconfirmed", 2, 1},
		{"success with no observation", "Succeeded", "2026-11-23T12:00:01Z", "Completion unconfirmed", 1, 0},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, doc := renderDetailPage(t, adminv1.Operation{
				OperationID: receiptIDForTest("a"), Action: "server.start", Phase: test.phase,
				Generation: test.generation, ObservedGeneration: test.observed, CompletedAt: test.completed,
			})
			fields := detailValues(t, doc)
			if got := fields["Status"]; got != test.status {
				t.Errorf("status = %q, want %q", got, test.status)
			}
			if got := fields["Currentness"]; got != "Stale or unavailable" {
				t.Errorf("currentness = %q, want Stale or unavailable", got)
			}
		})
	}
}

func TestOperationDetailCompletionTimeAloneDoesNotProveCompletion(t *testing.T) {
	const completed = "2026-11-23T12:00:01Z"
	tests := []struct {
		name, phase, completion, currentness, status string
		observed                                     int64
	}{
		{"running with timestamp", "Running", completed, "Current generation", "Running", 2},
		{"verifying", "Verifying", "", "Current generation", "Running", 2},
		{"verifying with timestamp", "Verifying", completed, "Current generation", "Running", 2},
		{"deleting", "Deleting", "", "Current generation", "Running", 2},
		{"deleting with timestamp", "Deleting", completed, "Current generation", "Running", 2},
		{"stale verifying", "Verifying", "", "Stale or unavailable", "Completion unconfirmed", 1},
		{"stale deleting", "Deleting", "", "Stale or unavailable", "Completion unconfirmed", 1},
		{"stale failure", "Failed", completed, "Stale or unavailable", "Completion unconfirmed", 1},
		{"stale cancellation", "Cancelled", completed, "Stale or unavailable", "Completion unconfirmed", 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, doc := renderDetailPage(t, adminv1.Operation{
				OperationID: receiptIDForTest("7"), Phase: test.phase,
				Generation: 2, ObservedGeneration: test.observed,
				StartedAt: "2026-11-23T12:00:00Z", CompletedAt: test.completion,
			})
			fields := detailValues(t, doc)
			if fields["Reported phase"] != test.phase || fields["Currentness"] != test.currentness || fields["Status"] != test.status {
				t.Errorf("reported phase/currentness/status = %q / %q / %q, want %q / %q / %q",
					fields["Reported phase"], fields["Currentness"], fields["Status"], test.phase, test.currentness, test.status)
			}
		})
	}
}

func TestOperationDetailTerminalStatusRequiresRecordedCompletion(t *testing.T) {
	// The zero time survives an RFC3339 round trip but records no completion.
	var unrecorded time.Time
	const started = "2026-11-23T12:00:00Z"
	const beforeStart = "2026-11-23T11:59:59.999999999Z"
	for _, terminal := range []struct{ phase, status string }{
		{phase: "Succeeded", status: "Completed successfully"},
		{phase: "Failed", status: "Failed"},
		{phase: "Cancelled", status: "Cancelled"},
	} {
		t.Run(terminal.phase+"/zero time", func(t *testing.T) {
			_, doc := renderDetailPage(t, adminv1.Operation{
				OperationID: receiptIDForTest("z"), Phase: terminal.phase,
				Generation: 1, ObservedGeneration: 1,
				StartedAt: started, CompletedAt: unrecorded.Format(time.RFC3339Nano),
			})
			if got := detailValues(t, doc)["Status"]; got != "Completion unconfirmed" {
				t.Errorf("status with zero completion time = %q, want Completion unconfirmed", got)
			}
		})
		t.Run(terminal.phase+"/zero time without a start", func(t *testing.T) {
			_, doc := renderDetailPage(t, adminv1.Operation{
				OperationID: receiptIDForTest("z"), Phase: terminal.phase,
				Generation: 1, ObservedGeneration: 1,
				CompletedAt: unrecorded.Format(time.RFC3339Nano),
			})
			fields := detailValues(t, doc)
			if got := fields["Started"]; got != "Not recorded" {
				t.Errorf("start = %q, want Not recorded", got)
			}
			if got := fields["Status"]; got != "Completion unconfirmed" {
				t.Errorf("status with zero completion and no recorded start = %q, want Completion unconfirmed", got)
			}
		})
		t.Run(terminal.phase+"/same second", func(t *testing.T) {
			_, doc := renderDetailPage(t, adminv1.Operation{
				OperationID: receiptIDForTest("z"), Phase: terminal.phase,
				Generation: 1, ObservedGeneration: 1,
				StartedAt: started, CompletedAt: started,
			})
			if got := detailValues(t, doc)["Status"]; got != terminal.status {
				t.Errorf("status with completion in the start second = %q, want %q", got, terminal.status)
			}
		})
		t.Run(terminal.phase+"/one nanosecond before start", func(t *testing.T) {
			_, doc := renderDetailPage(t, adminv1.Operation{
				OperationID: receiptIDForTest("z"), Phase: terminal.phase,
				Generation: 1, ObservedGeneration: 1,
				StartedAt: started, CompletedAt: beforeStart,
			})
			if got := detailValues(t, doc)["Status"]; got != "Completion unconfirmed" {
				t.Errorf("status when completion precedes start = %q, want Completion unconfirmed", got)
			}
		})
	}
}

func TestOperationDetailAwaitingConfirmationOffersOnlyManualReads(t *testing.T) {
	id := receiptIDForTest("2")
	page, doc := renderDetailPage(t, adminv1.Operation{
		OperationID: id, UID: "receipt-private-uid", Action: "world.destroy.preview",
		Phase: "AwaitingConfirmation", Generation: 1, ObservedGeneration: 1,
		PollURL: "https://example.invalid/receipt-private-poll",
		DestroyPreview: &adminv1.DestroyPreview{
			Challenge:       "receipt-private-challenge",
			ExpiresAt:       "2026-11-23T12:00:02Z",
			RestoreGuidance: "receipt-private-restore-guidance",
			BackupRef:       adminv1.ExactReference{Name: "receipt-private-backup", UID: "receipt-private-backup-uid"},
			Target: adminv1.DestroyTarget{
				Namespace:      "receipt-private-namespace",
				OriginalServer: adminv1.ExactReference{Name: "receipt-private-server", UID: "receipt-private-server-uid"},
				DataIdentity:   "receipt-private-data",
				Claims: []adminv1.RetainedClaim{{
					Path: "receipt-private-path", ClaimRef: adminv1.ExactReference{Name: "receipt-private-claim", UID: "receipt-private-claim-uid"},
				}},
			},
		},
	})
	if strings.Contains(page, "receipt-private-") || strings.Contains(page, "2026-11-23T12:00:02Z") {
		t.Error("receipt exposed a field outside the detail allowlist")
	}
	if got := detailValues(t, doc)["Status"]; got != "Awaiting confirmation" {
		t.Errorf("preview status = %q, want Awaiting confirmation", got)
	}
	if !strings.Contains(nodeText(doc), "cannot confirm or cancel") {
		t.Error("preview does not explain the read-only boundary")
	}
	assertLocalNavigation(t, doc, "Refresh receipt", "/operations/"+id)
	for _, meta := range elements(doc, "meta") {
		if strings.EqualFold(strings.TrimSpace(attribute(meta, "http-equiv")), "refresh") {
			t.Error("receipt automatically refreshes through a meta directive")
		}
	}
	for _, tag := range []string{"button", "input"} {
		if len(elements(doc, tag)) > 0 {
			t.Errorf("read-only preview has an unexpected <%s> control", tag)
		}
	}
}
