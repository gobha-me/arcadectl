// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"strings"
	"testing"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
)

func TestOperationDetailGuidanceReflectsCompletionEvidence(t *testing.T) {
	const completed = "2026-11-23T12:00:01.123456789Z"
	tests := []struct {
		name, phase, completion, status, guidance string
		observed                                  int64
		failure                                   *adminv1.Failure
	}{
		{
			name: "successful receipt with nanosecond evidence", phase: "Succeeded", observed: 2,
			completion: completed, status: "Completed successfully",
			guidance: "check server status for current runtime state",
		},
		{
			name: "reported success still carries an active failure", phase: "Succeeded", observed: 2,
			completion: completed, status: "Completion unconfirmed",
			guidance: "refresh this receipt",
			failure: &adminv1.Failure{
				Code: "api_unavailable", Retryable: true,
				SuggestedAction: "The admitted intent remains active. Do not submit a replacement key.",
			},
		},
		{
			// The receipt writer clears failure evidence on success. A terminal
			// failure code conflicts with success even when no retry is advised.
			name: "reported success still carries a terminal failure", phase: "Succeeded", observed: 2,
			completion: completed, status: "Completion unconfirmed",
			guidance: "refresh this receipt",
			failure:  &adminv1.Failure{Code: "verification_failed", SuggestedAction: "Preserve the original world."},
		},
		{
			name: "same receipt before the generation is observed", phase: "Succeeded", observed: 1,
			completion: completed, status: "Completion unconfirmed",
			guidance: "refresh this receipt for current-generation evidence",
		},
		{
			name: "completion timestamp without a time zone", phase: "Succeeded", observed: 2,
			completion: "2026-11-23T12:00:01.123456789", status: "Completion unconfirmed",
			guidance: "completion time is missing or invalid; refresh this receipt",
		},
		{
			name: "failure directs the operator to the failure evidence", phase: "Failed", observed: 2,
			completion: completed, status: "Failed",
			guidance: "review the stable failure code and guidance",
			failure:  &adminv1.Failure{Code: "target_changed", SuggestedAction: "Inspect the exact server."},
		},
		{
			name: "cancellation does not imply recovery", phase: "Cancelled", observed: 2,
			completion: completed, status: "Cancelled",
			guidance: "cancellation is not a rollback",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, doc := renderDetailPage(t, adminv1.Operation{
				OperationID: receiptIDForTest("j"), Action: "server.start", Phase: tt.phase,
				Generation: 2, ObservedGeneration: tt.observed,
				StartedAt: "2026-11-23T12:00:00Z", CompletedAt: tt.completion, Failure: tt.failure,
			})
			mains := elements(doc, "main")
			if len(mains) != 1 {
				t.Fatalf("main landmarks = %d, want 1", len(mains))
			}
			fields := detailValues(t, mains[0])
			if got := fields["Status"]; got != tt.status {
				t.Errorf("status = %q, want %q", got, tt.status)
			}
			if got := fields["Completed"]; got != tt.completion {
				t.Errorf("reported completion time = %q, want %q", got, tt.completion)
			}
			if !strings.Contains(strings.ToLower(nodeText(mains[0])), tt.guidance) {
				t.Errorf("main landmark is missing guidance %q", tt.guidance)
			}
		})
	}
}

func TestOperationDetailCancellationRequiresConsistentEvidence(t *testing.T) {
	// The receipt writer clears failure evidence when recording cancellation.
	// A retryable failure still describes active work, even alongside a completion time.
	const started = "2026-11-23T12:00:00Z"
	const completed = "2026-11-23T12:00:01Z"
	id := receiptIDForTest("m")
	for _, test := range []struct {
		name, currentness, status string
		observed                  int64
		failure                   *adminv1.Failure
	}{
		{
			name: "current cancellation", observed: 2,
			currentness: "Current generation", status: "Cancelled",
		},
		{
			name: "cancellation from a previous generation", observed: 1,
			currentness: "Stale or unavailable", status: "Completion unconfirmed",
		},
		{
			name: "cancellation with active work", observed: 2,
			currentness: "Current generation", status: "Completion unconfirmed",
			failure: &adminv1.Failure{
				Code: "api_unavailable", Retryable: true,
				SuggestedAction: "The admitted intent remains active. Do not submit a replacement key.",
			},
		},
		{
			name: "cancellation with a terminal failure", observed: 2,
			currentness: "Current generation", status: "Completion unconfirmed",
			failure: &adminv1.Failure{
				Code: "verification_failed", SuggestedAction: "Preserve the original world.",
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, doc := renderDetailPage(t, adminv1.Operation{
				OperationID: id, Action: "world.destroy.preview", Phase: "Cancelled",
				Generation: 2, ObservedGeneration: test.observed,
				StartedAt: started, CompletedAt: completed, Failure: test.failure,
			})
			assertReadableReceiptFields(t, doc, map[string]string{
				"Reported phase": "Cancelled",
				"Currentness":    test.currentness,
				"Status":         test.status,
			})
			assertLocalNavigation(t, doc, "Refresh receipt", "/operations/"+id)
		})
	}
}
