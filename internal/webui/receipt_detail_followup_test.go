// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"testing"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
)

func TestOperationDetailRequiresWellFormedCompletionTimestamp(t *testing.T) {
	tests := []struct {
		name, completion, status string
	}{
		{"two-digit hour", "2026-11-23T07:00:01Z", "Completed successfully"},
		{"single-digit hour", "2026-11-23T7:00:01Z", "Completion unconfirmed"},
		{"decimal point", "2026-11-23T07:00:01.5Z", "Completed successfully"},
		{"decimal comma", "2026-11-23T07:00:01,5Z", "Completion unconfirmed"},
		{"nanosecond precision", "2026-11-23T07:00:01.123456789Z", "Completed successfully"},
		{"subnanosecond precision", "2026-11-23T07:00:01.1234567891Z", "Completion unconfirmed"},
		{"numeric offset", "2026-11-23T07:00:01+05:30", "Completed successfully"},
		{"offset hour out of range", "2026-11-23T07:00:01+24:00", "Completion unconfirmed"},
		{"offset minute out of range", "2026-11-23T07:00:01+00:60", "Completion unconfirmed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, doc := renderDetailPage(t, adminv1.Operation{
				OperationID: receiptIDForTest("d"),
				Action:      "server.start", Phase: "Succeeded", Generation: 2, ObservedGeneration: 2,
				CompletedAt: tt.completion,
			})
			fields := detailValues(t, doc)
			if got := fields["Completed"]; got != tt.completion {
				t.Errorf("reported completion time = %q, want %q", got, tt.completion)
			}
			if got := fields["Status"]; got != tt.status {
				t.Errorf("status = %q, want %q", got, tt.status)
			}
		})
	}
}

func TestOperationDetailComparesCompletionAndStartAsInstants(t *testing.T) {
	const started = "2026-11-23T07:00:00-05:00"
	tests := []struct {
		name, start, completion, status string
	}{
		{"same instant across offsets", started, "2026-11-23T12:00:00Z", "Completed successfully"},
		{"one nanosecond after start", started, "2026-11-23T12:00:00.000000001Z", "Completed successfully"},
		{"one nanosecond before start", started, "2026-11-23T11:59:59.999999999Z", "Completion unconfirmed"},
		{"invalid recorded start", "2026-11-31T07:00:00-05:00", "2026-12-01T12:00:00Z", "Completion unconfirmed"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, doc := renderDetailPage(t, adminv1.Operation{
				OperationID: receiptIDForTest("d"), Action: "server.start", Phase: "Succeeded",
				Generation: 1, ObservedGeneration: 1, StartedAt: test.start, CompletedAt: test.completion,
			})
			fields := detailValues(t, doc)
			if got := fields["Status"]; got != test.status {
				t.Errorf("receipt status = %q, want %q", got, test.status)
			}
			if fields["Started"] != test.start || fields["Completed"] != test.completion {
				t.Errorf("displayed start/completion = %q / %q, want %q / %q",
					fields["Started"], fields["Completed"], test.start, test.completion)
			}
		})
	}
}
