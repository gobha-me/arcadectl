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
