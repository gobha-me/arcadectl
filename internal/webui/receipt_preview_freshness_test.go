// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"strings"
	"testing"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
)

func TestStaleDestroyPreviewReportsUnconfirmedStatus(t *testing.T) {
	id := receiptIDForTest("a")
	path := "/operations/" + id
	const privatePreview = "stale-preview-private-fixture"
	const reportedPhase = "AwaitingConfirmation"
	receipt := adminv1.Operation{
		OperationID: id, Action: "world.destroy.preview", Phase: reportedPhase,
		Generation: 2, ObservedGeneration: 1,
		DestroyPreview: &adminv1.DestroyPreview{
			Challenge: privatePreview, RestoreGuidance: privatePreview,
		},
	}
	listPage, list := renderOperationsPage(t, adminv1.OperationList{Items: []adminv1.Operation{receipt}})
	rows := operationCells(t, list)
	if len(rows) != 1 || len(rows[0]) < 3 {
		t.Fatalf("operations has unexpected receipt rows %v", rows)
	}
	if got := rows[0][2]; got != reportedPhase+" (stale generation)" {
		t.Errorf("list phase = %q, want the reported phase marked stale", got)
	}
	bodies := elements(list, "tbody")
	if len(bodies) != 1 {
		t.Fatalf("operations table bodies = %d, want 1", len(bodies))
	}
	links := elements(bodies[0], "a")
	if len(links) != 1 || nodeText(links[0]) != id || attribute(links[0], "href") != path {
		t.Fatalf("stale preview must link to its own receipt %s", path)
	}

	detailPage, detail := renderDetailPage(t, receipt)
	assertReadableReceiptFields(t, detail, map[string]string{
		"Reported phase": reportedPhase,
		"Currentness":    "Stale or unavailable",
		"Status":         "Completion unconfirmed",
	})
	if !strings.Contains(nodeText(detail), "Refresh this receipt for current-generation evidence") {
		t.Error("stale preview lacks guidance to refresh for current evidence")
	}
	assertLocalNavigation(t, detail, "Refresh receipt", path)
	if strings.Contains(listPage, privatePreview) || strings.Contains(detailPage, privatePreview) {
		t.Error("a page exposed a private field from the stale preview")
	}
}
