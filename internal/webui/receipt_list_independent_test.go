// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"slices"
	"strings"
	"testing"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
)

func TestOperationListSortsMalformedStartTimesWithUndatedReceipts(t *testing.T) {
	undated := adminv1.Operation{OperationID: receiptIDForTest("a")}
	comma := adminv1.Operation{OperationID: receiptIDForTest("b"), StartedAt: "2026-11-23T13:00:00,5Z"}
	singleDigitHour := adminv1.Operation{OperationID: receiptIDForTest("c"), StartedAt: "2026-11-24T7:00:00Z"}
	invalidOffset := adminv1.Operation{OperationID: receiptIDForTest("d"), StartedAt: "2026-11-24T12:00:00+00:60"}
	older := adminv1.Operation{OperationID: receiptIDForTest("e"), StartedAt: "2026-11-23T12:00:00Z"}
	newer := adminv1.Operation{OperationID: receiptIDForTest("f"), StartedAt: "2026-11-23T07:00:00.000000001-05:00"}
	_, doc := renderOperationsPage(t, adminv1.OperationList{Items: []adminv1.Operation{
		invalidOffset, singleDigitHour, older, undated, newer, comma,
	}})

	var got [][2]string
	for _, row := range operationCells(t, doc) {
		if len(row) != 6 {
			t.Fatalf("operation row has %d cells, want 6", len(row))
		}
		got = append(got, [2]string{row[0], row[3]})
	}
	want := [][2]string{
		{newer.OperationID, newer.StartedAt},
		{older.OperationID, older.StartedAt},
		{undated.OperationID, "Not recorded"},
		{comma.OperationID, comma.StartedAt},
		{singleDigitHour.OperationID, singleDigitHour.StartedAt},
		{invalidOffset.OperationID, invalidOffset.StartedAt},
	}
	if !slices.Equal(got, want) {
		t.Errorf("operation IDs and displayed start times in row order:\n got %q\nwant %q", got, want)
	}
}

func TestOperationReceiptViewsAgreeOnStartTimePrecision(t *testing.T) {
	const completed = "2026-11-23T12:00:02Z"
	receipt := func(id, start string, observed int64) adminv1.Operation {
		return adminv1.Operation{
			OperationID: receiptIDForTest(id), Action: "server.start", Phase: "Succeeded",
			Generation: 2, ObservedGeneration: observed, StartedAt: start, CompletedAt: completed,
		}
	}
	stale := receipt("a", "2026-11-23T12:00:01.123456788Z", 1)
	current := receipt("b", "2026-11-23T12:00:01.123456789Z", 2)
	// Truncating the tenth digit would make this look like the newest start.
	overprecision := receipt("c", "2026-11-23T12:00:01.1234567901Z", 2)
	_, list := renderOperationsPage(t, adminv1.OperationList{
		Items: []adminv1.Operation{overprecision, stale, current},
	})

	bodies := elements(list, "tbody")
	if len(bodies) != 1 {
		t.Fatalf("table bodies = %d, want 1", len(bodies))
	}
	rows := elements(bodies[0], "tr")
	want := []struct {
		receipt                 adminv1.Operation
		listPhase, detailStatus string
	}{
		{current, "Succeeded", "Completed successfully"},
		{stale, "Succeeded (stale generation)", "Completion unconfirmed"},
		{overprecision, "Succeeded", "Completion unconfirmed"},
	}
	if len(rows) != len(want) {
		t.Fatalf("receipt rows = %d, want %d", len(rows), len(want))
	}
	var gotRows, wantRows [][3]string
	for i, row := range rows {
		cells := elements(row, "td")
		if len(cells) != 6 {
			t.Fatalf("row %d cells = %d, want 6", i, len(cells))
		}
		id := nodeText(cells[0])
		links := elements(cells[0], "a")
		if len(links) != 1 || nodeText(links[0]) != id || attribute(links[0], "href") != "/operations/"+id {
			t.Errorf("row %d must link to its own receipt %s", i, id)
		}
		gotRows = append(gotRows, [3]string{id, nodeText(cells[2]), nodeText(cells[3])})
	}

	for _, expected := range want {
		id := expected.receipt.OperationID
		wantRows = append(wantRows, [3]string{id, expected.listPhase, expected.receipt.StartedAt})
		_, detail := renderDetailPage(t, expected.receipt)
		assertReadableReceiptFields(t, detail, map[string]string{
			"Operation ID": id,
			"Started":      expected.receipt.StartedAt,
			"Status":       expected.detailStatus,
		})
	}
	if !slices.Equal(gotRows, wantRows) {
		t.Errorf("receipt IDs, phases and start times in row order:\n got %q\nwant %q", gotRows, wantRows)
	}
}

func TestOperationListMarksStaleReportedSuccess(t *testing.T) {
	staleID := receiptIDForTest("2")
	currentID := receiptIDForTest("7")
	const completed = "2026-11-23T12:00:01Z"
	_, doc := renderOperationsPage(t, adminv1.OperationList{Items: []adminv1.Operation{
		{OperationID: currentID, Phase: "Succeeded", Generation: 2, ObservedGeneration: 2, CompletedAt: completed},
		{OperationID: staleID, Phase: "Succeeded", Generation: 2, ObservedGeneration: 1, CompletedAt: completed},
	}})
	rows := operationCells(t, doc)
	if len(rows) != 2 {
		t.Fatalf("receipt rows = %d, want 2", len(rows))
	}
	for i, want := range []struct{ id, phase string }{
		{staleID, "Succeeded (stale generation)"},
		{currentID, "Succeeded"},
	} {
		if len(rows[i]) < 3 {
			t.Fatalf("row %d has %d cells, want at least 3", i, len(rows[i]))
		}
		if id, phase := rows[i][0], rows[i][2]; id != want.id || phase != want.phase {
			t.Errorf("row %d shows %q in phase %q, want %q in phase %q", i, id, phase, want.id, want.phase)
		}
	}
}

func TestOperationListDistinguishesStaleFailureAndCancellation(t *testing.T) {
	const completed = "2026-11-23T12:00:01Z"
	staleID := receiptIDForTest("a")
	currentID := receiptIDForTest("q")
	for _, phase := range []string{"Failed", "Cancelled"} {
		t.Run(phase, func(t *testing.T) {
			_, doc := renderOperationsPage(t, adminv1.OperationList{Items: []adminv1.Operation{
				{OperationID: currentID, Phase: phase, Generation: 2, ObservedGeneration: 2, CompletedAt: completed},
				{OperationID: staleID, Phase: phase, Generation: 2, ObservedGeneration: 1, CompletedAt: completed},
			}})
			bodies := elements(doc, "tbody")
			if len(bodies) != 1 {
				t.Fatalf("table bodies = %d, want 1", len(bodies))
			}
			rows := elements(bodies[0], "tr")
			want := []struct{ id, phase string }{
				{id: staleID, phase: phase + " (stale generation)"},
				{id: currentID, phase: phase},
			}
			if len(rows) != len(want) {
				t.Fatalf("receipt rows = %d, want %d", len(rows), len(want))
			}
			for i, row := range rows {
				expected := want[i]
				cells := elements(row, "td")
				if len(cells) < 3 {
					t.Fatalf("row %d has %d cells, want at least 3", i, len(cells))
				}
				if got := nodeText(cells[2]); got != expected.phase {
					t.Errorf("row %d phase = %q, want %q", i, got, expected.phase)
				}
				links := elements(cells[0], "a")
				if len(links) != 1 || nodeText(links[0]) != expected.id || attribute(links[0], "href") != "/operations/"+expected.id {
					t.Errorf("row %d ID cell must link to the exact receipt %s", i, expected.id)
				}
			}
		})
	}
}

func TestOperationListReceiptLinkBelongsToDisplayedOperation(t *testing.T) {
	older := "ao-" + strings.Repeat("2", 51) + "a"
	newer := "ao-" + strings.Repeat("7", 51) + "q"
	tied := receiptIDForTest("a")
	latest := receiptIDForTest("z")
	invalid := older + "?view=status"
	const pollCanary = "fixture-private-poll-route"
	list := adminv1.OperationList{Items: []adminv1.Operation{
		{OperationID: older, Action: "server.start", Phase: "Running", StartedAt: "2026-11-23T11:00:00Z",
			PollURL: "/v1/operations/" + newer},
		{OperationID: tied, Action: "world.backup", Phase: "Running", StartedAt: "2026-11-23T12:00:00Z"},
		{OperationID: newer, Action: "server.stop", Phase: "Failed", StartedAt: "2026-11-23T07:00:00-05:00",
			PollURL: "https://example.invalid/" + pollCanary},
		{OperationID: latest, Action: "server.start", Phase: "Planning", StartedAt: "2026-11-23T06:30:00.000000001-05:30"},
		{OperationID: invalid, Action: "server.restart", Phase: "Pending", StartedAt: "2026-11-23T13:00:00Z",
			PollURL: "/v1/operations/" + older},
	}}
	page, doc := renderOperationsPage(t, list)
	if strings.Contains(page, pollCanary) {
		t.Error("API polling URL appeared in the operations page")
	}
	bodies := elements(doc, "tbody")
	if len(bodies) != 1 {
		t.Fatalf("table bodies = %d, want one", len(bodies))
	}
	rows := elements(bodies[0], "tr")
	want := []struct {
		id, action, phase, href string
	}{
		{invalid, "server.restart", "Pending", ""},
		{latest, "server.start", "Planning", "/operations/" + latest},
		{newer, "server.stop", "Failed", "/operations/" + newer},
		{tied, "world.backup", "Running", "/operations/" + tied},
		{older, "server.start", "Running", "/operations/" + older},
	}
	if len(rows) != len(want) {
		t.Fatalf("receipt rows = %d, want %d", len(rows), len(want))
	}
	for i, row := range rows {
		expected := want[i]
		cells := elements(row, "td")
		if len(cells) < 3 {
			t.Fatalf("row %d has only %d cells", i, len(cells))
		}
		if id, action, phase := nodeText(cells[0]), nodeText(cells[1]), nodeText(cells[2]); id != expected.id || action != expected.action || phase != expected.phase {
			t.Errorf("row %d shows %q / %q / %q, want %q / %q / %q", i, id, action, phase, expected.id, expected.action, expected.phase)
		}
		links := elements(row, "a")
		if expected.href == "" {
			if len(links) != 0 {
				t.Errorf("invalid receipt row has %d links, want none", len(links))
			}
			continue
		}
		if len(links) != 1 || len(elements(cells[0], "a")) != 1 {
			t.Errorf("row %d must link from its operation ID cell", i)
			continue
		}
		if href, label := attribute(links[0], "href"), nodeText(links[0]); href != expected.href || label != expected.id {
			t.Errorf("row %d link = %q to %q, want %q to %q", i, label, href, expected.id, expected.href)
		}
	}
}
