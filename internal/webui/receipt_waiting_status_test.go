// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"strings"
	"testing"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"golang.org/x/net/html"
)

func TestActiveReceiptKeepsRetryableGuidanceAndStatusReadable(t *testing.T) {
	const guidance = "Continue polling this exact receipt; do not submit a replacement key."
	const privateMessage = "private-waiting-diagnostic-fixture"
	for _, tc := range []struct{ phase, action string }{
		{phase: "Running", action: "server.restart"},
		{phase: "Verifying", action: "world.backup"},
	} {
		t.Run(tc.phase, func(t *testing.T) {
			page, doc := renderDetailPage(t, adminv1.Operation{
				OperationID: receiptIDForTest("f"), Action: tc.action, Phase: tc.phase,
				Generation: 2, ObservedGeneration: 2, StartedAt: "2026-11-23T12:00:00Z",
				Failure: &adminv1.Failure{
					Code: "api_unavailable", Retryable: true, SuggestedAction: guidance, Message: privateMessage,
				},
			})
			if strings.Contains(page, privateMessage) {
				t.Fatal("active receipt exposes its raw retry diagnostic")
			}
			assertReadableReceiptFields(t, doc, map[string]string{
				"Reported phase": tc.phase,
				"Currentness":    "Current generation",
				"Status":         "Running",
				"Completed":      "Not recorded",
				"Failure":        "api_unavailable; retryable; " + guidance,
			})
		})
	}
}

func assertReadableReceiptFields(t *testing.T, doc *html.Node, want map[string]string) {
	t.Helper()
	mains := elements(doc, "main")
	if len(mains) != 1 {
		t.Fatalf("main landmarks = %d, want 1", len(mains))
	}
	main := mains[0]
	got := detailValues(t, main)
	for field, value := range want {
		if got[field] != value {
			t.Errorf("%s = %q, want %q", field, got[field], value)
		}
	}
	for _, term := range elements(main, "dt") {
		field := nodeText(term)
		if _, check := want[field]; !check {
			continue
		}
		value := term.NextSibling
		for value != nil && value.Type != html.ElementNode {
			value = value.NextSibling
		}
		if value == nil || value.Data != "dd" {
			t.Errorf("%s lacks an associated description", field)
			continue
		}
		for _, node := range []*html.Node{term, value} {
			for ancestor := node; ancestor != nil; ancestor = ancestor.Parent {
				for _, attr := range ancestor.Attr {
					if attr.Key == "hidden" || attr.Key == "inert" ||
						attr.Key == "aria-hidden" && strings.EqualFold(strings.TrimSpace(attr.Val), "true") {
						t.Errorf("%s is inside an element with %s", field, attr.Key)
					}
				}
			}
		}
	}
}
