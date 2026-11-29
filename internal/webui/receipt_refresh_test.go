// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"strings"
	"testing"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"golang.org/x/net/html"
)

func TestReceiptRefreshKeepsKeyboardUsersInTheCurrentView(t *testing.T) {
	id := receiptIDForTest("f")
	receipt := adminv1.Operation{OperationID: id, Action: "server.stop", Phase: "Running", Generation: 1, ObservedGeneration: 1}
	_, list := renderOperationsPage(t, adminv1.OperationList{Items: []adminv1.Operation{receipt}})
	_, detail := renderDetailPage(t, receipt)
	for _, page := range []struct {
		name, path string
		doc        *html.Node
	}{
		{name: "list", path: "/operations", doc: list},
		{name: "detail", path: "/operations/" + id, doc: detail},
	} {
		t.Run(page.name, func(t *testing.T) {
			mains := elements(page.doc, "main")
			if len(mains) != 1 {
				t.Fatalf("main landmarks = %d, want 1", len(mains))
			}
			var refresh *html.Node
			for _, link := range elements(mains[0], "a") {
				if attribute(link, "href") != page.path || !strings.HasPrefix(nodeText(link), "Refresh ") {
					continue
				}
				if refresh != nil {
					t.Fatal("main contains more than one refresh link")
				}
				refresh = link
			}
			if refresh == nil {
				t.Fatal("main needs a refresh link to this page for users of the skip link")
			}
			if target := attribute(refresh, "target"); target != "" && !strings.EqualFold(target, "_self") {
				t.Errorf("refresh link changes the browsing context with target %q", target)
			}
			for _, attr := range refresh.Attr {
				if attr.Key == "download" || attr.Key == "aria-disabled" && strings.EqualFold(attr.Val, "true") {
					t.Errorf("refresh link uses %s instead of providing an enabled navigation action", attr.Key)
				}
			}
		})
	}
}
