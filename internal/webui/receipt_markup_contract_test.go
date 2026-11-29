// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"strconv"
	"strings"
	"testing"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"golang.org/x/net/html"
)

func TestReceiptPagesKeepLocalNavigationKeyboardReachable(t *testing.T) {
	id := receiptIDForTest("2")
	receiptURL := "/operations/" + id
	receipt := adminv1.Operation{
		OperationID: id, Action: "server.stop", Phase: "Running", Generation: 1, ObservedGeneration: 1,
		PollURL: "https://example.invalid/receipt-fixture",
	}
	_, servers := renderPage(t, adminv1.ServerList{Items: []adminv1.Server{{Name: "fixture-server"}}})
	_, operations := renderOperationsPage(t, adminv1.OperationList{Items: []adminv1.Operation{receipt}})
	_, detail := renderDetailPage(t, receipt)
	for _, page := range []struct {
		name       string
		doc        *html.Node
		hasReceipt bool
	}{
		{name: "servers", doc: servers},
		{name: "operations", doc: operations, hasReceipt: true},
		{name: "receipt", doc: detail, hasReceipt: true},
	} {
		t.Run(page.name, func(t *testing.T) {
			mains := elements(page.doc, "main")
			if len(mains) != 1 || attribute(mains[0], "id") == "" {
				t.Fatal("page needs a named main landmark")
			}
			headings := elements(page.doc, "h1")
			mainHeadings := elements(mains[0], "h1")
			if len(headings) != 1 || len(mainHeadings) != 1 || nodeText(mainHeadings[0]) == "" {
				t.Error("the page heading must be inside the main landmark reached by the skip link")
			}
			mainID := attribute(mains[0], "id")
			want := map[string]bool{"#" + mainID: false, "/": false, "/operations": false}
			if page.hasReceipt {
				want[receiptURL] = false
			}
			mainTargets := 0
			for node := range page.doc.Descendants() {
				if node.Type != html.ElementNode {
					continue
				}
				if attribute(node, "id") == mainID {
					mainTargets++
				}
				if node.Data == "base" || node.Data == "meta" && strings.EqualFold(strings.TrimSpace(attribute(node, "http-equiv")), "refresh") {
					t.Errorf("manual navigation can be overridden by <%s>", node.Data)
				}
			}
			if mainTargets != 1 {
				t.Errorf("skip link resolves to %d elements, want exactly the main landmark", mainTargets)
			}
			links := elements(page.doc, "a")
			if len(links) == 0 || attribute(links[0], "href") != "#"+mainID {
				t.Fatal("the first link must let keyboard users skip to main before the repeated navigation")
			}
			for _, link := range links {
				href := attribute(link, "href")
				if _, local := want[href]; !local {
					t.Errorf("unexpected link destination %q", href)
					continue
				}
				want[href] = true
				if index, err := strconv.Atoi(strings.TrimSpace(attribute(link, "tabindex"))); err == nil && index < 0 {
					t.Errorf("link to %q is excluded from sequential keyboard focus", href)
				}
				if attribute(link, "ping") != "" {
					t.Errorf("link to %q can send an additional request", href)
				}
				for ancestor := link; ancestor != nil; ancestor = ancestor.Parent {
					for _, attr := range ancestor.Attr {
						if attr.Key == "hidden" || attr.Key == "inert" || attr.Key == "aria-hidden" && strings.EqualFold(attr.Val, "true") {
							t.Errorf("link to %q is inside an element with %s", href, attr.Key)
						}
					}
				}
			}
			for href, found := range want {
				if !found {
					t.Errorf("missing link to %q", href)
				}
			}
		})
	}
}

func TestReceiptActionAndFailureMarkupRemainText(t *testing.T) {
	const action = `<a href="https://example.invalid/action">Operation action</a>`
	const code = `<a href="https://example.invalid/failure">Failure code</a>`
	const guidance = `<a href="https://example.invalid/guidance">Next step</a>`
	id := receiptIDForTest("q")
	receipt := adminv1.Operation{
		OperationID: id, Action: action, Phase: "Failed", Generation: 1, ObservedGeneration: 1,
		CompletedAt: "2026-11-23T12:00:01Z",
		Failure:     &adminv1.Failure{Code: code, SuggestedAction: guidance},
	}
	_, list := renderOperationsPage(t, adminv1.OperationList{Items: []adminv1.Operation{receipt}})
	_, detail := renderDetailPage(t, receipt)
	for _, page := range []struct {
		name string
		doc  *html.Node
	}{{"list", list}, {"detail", detail}} {
		t.Run(page.name, func(t *testing.T) {
			text := nodeText(page.doc)
			for _, literal := range []string{action, code, guidance} {
				if !strings.Contains(text, literal) {
					t.Errorf("receipt field did not remain literal text: %q", literal)
				}
			}
			receiptLinks := 0
			for _, link := range elements(page.doc, "a") {
				switch href := attribute(link, "href"); href {
				case "/operations/" + id:
					receiptLinks++
				case "/", "/operations", "#main-content":
				default:
					t.Errorf("unexpected receipt page link %q", href)
				}
			}
			if receiptLinks != 1 {
				t.Errorf("links to the local receipt = %d, want 1", receiptLinks)
			}
		})
	}
}

func TestReceiptDetailPairsFieldLabelsWithValuesInMain(t *testing.T) {
	_, doc := renderDetailPage(t, adminv1.Operation{
		OperationID: receiptIDForTest("a"), Action: "server.stop", Phase: "Running",
		Generation: 1, ObservedGeneration: 1,
	})
	mains := elements(doc, "main")
	if len(mains) != 1 {
		t.Fatalf("main landmarks = %d, want one", len(mains))
	}
	lists := elements(mains[0], "dl")
	if len(lists) != 1 {
		t.Fatalf("main description lists = %d, want one", len(lists))
	}
	list := lists[0]
	terms, values := elements(list, "dt"), elements(list, "dd")
	if len(terms) == 0 || len(terms) != len(values) {
		t.Fatalf("receipt description list has %d terms and %d values", len(terms), len(values))
	}
	for _, term := range terms {
		parent := term.Parent
		if parent != list && (parent.Data != "div" || parent.Parent != list) {
			t.Errorf("label %q is outside a description-list group", nodeText(term))
		}
		value := term.NextSibling
		for value != nil && value.Type != html.ElementNode {
			value = value.NextSibling
		}
		if value == nil || value.Data != "dd" || nodeText(value) == "" {
			t.Errorf("label %q has no associated description", nodeText(term))
		}
	}
}
