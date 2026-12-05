// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"golang.org/x/net/html"
)

func TestUIReceiptViewsOfferManualRefreshDuringUpstreamOutage(t *testing.T) {
	const listPath = "/operations"
	const privateDiagnostic = "fixture-recovery-private-diagnostic"
	id := "ao-" + strings.Repeat("a", 52)
	detailPath := listPath + "/" + id
	receipt := adminv1.Operation{
		Version: "v1", OperationID: id, UID: "fixture-recovery-receipt-uid", Generation: 2, ObservedGeneration: 1,
		Action: "server.stop", Phase: "Succeeded", CompletedAt: "2026-11-23T12:00:01Z", PollURL: "/v1" + detailPath,
	}
	var outage atomic.Bool
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || (r.RequestURI != "/v1"+listPath && r.RequestURI != receipt.PollURL) {
			t.Error("unexpected upstream request during receipt recovery")
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		encoder := json.NewEncoder(w)
		switch {
		case outage.Load():
			w.Header().Set("X-Private-Diagnostic", privateDiagnostic)
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = encoder.Encode(adminv1.Error{Version: "v1", Code: "unavailable", SuggestedAction: privateDiagnostic})
		case r.RequestURI == receipt.PollURL:
			_ = encoder.Encode(receipt)
		default:
			_ = encoder.Encode(adminv1.OperationList{Version: "v1", Items: []adminv1.Operation{receipt}})
		}
	}))
	t.Cleanup(upstream.Close)
	reader := &uiTLSReadFixture{server: upstream}
	local := httptest.NewUnstartedServer(nil)
	local.Config.Handler = &uiHandler{client: reader, host: local.Listener.Addr().String(), timeout: time.Second}
	local.Start()
	t.Cleanup(local.Close)

	read := func(t *testing.T, path string, wantStatus int, wantReads []string) string {
		t.Helper()
		before := reader.count()
		response, err := local.Client().Get(local.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = response.Body.Close() }()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		reader.mu.Lock()
		reads := slices.Clone(reader.paths[before:])
		reader.mu.Unlock()
		if !slices.Equal(reads, wantReads) {
			t.Errorf("upstream reads = %q, want %q", reads, wantReads)
		}
		if response.StatusCode != wantStatus {
			t.Fatalf("GET %s = %d, want %d", path, response.StatusCode, wantStatus)
		}
		if response.Header.Get("Cache-Control") != "no-store" {
			t.Error("receipt responses must remain noncacheable during recovery")
		}
		if response.Header.Get("X-Private-Diagnostic") != "" || strings.Contains(string(body), privateDiagnostic) || strings.Contains(string(body), receipt.UID) {
			t.Error("the local response exposed upstream diagnostics or receipt identity metadata")
		}
		return string(body)
	}
	for _, view := range []struct{ name, path, wantState string }{
		{"list", listPath, "Succeeded (stale generation)"},
		{"detail", detailPath, "Completion unconfirmed"},
	} {
		t.Run(view.name, func(t *testing.T) {
			wantReads := []string{"/v1" + view.path}
			assertView := func(body string) {
				t.Helper()
				assertUIReceiptStructure(t, body, view.path)
				if !strings.Contains(body, view.wantState) {
					t.Errorf("receipt view lost state %q", view.wantState)
				}
			}
			assertView(read(t, view.path, http.StatusOK, wantReads))
			outage.Store(true)
			defer outage.Store(false)
			failed := read(t, view.path, http.StatusBadGateway, wantReads)
			assertUIErrorStructure(t, failed)
			if !strings.Contains(failed, "Error: unavailable") || strings.Contains(failed, receipt.CompletedAt) {
				t.Error("outage page lost the stable error or rendered previously observed receipt data")
			}
			assertUIErrorStructure(t, read(t, view.path+"/extra", http.StatusNotFound, nil))
			refreshPath := receiptErrorRefreshLink(t, failed, view.path)
			outage.Store(false)
			assertView(read(t, refreshPath, http.StatusOK, wantReads))
		})
	}
}

func receiptErrorRefreshLink(t *testing.T, body, wantPath string) string {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var matches []string
	for main := range doc.Descendants() {
		if main.Type != html.ElementNode || main.Data != "main" {
			continue
		}
		for link := range main.Descendants() {
			if link.Type != html.ElementNode || link.Data != "a" {
				continue
			}
			var href string
			for _, attr := range link.Attr {
				if attr.Key == "href" {
					href = attr.Val
				}
			}
			if href != wantPath {
				continue
			}
			for node := link; node != nil; node = node.Parent {
				for _, attr := range node.Attr {
					if attr.Key == "hidden" || attr.Key == "inert" || attr.Key == "aria-hidden" && strings.EqualFold(attr.Val, "true") {
						t.Fatal("refresh link is hidden or inactive")
					}
					if index, err := strconv.Atoi(strings.TrimSpace(attr.Val)); node == link && attr.Key == "tabindex" && err == nil && index < 0 {
						t.Fatal("refresh link is excluded from keyboard navigation")
					}
				}
			}
			for node := range link.Descendants() {
				if node.Type == html.TextNode && strings.TrimSpace(node.Data) != "" {
					matches = append(matches, href)
					break
				}
			}
		}
	}
	if len(matches) != 1 {
		t.Fatalf("main landmark has %d keyboard-reachable refresh links to %s, want 1", len(matches), wantPath)
	}
	return matches[0]
}
