// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"golang.org/x/net/html"
)

func TestUIReceiptErrorsThroughVerifiedAPI(t *testing.T) {
	const privatePath = "/private/receipt-diagnostic-canary"
	const privateHeader = "upstream-receipt-header-canary"
	const privateUID = "private-receipt-uid"
	const safeGuidance = "verification_failed; retryable; Continue polling this exact receipt; do not submit a replacement key."
	const receiptETag = `"operation:` + privateUID + `:1"`
	const receiptBodyLimit = 64 * 1024
	missingID := "ao-" + strings.Repeat("2", 52)
	missingPath := "/operations/" + missingID
	otherID := "ao-" + strings.Repeat("z", 52)
	matchingPath := "/operations/" + otherID
	receipt := adminv1.Operation{
		Version: "v1", OperationID: otherID, UID: privateUID,
		Generation: 1, ObservedGeneration: 1, Action: "server.stop", Phase: "Running",
		PollURL: "/v1/operations/" + otherID,
		Failure: &adminv1.Failure{
			Code: "verification_failed", Retryable: true,
			Message: "raw receipt failure " + privatePath, SuggestedAction: "upstream-only guidance " + privatePath,
		},
	}
	encode := func(value any) string {
		t.Helper()
		body, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	notFoundBody := func(id string) string {
		return encode(adminv1.Error{Version: "v1", Code: "not_found", OperationID: id, SuggestedAction: privatePath})
	}
	receiptJSON := encode(receipt)
	// Trailing JSON whitespace changes the wire size without changing the receipt.
	receiptAtLimit := receiptJSON + strings.Repeat(" ", receiptBodyLimit-len(receiptJSON))
	validList := encode(adminv1.OperationList{Version: "v1", Items: []adminv1.Operation{receipt}})
	otherReceipt := receipt
	otherReceipt.OperationID = "ao-" + strings.Repeat("q", 52)
	otherReceipt.UID = "second-private-receipt-uid"
	// The second receipt still points at the first receipt's PollURL.
	badList := encode(adminv1.OperationList{Version: "v1", Items: []adminv1.Operation{receipt, otherReceipt}})
	badPollReceipt := receipt
	badPollReceipt.PollURL = "/v1/operations/" + otherReceipt.OperationID
	canaries := []string{privatePath, privateHeader, privateUID, otherReceipt.UID, receipt.PollURL, badPollReceipt.PollURL}
	cases := []struct {
		name         string
		path         string
		wireStatus   int
		wireBody     string
		wireETag     string
		wireLocation string
		wantStatus   int
		wantCode     string
	}{
		{
			name: "missing receipt", path: missingPath,
			wireStatus: http.StatusNotFound, wireBody: notFoundBody(""),
			wantStatus: http.StatusNotFound, wantCode: "not_found",
		},
		{
			name: "missing receipt with matching identity", path: missingPath,
			wireStatus: http.StatusNotFound, wireBody: notFoundBody(missingID),
			wantStatus: http.StatusNotFound, wantCode: "not_found",
		},
		{
			name: "missing receipt with conflicting identity", path: missingPath,
			wireStatus: http.StatusNotFound, wireBody: notFoundBody(otherReceipt.OperationID),
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "conflict claiming a missing receipt", path: missingPath,
			wireStatus: http.StatusConflict, wireBody: notFoundBody(""),
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "server error claiming a missing receipt", path: missingPath,
			wireStatus: http.StatusInternalServerError, wireBody: notFoundBody(""),
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "receipt HTTP 404 with a different error code", path: missingPath,
			wireStatus: http.StatusNotFound,
			wireBody:   fmt.Sprintf(`{"version":"v1","code":"unavailable","suggestedAction":%q}`, privatePath),
			wantStatus: http.StatusBadGateway, wantCode: "unavailable",
		},
		{
			name: "malformed successful response", path: "/operations/ao-" + strings.Repeat("7", 52),
			wireStatus: http.StatusOK, wireBody: `{"raw":"` + privatePath + `"`,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "receipt one byte over the response limit", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: receiptAtLimit + " ", wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "response_too_large",
		},
		{
			name: "receipt redirect", path: "/operations/ao-" + strings.Repeat("7", 52),
			wireStatus: http.StatusTemporaryRedirect, wireLocation: privatePath,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "valid receipt with wrong identity", path: "/operations/ao-" + strings.Repeat("a", 52),
			wireStatus: http.StatusOK, wireBody: receiptJSON, wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "receipt names another receipt as its poll target", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: encode(badPollReceipt), wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list with a valid row followed by a mismatched poll target", path: "/operations",
			wireStatus: http.StatusOK, wireBody: badList,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list with duplicate receipt identity", path: "/operations",
			wireStatus: http.StatusOK,
			wireBody:   encode(adminv1.OperationList{Version: "v1", Items: []adminv1.Operation{receipt, receipt}}),
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list service error", path: "/operations",
			wireStatus: http.StatusInternalServerError,
			wireBody:   fmt.Sprintf(`{"version":"v1","code":"internal","suggestedAction":%q}`, privatePath),
			wantStatus: http.StatusBadGateway, wantCode: "api_unavailable",
		},
		{
			name: "missing operations list", path: "/operations",
			wireStatus: http.StatusNotFound, wireBody: notFoundBody(""),
			wantStatus: http.StatusBadGateway, wantCode: "not_found",
		},
	}

	fixture := &uiFixture{integrationFixture: newIntegrationFixture(t)}
	activeCase := -1 // Protected by fixture.mu with the upstream request log.
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fixture.mu.Lock()
		fixture.requests = append(fixture.requests, r.Method+" "+r.RequestURI)
		caseIndex := activeCase
		fixture.mu.Unlock()
		if r.URL.Path == "/v1/auth/self" {
			fixture.server.Config.Handler.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Private-Diagnostic", privateHeader)
		if caseIndex >= 0 {
			test := cases[caseIndex]
			if r.URL.Path == "/v1"+test.path {
				if test.wireETag != "" {
					w.Header().Set("ETag", test.wireETag)
				}
				if test.wireLocation != "" {
					w.Header().Set("Location", test.wireLocation)
				}
				w.WriteHeader(test.wireStatus)
				_, _ = fmt.Fprint(w, test.wireBody)
				return
			}
		}
		switch r.URL.Path {
		case "/v1" + matchingPath:
			w.Header().Set("ETag", receiptETag)
			_, _ = fmt.Fprint(w, receiptAtLimit)
			return
		case "/v1/operations":
			_, _ = fmt.Fprint(w, validList)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(upstream.Close)
	code, _, stderr := fixture.run(t, "login", "ui-fixture", "--api", upstream.URL, "--ca-file", fixture.caFile, "--credential-file", fixture.credentialFile)
	if code != 0 || stderr != "" {
		t.Fatal("receipt error fixture login failed")
	}
	localURL := strings.TrimSuffix(fixture.start(t, false), "/")

	canaries = append(canaries, fixture.credentialFile, fixture.caFile)
	for _, path := range []string{"/operations", matchingPath} {
		t.Run("valid control "+path, func(t *testing.T) {
			before := len(fixture.snapshot())
			status, headers, body := uiRequest(t, http.MethodGet, localURL+path, "")
			if status != http.StatusOK {
				t.Fatalf("valid receipt control returned status %d, want 200", status)
			}
			if calls := fixture.snapshot()[before:]; !slices.Equal(calls, []string{"GET /v1" + path}) {
				t.Error("valid receipt control did not make one exact upstream GET")
			}
			assertUIHeaders(t, headers)
			assertReceiptCanariesAbsent(t, fixture, body+fmt.Sprint(headers), canaries)
			if path == matchingPath {
				assertReceiptField(t, body, "Operation ID", otherID)
				assertReceiptField(t, body, "Failure", safeGuidance)
			} else {
				assertReceiptPageLinks(t, body, "tbody", []receiptPageLink{{label: otherID, path: matchingPath}})
				if !strings.Contains(body, safeGuidance) {
					t.Error("list omitted safe failure guidance from the valid receipt")
				}
			}
		})
	}

	for i, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			fixture.mu.Lock()
			activeCase = i
			fixture.mu.Unlock()
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				before := len(fixture.snapshot())
				status, headers, body := uiRequest(t, method, localURL+test.path, "")
				if status != test.wantStatus {
					t.Errorf("%s status = %d, want %d", method, status, test.wantStatus)
				}
				wantCalls := []string{"GET /v1" + test.path}
				if calls := fixture.snapshot()[before:]; !slices.Equal(calls, wantCalls) {
					t.Errorf("%s made %d upstream requests, want one GET for the exact path", method, len(calls))
				}
				assertUIHeaders(t, headers)
				if test.wireLocation != "" && len(headers.Values("Location")) != 0 {
					t.Error("UI forwarded an upstream redirect header")
				}
				output := body + fmt.Sprint(headers)
				assertReceiptCanariesAbsent(t, fixture, output, canaries)
				if strings.Contains(output, otherID) || strings.Contains(output, otherReceipt.OperationID) {
					t.Error("UI error included a receipt from the invalid response")
				}
				if method == http.MethodHead {
					if body != "" {
						t.Error("HEAD error returned a response body")
					}
					continue
				}
				assertReceiptErrorRecovery(t, body, test.wantCode)
			}
		})
	}
}

func TestUIReceiptCanRefreshAfterUpstreamDeadline(t *testing.T) {
	const privateUID = "fixture-timeout-receipt-uid"
	id := "ao-" + strings.Repeat("f", 52)
	localPath := "/operations/" + id
	upstreamPath := "/v1" + localPath
	receipt := adminv1.Operation{
		Version: "v1", OperationID: id, UID: privateUID, Generation: 1,
		ObservedGeneration: 1, Action: "server.stop", Phase: "Running", PollURL: upstreamPath,
	}
	fixture := &uiFixture{integrationFixture: newIntegrationFixture(t)}
	canceled := make(chan struct{})
	release := make(chan struct{})
	detailReads := 0 // Protected by fixture.mu with the request log.
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fixture.mu.Lock()
		fixture.requests = append(fixture.requests, r.Method+" "+r.RequestURI)
		if r.URL.Path == upstreamPath {
			detailReads++
		}
		read := detailReads
		fixture.mu.Unlock()

		switch r.URL.Path {
		case "/v1/auth/self":
			fixture.server.Config.Handler.ServeHTTP(w, r)
		case upstreamPath:
			if read == 1 {
				select {
				case <-r.Context().Done():
					close(canceled)
				case <-release:
				}
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("ETag", `"operation:`+privateUID+`:1"`)
			_ = json.NewEncoder(w).Encode(receipt)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(upstream.Close)
	t.Cleanup(func() { close(release) })
	code, _, stderr := fixture.run(t, "login", "ui-fixture", "--api", upstream.URL, "--ca-file", fixture.caFile, "--credential-file", fixture.credentialFile)
	if code != 0 || stderr != "" {
		t.Fatal("receipt deadline fixture login failed")
	}
	origin := strings.TrimSuffix(fixture.startWithTimeout(t, false, 2*time.Second), "/")
	before := len(fixture.snapshot())
	readReceipt := func(wantStatus int) string {
		t.Helper()
		status, headers, body := uiRequest(t, http.MethodGet, origin+localPath, "")
		if status != wantStatus {
			t.Fatalf("receipt GET returned %d, want %d", status, wantStatus)
		}
		assertUIHeaders(t, headers)
		assertReceiptCanariesAbsent(t, fixture, body+fmt.Sprint(headers), []string{upstream.URL, privateUID})
		return body
	}
	assertReceiptErrorRecovery(t, readReceipt(http.StatusBadGateway), "request_timeout")
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream request was not canceled after the UI deadline")
	}
	wantGET := "GET " + upstreamPath
	if got := fixture.snapshot()[before:]; !slices.Equal(got, []string{wantGET}) {
		t.Fatalf("timed-out receipt made upstream requests %q, want one exact GET", got)
	}

	refreshed := readReceipt(http.StatusOK)
	assertReceiptField(t, refreshed, "Operation ID", id)
	assertReceiptStatus(t, refreshed, "Running")
	if got := fixture.snapshot()[before:]; !slices.Equal(got, []string{wantGET, wantGET}) {
		t.Fatalf("receipt refresh made upstream requests %q, want two exact GETs in total", got)
	}
}

func assertReceiptCanariesAbsent(t *testing.T, fixture *uiFixture, output string, canaries []string) {
	t.Helper()
	fixture.assertSafe(t, output)
	for i, canary := range canaries {
		if strings.Contains(output, canary) {
			t.Errorf("UI exposed upstream or private context canary %d", i)
		}
	}
}

func assertReceiptErrorRecovery(t *testing.T, body, code string) {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	attribute := func(node *html.Node, name string) string {
		for _, attr := range node.Attr {
			if attr.Key == name {
				return attr.Val
			}
		}
		return ""
	}
	textContent := func(node *html.Node) string {
		var text strings.Builder
		for child := range node.Descendants() {
			if child.Type == html.TextNode {
				text.WriteString(child.Data)
			}
		}
		return strings.TrimSpace(text.String())
	}
	keyboardLink := func(node *html.Node, href string) bool {
		if node.Type != html.ElementNode || node.Data != "a" || attribute(node, "href") != href || textContent(node) == "" {
			return false
		}
		index, err := strconv.Atoi(strings.TrimSpace(attribute(node, "tabindex")))
		if err == nil && index < 0 {
			return false
		}
		for ancestor := node; ancestor != nil; ancestor = ancestor.Parent {
			for _, attr := range ancestor.Attr {
				if attr.Key == "hidden" || attr.Key == "inert" || attr.Key == "aria-hidden" && strings.EqualFold(attr.Val, "true") {
					return false
				}
			}
		}
		return true
	}
	var titles, headings, mains []*html.Node
	for node := range doc.Descendants() {
		if node.Type != html.ElementNode {
			continue
		}
		switch node.Data {
		case "title":
			titles = append(titles, node)
		case "h1":
			headings = append(headings, node)
		case "main":
			mains = append(mains, node)
		}
	}
	if len(titles) != 1 || textContent(titles[0]) != "Arcadectl status unavailable" {
		t.Error("error page needs a title that identifies the unavailable status")
	}
	if len(headings) != 1 || textContent(headings[0]) != "Status unavailable" {
		t.Error("error page needs one heading that identifies the unavailable status")
	}
	if len(mains) != 1 || attribute(mains[0], "id") == "" {
		t.Fatal("error page needs one main landmark with an ID")
	}
	main := mains[0]
	mainID := attribute(main, "id")
	var headingInMain, alert bool
	for node := range main.Descendants() {
		headingInMain = headingInMain || node.Type == html.ElementNode && node.Data == "h1"
		if attribute(node, "role") == "alert" && textContent(node) == "Error: "+code {
			alert = true
		}
	}
	if !headingInMain {
		t.Error("error heading must appear in the main landmark")
	}
	if !alert {
		t.Errorf("main landmark needs an alert with %q", code)
	}

	var skipLink, returnLink bool
	mainTargets := 0
	for node := range doc.Descendants() {
		if attribute(node, "id") == mainID {
			mainTargets++
		}
		skipLink = skipLink || keyboardLink(node, "#"+mainID)
		if node.Type != html.ElementNode || node.Data != "nav" || strings.TrimSpace(attribute(node, "aria-label")) == "" {
			continue
		}
		for link := range node.Descendants() {
			returnLink = returnLink || keyboardLink(link, "/operations")
		}
	}
	if !skipLink || mainTargets != 1 {
		t.Error("error page needs a keyboard-reachable skip link that resolves uniquely to the main landmark")
	}
	if !returnLink {
		t.Error("error page needs a keyboard-reachable operations link in labelled navigation")
	}
}
