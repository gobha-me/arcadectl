// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/cli"
	"golang.org/x/net/html"
)

type uiOutput struct {
	mu sync.Mutex
	bytes.Buffer
	ready chan string
}

func (out *uiOutput) Write(value []byte) (int, error) {
	out.mu.Lock()
	defer out.mu.Unlock()
	count, err := out.Buffer.Write(value)
	select {
	case out.ready <- string(value):
	default:
	}
	return count, err
}

func (out *uiOutput) text() string {
	out.mu.Lock()
	defer out.mu.Unlock()
	return out.String()
}

type uiFixture struct {
	*integrationFixture
	mu                 sync.Mutex
	requests           []string
	serverListResponse http.HandlerFunc
}

func newUIFixture(t *testing.T) *uiFixture {
	t.Helper()
	fixture := &uiFixture{integrationFixture: newIntegrationFixture(t)}
	// Only the upstream API/store is a fixture. The CLI, saved context,
	// verified TLS client, listener, guards and renderer are production code.
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fixture.mu.Lock()
		fixture.requests = append(fixture.requests, r.Method+" "+r.URL.RequestURI())
		serverListResponse := fixture.serverListResponse
		fixture.mu.Unlock()
		if serverListResponse != nil && r.URL.Path == "/v1/servers" {
			serverListResponse.ServeHTTP(w, r)
			return
		}
		fixture.server.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(upstream.Close)
	code, _, stderr := fixture.run(t, "login", "ui-fixture", "--api", upstream.URL, "--ca-file", fixture.caFile, "--credential-file", fixture.credentialFile)
	if code != 0 || stderr != "" {
		t.Fatal("UI API fixture login failed")
	}
	return fixture
}

func (fixture *uiFixture) snapshot() []string {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	return append([]string(nil), fixture.requests...)
}

func (fixture *uiFixture) start(t *testing.T, jsonOutput bool, uiFlags ...string) string {
	t.Helper()
	return fixture.startWithTimeout(t, jsonOutput, 5*time.Second, uiFlags...)
}

func (fixture *uiFixture) startWithTimeout(t *testing.T, jsonOutput bool, timeout time.Duration, uiFlags ...string) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	out := &uiOutput{ready: make(chan string, 2)}
	var stderr bytes.Buffer
	done := make(chan int, 1)
	args := []string{"--context", "ui-fixture", "--timeout", timeout.String(), "ui"}
	args = append(args, uiFlags...)
	if jsonOutput {
		args = append([]string{"--output", "json"}, args...)
	}
	go func() {
		done <- cli.Run(ctx, args, cli.Options{In: strings.NewReader(""), Out: out, Err: &stderr, ConfigDir: fixture.config, StateDir: fixture.state})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case code := <-done:
			if code != 130 {
				t.Errorf("UI interruption exit = %d, want 130", code)
			}
		case <-time.After(5 * time.Second):
			t.Error("UI listener did not stop after cancellation")
			return
		}
		fixture.assertSafe(t, out.text()+stderr.String())
	})
	select {
	case output := <-out.ready:
		if jsonOutput {
			var result map[string]string
			if json.Unmarshal([]byte(output), &result) != nil || len(result) != 2 || result["version"] != "v1" || result["url"] == "" {
				t.Fatal("UI JSON announcement must contain only the version and listener URL")
			}
			return result["url"]
		}
		return strings.TrimSpace(output)
	case <-time.After(5 * time.Second):
		t.Fatal("UI did not announce its bound address")
		return ""
	}
}

func uiRequest(t *testing.T, method, url, host string) (int, http.Header, string) {
	t.Helper()
	request, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if host != "" {
		request.Host = host
	}
	return uiRoundTrip(t, request)
}

func uiRoundTrip(t *testing.T, request *http.Request) (int, http.Header, string) {
	t.Helper()
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, response.Header, string(body)
}

func assertUIHeaders(t *testing.T, headers http.Header) {
	t.Helper()
	for name, value := range map[string]string{
		"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
		"X-Content-Type-Options":  "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
		"Content-Type": "text/html; charset=utf-8",
	} {
		if headers.Get(name) != value {
			t.Errorf("%s = %q, want %q", name, headers.Get(name), value)
		}
	}
	if headers.Get("Set-Cookie") != "" || headers.Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("read-only UI introduced cookies or CORS")
	}
}

func TestUICommandServesStatusThroughVerifiedAPI(t *testing.T) {
	for _, jsonOutput := range []bool{false, true} {
		t.Run(fmt.Sprint(jsonOutput), func(t *testing.T) {
			fixture := newUIFixture(t)
			// Make the default context point at the other TLS fixture. The UI
			// must honor the explicitly selected context for both API requests.
			if code, _, _ := fixture.run(t, "context", "use", "fixture"); code != 0 {
				t.Fatalf("could not select the alternate context: exit %d", code)
			}
			beforeStart := len(fixture.snapshot())
			url := fixture.start(t, jsonOutput)
			if !strings.HasPrefix(url, "http://127.0.0.1:") {
				t.Fatal("default listener is not IPv4 loopback")
			}
			started := fixture.snapshot()
			if !slices.Equal(started[beforeStart:], []string{"GET /v1/auth/self"}) {
				t.Fatal("UI startup must make only the saved-context identity check")
			}
			status, headers, body := uiRequest(t, http.MethodGet, url, "")
			if status != 200 || !strings.Contains(body, "factory") || !strings.Contains(body, "Stopped") {
				t.Fatalf("status page = %d without expected server projection", status)
			}
			assertUIHeaders(t, headers)
			fixture.assertSafe(t, body+fmt.Sprint(headers))
			for _, private := range []string{fixture.credentialFile, fixture.caFile, fixture.config, "server-uid", "CLI world"} {
				if strings.Contains(body+fmt.Sprint(headers), private) {
					t.Fatal("UI leaked private context, identity, or settings")
				}
			}
			afterGet := fixture.snapshot()
			if !slices.Equal(afterGet[len(started):], []string{"GET /v1/servers"}) {
				t.Fatal("GET must make exactly one GET /v1/servers upstream request")
			}
			status, headers, body = uiRequest(t, http.MethodHead, url, "")
			if status != 200 || body != "" {
				t.Fatal("HEAD did not preserve status without a body")
			}
			assertUIHeaders(t, headers)
			fixture.assertSafe(t, fmt.Sprint(headers))
			if requests := fixture.snapshot()[len(afterGet):]; !slices.Equal(requests, []string{"GET /v1/servers"}) {
				t.Fatal("HEAD must make exactly one GET /v1/servers upstream request")
			}
			if fixture.mutationCount() != 0 {
				t.Fatal("status page mutated the API")
			}
		})
	}
}

func TestUICommandKeepsUpstreamListResponsesPrivate(t *testing.T) {
	fixture := newUIFixture(t)
	url := fixture.start(t, false)
	fixture.auth.mu.Lock()
	wantBearer := fixture.auth.credential.Token
	fixture.auth.mu.Unlock()

	for _, test := range []struct {
		name        string
		readyReason string
		reflectBody bool
		wantStatus  int
		wantText    string
	}{
		{"successful list with private headers", "AwaitingStart", false, http.StatusOK, "AwaitingStart"},
		{"successful list with private body", "", true, http.StatusBadGateway, "Error: invalid_response</p>"},
		{"fresh snapshot after rejection", "StartupScheduled", false, http.StatusOK, "StartupScheduled"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture.mu.Lock()
			fixture.serverListResponse = func(w http.ResponseWriter, r *http.Request) {
				bearer, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
				if bearer == "" || bearer != wantBearer {
					t.Error("upstream list request omitted the saved fixture credential")
				}
				reason := test.readyReason
				if test.reflectBody {
					// The Ready reason is a field that the UI normally displays.
					reason = bearer
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Upstream-Fixture-Token", bearer)
				http.SetCookie(w, &http.Cookie{Name: "fixture-session", Value: bearer})
				list := adminv1.ServerList{Version: "v1", Items: []adminv1.Server{{
					Version: "v1", Name: "factory", UID: "server-uid", Generation: 1,
					Game: "factorio", ImageDigest: "sha256:" + strings.Repeat("1", 64),
					DesiredState: "Stopped", Phase: "Stopped",
					Conditions: []adminv1.Condition{{Type: "Ready", Status: "False", Reason: reason}},
				}}}
				if err := json.NewEncoder(w).Encode(list); err != nil {
					t.Error("could not write fixture server list")
				}
			}
			fixture.mu.Unlock()

			before := len(fixture.snapshot())
			status, headers, body := uiRequest(t, http.MethodGet, url, "")
			fixture.assertSafe(t, body+fmt.Sprint(headers))
			assertUIHeaders(t, headers)
			if headers.Get("X-Upstream-Fixture-Token") != "" {
				t.Error("UI forwarded a private upstream header")
			}
			if status != test.wantStatus || !strings.Contains(body, test.wantText) {
				t.Fatalf("UI returned %d, want %d with %q", status, test.wantStatus, test.wantText)
			}
			if !slices.Equal(fixture.snapshot()[before:], []string{"GET /v1/servers"}) {
				t.Error("UI did not make exactly one GET /v1/servers request")
			}
		})
	}
}

func TestUICommandRefusesRevokedSavedCredential(t *testing.T) {
	fixture := newUIFixture(t)
	fixture.auth.mu.Lock()
	fixture.auth.credential.Token = ""
	fixture.auth.mu.Unlock()

	before := len(fixture.snapshot())
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var out, stderr bytes.Buffer
	code := cli.Run(ctx, []string{"--context", "ui-fixture", "--output", "json", "ui"}, cli.Options{
		Out: &out, Err: &stderr, ConfigDir: fixture.config, StateDir: fixture.state,
	})
	fixture.assertSafe(t, out.String()+stderr.String())
	if code != 3 || !strings.Contains(stderr.String(), `"reason":"unauthenticated"`) {
		t.Errorf("revoked credential exit = %d, want 3 with unauthenticated reason", code)
	}
	if out.Len() != 0 {
		t.Error("UI announced a listener after saved-context verification failed")
	}
	if !slices.Equal(fixture.snapshot()[before:], []string{"GET /v1/auth/self"}) {
		t.Error("UI made requests beyond checking the saved context identity")
	}
}

func TestUICommandHandlesCredentialRevokedAfterStartup(t *testing.T) {
	fixture := newUIFixture(t)
	url := fixture.start(t, false)

	fixture.auth.mu.Lock()
	acceptedToken := fixture.auth.credential.Token
	fixture.auth.credential.Token = ""
	fixture.auth.mu.Unlock()

	before := len(fixture.snapshot())
	status, headers, body := uiRequest(t, http.MethodGet, url, "")
	fixture.assertSafe(t, body+fmt.Sprint(headers))
	assertUIHeaders(t, headers)
	if status != http.StatusBadGateway || !strings.Contains(body, "Error: unauthenticated</p>") || !strings.Contains(body, "arcadectl server status") {
		t.Errorf("revoked credential returned %d, want 502 with unauthenticated and recovery guidance", status)
	}
	assertUIErrorDocument(t, body)
	if headers.Get("WWW-Authenticate") != "" {
		t.Error("UI forwarded the upstream authentication challenge")
	}
	if !slices.Equal(fixture.snapshot()[before:], []string{"GET /v1/servers"}) {
		t.Error("revoked credential request did not make exactly one GET /v1/servers request")
	}

	fixture.auth.mu.Lock()
	fixture.auth.credential.Token = acceptedToken
	fixture.auth.mu.Unlock()

	before = len(fixture.snapshot())
	status, headers, body = uiRequest(t, http.MethodGet, url, "")
	fixture.assertSafe(t, body+fmt.Sprint(headers))
	assertUIHeaders(t, headers)
	if status != http.StatusOK || !strings.Contains(body, "factory") {
		t.Errorf("restored credential returned %d, want 200 with the current server list", status)
	}
	if !slices.Equal(fixture.snapshot()[before:], []string{"GET /v1/servers"}) {
		t.Error("recovery request did not make exactly one GET /v1/servers request")
	}
}

func TestUICommandReportsOccupiedListenAddress(t *testing.T) {
	fixture := newUIFixture(t)
	occupied, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = occupied.Close() }()

	before := len(fixture.snapshot())
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var out, stderr bytes.Buffer
	code := cli.Run(ctx, []string{"--context", "ui-fixture", "--output", "json", "ui", "--listen", occupied.Addr().String()}, cli.Options{
		Out: &out, Err: &stderr, ConfigDir: fixture.config, StateDir: fixture.state,
	})
	fixture.assertSafe(t, out.String()+stderr.String())
	if code != 1 || !strings.Contains(stderr.String(), `"code":"local_io"`) {
		t.Fatalf("occupied listen address exit = %d, want 1 with local_io", code)
	}
	if out.Len() != 0 {
		t.Error("failed bind announced a listener")
	}
	for _, request := range fixture.snapshot()[before:] {
		if request != "GET /v1/auth/self" {
			t.Error("failed bind contacted the API beyond the identity check")
		}
	}
}

func TestUICommandServesOnIPv6Loopback(t *testing.T) {
	probe, err := net.Listen("tcp6", "[::1]:0")
	if errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL) {
		t.Skip("IPv6 loopback is unavailable")
	}
	if err != nil {
		t.Fatalf("check IPv6 loopback: %v", err)
	}
	if err := probe.Close(); err != nil {
		t.Fatalf("close IPv6 probe: %v", err)
	}

	fixture := newUIFixture(t)
	listenerURL := fixture.start(t, false, "--listen", "[::1]:0")
	endpoint, err := url.Parse(listenerURL)
	if err != nil || endpoint.Scheme != "http" || endpoint.Path != "/" {
		t.Fatal("UI did not announce an HTTP root URL")
	}
	address, err := netip.ParseAddrPort(endpoint.Host)
	if err != nil || address.Addr() != netip.IPv6Loopback() || address.Port() == 0 {
		t.Fatal("UI did not announce a bound IPv6 loopback address")
	}

	before := len(fixture.snapshot())
	alternateHost := "[0:0:0:0:0:0:0:1]:" + endpoint.Port()
	status, headers, body := uiRequest(t, http.MethodGet, listenerURL, alternateHost)
	fixture.assertSafe(t, body+fmt.Sprint(headers))
	assertUIHeaders(t, headers)
	if status != http.StatusForbidden || len(fixture.snapshot()) != before {
		t.Fatalf("alternate IPv6 Host returned %d or reached the API, want 403 without an API call", status)
	}

	status, headers, body = uiRequest(t, http.MethodGet, listenerURL, "")
	fixture.assertSafe(t, body+fmt.Sprint(headers))
	assertUIHeaders(t, headers)
	if status != http.StatusOK || !strings.Contains(body, "factory") {
		t.Fatalf("IPv6 status page returned %d, want 200 with the fixture server", status)
	}
	if !slices.Equal(fixture.snapshot()[before:], []string{"GET /v1/servers"}) {
		t.Error("IPv6 listener did not make exactly one GET /v1/servers request")
	}
	t.Run("receipt routes", func(t *testing.T) {
		assertUIReceiptRoutesOnIPv6Loopback(t, fixture, endpoint.Host, alternateHost)
	})
}

func assertUIReceiptRoutesOnIPv6Loopback(t *testing.T, fixture *uiFixture, canonicalHost, alternateHost string) {
	t.Helper()
	request := func(t *testing.T, method, path, host string, wantStatus int) string {
		t.Helper()
		before := len(fixture.snapshot())
		status, headers, body := sendReceiptRequestTarget(t, canonicalHost, method, path, host)
		if status != wantStatus {
			t.Errorf("%s %s with Host %s returned %d, want %d", method, path, host, status, wantStatus)
		}
		var wantReads []string
		if wantStatus == http.StatusOK {
			wantReads = []string{"GET /v1" + path}
		}
		if reads := fixture.snapshot()[before:]; !slices.Equal(reads, wantReads) {
			t.Errorf("%s %s with Host %s made upstream requests %q, want %q", method, path, host, reads, wantReads)
		}
		assertUIHeaders(t, headers)
		fixture.assertSafe(t, body+fmt.Sprint(headers))
		if method == http.MethodHead && body != "" {
			t.Error("HEAD returned a body")
		}
		return body
	}

	const listPath = "/operations"
	empty := request(t, http.MethodGet, listPath, canonicalHost, http.StatusOK)
	assertReceiptPageLinks(t, empty, "tbody", nil)
	refresh := assertReceiptPageLinks(t, empty, "main", []receiptPageLink{{label: "Refresh operations", path: listPath}})[0]
	if !strings.Contains(empty, "No operations yet.") {
		t.Error("initial operations page did not display an empty state")
	}

	fixture.store.outcomes("", 0)
	code, output, stderr := fixture.run(t, "--context", "ui-fixture", "--output", "json", "--no-wait", "server", "stop", "factory")
	if code != 0 || stderr != "" {
		t.Fatal("receipt setup failed")
	}
	id := integrationField(t, output, "operationID")
	detailPath := listPath + "/" + id
	mutations := fixture.mutationCount()

	list := request(t, http.MethodGet, refresh.path, canonicalHost, http.StatusOK)
	row := assertReceiptPageLinks(t, list, "tbody", []receiptPageLink{{label: id, path: detailPath}})[0]
	detail := request(t, http.MethodGet, row.path, canonicalHost, http.StatusOK)
	assertReceiptField(t, detail, "Operation ID", id)
	assertReceiptStatus(t, detail, "Queued")

	for _, path := range []string{listPath, detailPath} {
		t.Run(path, func(t *testing.T) {
			forbidden := request(t, http.MethodGet, path, alternateHost, http.StatusForbidden)
			assertReceiptErrorRecovery(t, forbidden, "invalid_host")
			request(t, http.MethodHead, path, alternateHost, http.StatusForbidden)
			request(t, http.MethodHead, path, canonicalHost, http.StatusOK)
		})
	}
	if fixture.mutationCount() != mutations {
		t.Error("receipt navigation changed the upstream mutation count")
	}
}

func TestUIListenerGuardsBeforeAnyAPIRead(t *testing.T) {
	fixture := newUIFixture(t)
	url := fixture.start(t, false)
	for _, test := range []struct {
		method, suffix, host string
		status               int
	}{
		{"POST", "", "", 405}, {"PUT", "", "", 405}, {"DELETE", "", "", 405},
		{"PATCH", "", "", 405}, {"OPTIONS", "", "", 405},
		{"GET", "v1/servers", "", 404}, {"GET", "x", "", 404},
		{"GET", "?x=1", "", 404}, {"GET", "?", "", 404}, {"GET", "%2f", "", 404},
		{"GET", "", "foreign.example:1234", 403}, {"HEAD", "", "foreign.example:1234", 403},
		{"GET", "", "127.0.0.1", 403}, {"GET", "", "127.0.0.1:0", 403},
	} {
		t.Run(test.method+test.suffix+test.host, func(t *testing.T) {
			before := len(fixture.snapshot())
			status, headers, body := uiRequest(t, test.method, url+test.suffix, test.host)
			if status != test.status || len(fixture.snapshot()) != before {
				t.Fatalf("guard status=%d want=%d, or guard contacted API", status, test.status)
			}
			assertUIHeaders(t, headers)
			if status == 405 && headers.Get("Allow") != "GET, HEAD" {
				t.Fatal("method refusal omitted allowed read methods")
			}
			fixture.assertSafe(t, body+fmt.Sprint(headers))
			if test.method == "HEAD" && body != "" {
				t.Fatal("HEAD error wrote a body")
			}
		})
	}
	t.Run("OPTIONS asterisk", func(t *testing.T) {
		before := len(fixture.snapshot())
		request, err := http.NewRequest(http.MethodOptions, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		// Exercise net/http's server-wide OPTIONS handling on the actual UI listener.
		request.URL.Path = "*"
		status, headers, body := uiRoundTrip(t, request)
		if status != http.StatusMethodNotAllowed {
			t.Fatalf("OPTIONS * status = %d, want 405", status)
		}
		if len(fixture.snapshot()) != before {
			t.Fatal("OPTIONS * contacted the API")
		}
		fixture.assertSafe(t, body+fmt.Sprint(headers))
		assertUIHeaders(t, headers)
		if headers.Get("Allow") != "GET, HEAD" {
			t.Fatal("OPTIONS * refused without an Allow header")
		}
	})
}

func TestUIAPIErrorIsAccessibleAndRedacted(t *testing.T) {
	fixture := newUIFixture(t)
	url := fixture.start(t, false)
	fixture.auth.mu.Lock()
	wantBearer := fixture.auth.credential.Token
	fixture.auth.mu.Unlock()
	for _, test := range []struct {
		name          string
		upstreamCode  string
		wantCode      string
		status        int
		reflectBearer bool
	}{
		{"unavailable", "unavailable", "unavailable", http.StatusServiceUnavailable, false},
		{"internal", "internal", "internal", http.StatusInternalServerError, false},
		{"credential reflected in error body", "unavailable", "invalid_response", http.StatusServiceUnavailable, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture.mu.Lock()
			fixture.serverListResponse = func(w http.ResponseWriter, r *http.Request) {
				bearer, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
				if bearer == "" || bearer != wantBearer {
					t.Error("UI read omitted the saved fixture credential")
				}
				diagnostic := integrationRawCanary + " " + fixture.credentialFile
				if test.reflectBearer {
					diagnostic += " " + bearer
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Upstream-Fixture-Token", bearer)
				w.WriteHeader(test.status)
				_ = json.NewEncoder(w).Encode(adminv1.Error{
					Version: "v1", Code: test.upstreamCode, SuggestedAction: diagnostic,
				})
			}
			fixture.mu.Unlock()

			for _, method := range []string{http.MethodGet, http.MethodHead} {
				before := len(fixture.snapshot())
				status, headers, body := uiRequest(t, method, url, "")
				if status != http.StatusBadGateway {
					t.Fatalf("%s returned %d, want 502", method, status)
				}
				requests := fixture.snapshot()[before:]
				if len(requests) != 1 || requests[0] != "GET /v1/servers" {
					t.Fatalf("%s did not make exactly one GET /v1/servers request", method)
				}
				response := body + fmt.Sprint(headers)
				fixture.assertSafe(t, response)
				if strings.Contains(response, fixture.credentialFile) {
					t.Fatal("UI error response exposed the credential file path")
				}
				assertUIHeaders(t, headers)
				if method == http.MethodHead {
					if body != "" {
						t.Fatal("HEAD error wrote a body")
					}
					continue
				}
				if !strings.Contains(body, "Error: "+test.wantCode+"</p>") || !strings.Contains(body, "arcadectl server status") {
					t.Fatalf("API failure lost code %q or recovery guidance", test.wantCode)
				}
				assertUIErrorDocument(t, body)
			}
		})
	}
}

func assertUIErrorDocument(t *testing.T, body string) {
	t.Helper()
	document, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	h1, main, skip, alert, english := 0, false, false, false, false
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode {
			if node.Data == "h1" {
				h1++
			}
			for _, attr := range node.Attr {
				english = english || node.Data == "html" && attr.Key == "lang" && attr.Val == "en"
				if node.Data == "html" && attr.Key == "lang" && attr.Val != "en" {
					t.Error("wrong language")
				}
				main = main || node.Data == "main" && attr.Key == "id" && attr.Val == "main-content"
				skip = skip || node.Data == "a" && attr.Key == "href" && attr.Val == "#main-content"
				alert = alert || attr.Key == "role" && attr.Val == "alert"
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(document)
	if h1 != 1 || !main || !skip || !alert || !english {
		t.Fatal("error page lost accessible structure")
	}
}

func TestUIRejectsNonLiteralOrNonLoopbackAddressesBeforeContextAccess(t *testing.T) {
	for _, address := range []string{"0.0.0.0:0", "[::]:0", "192.0.2.1:0", "localhost:0", ":0", "127.0.0.1", "127.0.0.1:-1", "127.0.0.1:65536", "127.0.0.1:http", "127.0.0.1:", "[::1%lo]:0", "127.0.0.1:80", "127.0.0.1:080", "[::1]:80"} {
		t.Run(address, func(t *testing.T) {
			var out, stderr bytes.Buffer
			code := cli.Run(context.Background(), []string{"--output", "json", "ui", "--listen", address}, cli.Options{Out: &out, Err: &stderr, ConfigDir: "/unavailable", StateDir: "/unavailable"})
			if code != 2 || out.Len() != 0 || !strings.Contains(stderr.String(), `"code":"invalid_arguments"`) {
				t.Fatal("unsafe listener did not fail before context access/binding")
			}
		})
	}
}
