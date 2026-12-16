// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"context"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gobha-me/arcadectl/internal/cli"
)

type uiRequestLog struct {
	mu       sync.Mutex
	requests []string
}

func (log *uiRequestLog) snapshot() []string {
	log.mu.Lock()
	defer log.mu.Unlock()
	return append([]string(nil), log.requests...)
}

type uiURLWriter struct{ urls chan string }

func (writer uiURLWriter) Write(value []byte) (int, error) {
	select {
	case writer.urls <- strings.TrimSpace(string(value)):
	default:
	}
	return len(value), nil
}

func startUI(t *testing.T) (*integrationFixture, string, *uiRequestLog) {
	t.Helper()
	fixture := newIntegrationFixture(t)
	log := &uiRequestLog{}
	// Reuse the real TLS administrator fixture's API, credential and state.
	// Only its API dependency gets a request recorder; the CLI and UI are real.
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.mu.Lock()
		log.requests = append(log.requests, r.Method+" "+r.URL.Path)
		log.mu.Unlock()
		fixture.server.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(api.Close)
	if err := os.WriteFile(fixture.caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	code, _, _ := fixture.run(t, "login", "ui", "--api", api.URL, "--ca-file", fixture.caFile, "--credential-file", fixture.credentialFile)
	if code != 0 {
		t.Fatalf("UI fixture login exit %d", code)
	}
	ctx, cancel := context.WithCancel(context.Background())
	urls := make(chan string, 1)
	done := make(chan int, 1)
	var stderr bytes.Buffer
	go func() {
		done <- cli.Run(ctx, []string{"--context", "ui", "ui"}, cli.Options{Out: uiURLWriter{urls}, Err: &stderr, ConfigDir: fixture.config, StateDir: fixture.state})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case code := <-done:
			if code != 130 {
				t.Errorf("UI cancellation exit %d, want 130", code)
			}
			fixture.assertSafe(t, stderr.String())
		case <-time.After(5 * time.Second):
			t.Error("UI did not stop after cancellation")
		}
	})
	select {
	case address := <-urls:
		parsed, err := url.Parse(address)
		if err != nil || parsed.Scheme != "http" || parsed.Hostname() != "127.0.0.1" || parsed.Port() == "" || parsed.Port() == "0" {
			t.Fatal("UI did not print its actual loopback URL")
		}
		// CLI startup, like server status, verifies GET /v1/auth/self.
		// From this checkpoint onward the browser may cause only list reads.
		requests := log.snapshot()
		if len(requests) != 2 || requests[0] != "GET /v1/auth/self" || requests[1] != "GET /v1/auth/self" {
			t.Fatalf("startup failed to verify the saved context: %v", requests)
		}
		log.mu.Lock()
		log.requests = nil
		log.mu.Unlock()
		return fixture, strings.TrimSuffix(address, "/"), log
	case <-time.After(5 * time.Second):
		t.Fatal("UI did not announce its listener")
	}
	return nil, "", nil
}

func uiRequest(t *testing.T, fixture *integrationFixture, method, address, host string) (int, http.Header, string) {
	t.Helper()
	request, err := http.NewRequest(method, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	if host != "" {
		request.Host = host
	}
	transport := &http.Transport{Proxy: nil}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil {
		t.Fatal("could not read UI response")
	}
	fixture.assertSafe(t, string(body)+response.Header.Get("Authorization"))
	var public strings.Builder
	public.Write(body)
	for _, values := range response.Header {
		fixture.assertSafe(t, strings.Join(values, " "))
		public.WriteString(strings.Join(values, " "))
	}
	for _, path := range []string{fixture.config, fixture.state, fixture.caFile, fixture.credentialFile} {
		if strings.Contains(public.String(), path) {
			t.Fatal("UI exposed a saved context path")
		}
	}
	wantHeaders := map[string]string{
		"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "no-referrer",
		"Cache-Control":           "no-store",
	}
	for name, want := range wantHeaders {
		if response.Header.Get(name) != want {
			t.Errorf("%s = %q, want %q", name, response.Header.Get(name), want)
		}
	}
	return response.StatusCode, response.Header, string(body)
}

func TestUIRealCLIReadOnlyStatus(t *testing.T) {
	fixture, address, log := startUI(t)
	status, headers, body := uiRequest(t, fixture, "GET", address+"/", "")
	if status != 200 || !strings.HasPrefix(headers.Get("Content-Type"), "text/html") || !strings.Contains(body, "factory") || !strings.Contains(body, "<main") {
		t.Fatalf("status page missing: status=%d", status)
	}
	status, _, body = uiRequest(t, fixture, "HEAD", address+"/", "")
	if status != 200 || body != "" {
		t.Fatal("HEAD must return successful status without a response body")
	}
	requests := log.snapshot()
	if len(requests) != 2 {
		t.Fatalf("list requests = %v", requests)
	}
	for _, request := range requests {
		if request != "GET /v1/servers" {
			t.Fatalf("UI caused an unexpected API request: %s", request)
		}
	}
}

func TestUIRefusesMethodsPathsAndForeignHostsBeforeAPI(t *testing.T) {
	fixture, address, log := startUI(t)
	for _, method := range []string{"POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE"} {
		status, _, _ := uiRequest(t, fixture, method, address+"/", "")
		if status != http.StatusMethodNotAllowed {
			t.Errorf("%s status=%d, want 405", method, status)
		}
	}
	for _, path := range []string{"/v1/servers", "/x", "//", "/%2e"} {
		status, _, _ := uiRequest(t, fixture, "GET", address+path, "")
		if status != http.StatusNotFound {
			t.Errorf("%s status=%d, want 404", path, status)
		}
	}
	parsed, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"attacker.invalid", net.JoinHostPort("localhost", parsed.Port()), net.JoinHostPort("127.0.0.2", parsed.Port()), parsed.Hostname()} {
		status, _, _ := uiRequest(t, fixture, "GET", address+"/", host)
		if status != http.StatusForbidden {
			t.Errorf("foreign Host status=%d, want 403", status)
		}
	}
	if requests := log.snapshot(); len(requests) != 0 {
		t.Fatalf("rejected UI request reached API: %v", requests)
	}
}

func TestUIAPIErrorIsAccessibleAndNeverExposesCredential(t *testing.T) {
	fixture, address, log := startUI(t)
	fixture.auth.mu.Lock()
	fixture.auth.credential.Token = "REVOKED-DEPENDENCY-TOKEN"
	fixture.auth.mu.Unlock()
	status, _, body := uiRequest(t, fixture, "GET", address+"/", "")
	if status != http.StatusBadGateway || !strings.Contains(body, "unauthenticated") || !strings.Contains(body, "<html lang=\"en\"") || !strings.Contains(body, "<main") || !strings.Contains(body, "<h1>") || !strings.Contains(body, "Check the trusted context") {
		t.Fatalf("missing safe accessible API error: status=%d", status)
	}
	if requests := log.snapshot(); len(requests) != 1 || requests[0] != "GET /v1/servers" {
		t.Fatalf("error page caused unexpected API requests: %v", requests)
	}
}

func TestUIRejectsNonLoopbackBeforeContextOrBinding(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"0.0.0.0:" + port, "0.0.0.0:0", "[::]:0", ":0", "localhost:0", "attacker.invalid:0", "192.0.2.1:0", "127.0.0.1:-1", "127.0.0.1:65536", "127.0.0.1:http"} {
		var out, stderr bytes.Buffer
		code := cli.Run(context.Background(), []string{"--output", "json", "ui", "--listen", address}, cli.Options{Out: &out, Err: &stderr, ConfigDir: t.TempDir(), StateDir: t.TempDir()})
		if code != 2 || out.Len() != 0 || !strings.Contains(stderr.String(), `"code":"invalid_arguments"`) {
			t.Errorf("unsafe listen address did not fail before context/binding: exit=%d", code)
		}
	}
}
