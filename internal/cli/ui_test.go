// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gobha-me/arcadectl/internal/cli"
)

func TestUIRejectsUnsafeListen(t *testing.T) {
	cmd, _, err := cli.NewCommand(cli.Options{}).Find([]string{"ui"})
	if err != nil || cmd.Name() != "ui" {
		t.Fatal("missing ui command")
	}
	for _, addr := range []string{"0.0.0.0:0", "[::]:0", "192.0.2.1:80", ":0", "localhost:0"} {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		var out, stderr strings.Builder
		code := cli.Run(ctx, []string{"ui", "--listen", addr}, cli.Options{ConfigDir: t.TempDir(), StateDir: t.TempDir(), Out: &out, Err: &stderr})
		cancel()
		if code != 2 || !strings.Contains(stderr.String(), "invalid_arguments") || out.Len() != 0 {
			t.Errorf("listen %q: expected invalid_arguments before opening context or listener, got %d", addr, code)
		}
	}
}

func TestUI(t *testing.T) {
	t.Run("human", func(t *testing.T) { testUI(t, false) })
	t.Run("json", func(t *testing.T) { testUI(t, true) })
}

func testUI(t *testing.T, jsonOutput bool) {
	t.Helper()
	args := []string{"ui"}
	if jsonOutput {
		args = append(args, "--output", "json")
	}
	f := newIntegrationFixture(t)
	f.mu.Lock()
	f.requests = nil // Exclude the fixture's login.
	f.mu.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	reader, writer := io.Pipe()
	done := make(chan int, 1)
	go func() {
		defer writer.Close()
		done <- cli.Run(ctx, args, cli.Options{ConfigDir: f.config, StateDir: f.state, Out: writer, Err: io.Discard})
	}()
	t.Cleanup(func() {
		cancel()
		reader.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("UI did not stop")
		}
	})
	line, err := bufio.NewReader(reader).ReadString('\n')
	if err != nil {
		t.Fatalf("read UI URL: %v", err)
	}
	url := strings.TrimSpace(line)
	f.assertSafe(t, url)
	if jsonOutput {
		var startup map[string]string
		if err := json.Unmarshal([]byte(line), &startup); err != nil || len(startup) != 2 || startup["version"] != "v1" {
			t.Fatal("expected a v1 JSON startup record with the listener URL")
		}
		url = startup["url"]
	}
	if !strings.HasPrefix(url, "http://127.0.0.1:") {
		t.Fatal("expected a loopback URL")
	}
	url = strings.TrimSuffix(url, "/")
	f.mu.Lock()
	if !slices.Equal(f.requests, []string{"GET /v1/auth/self"}) {
		t.Error("expected only the saved context identity check at startup")
	}
	f.requests = nil
	f.mu.Unlock()
	client := &http.Client{Timeout: 5 * time.Second}
	check := func(method, path, host string, status int) string {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.URL.Path = path
		if host != "" {
			req.Host = host
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		contents := fmt.Sprint(resp.Header) + string(body)
		f.assertSafe(t, contents)
		if strings.Contains(contents, f.credentialFile) {
			t.Fatal("credential path leaked")
		}
		if resp.StatusCode != status {
			t.Errorf("%s %s host %q: got %d, want %d", method, path, host, resp.StatusCode, status)
		}
		for key, want := range map[string]string{
			"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
			"X-Content-Type-Options":  "nosniff",
			"Referrer-Policy":         "no-referrer",
			"Cache-Control":           "no-store",
		} {
			if resp.Header.Get(key) != want {
				t.Errorf("%s %s: incorrect %s", method, path, key)
			}
		}
		return string(body)
	}
	for _, method := range []string{"POST", "PUT", "DELETE", "OPTIONS"} {
		check(method, "/", "", 405)
	}
	check("OPTIONS", "*", "", 405)
	check("OPTIONS", "*", "example.org", 403)
	check("GET", "*", "", 404)
	for _, path := range []string{"/v1/servers", "/x"} {
		check("GET", path, "", 404)
	}
	check("GET", "/", "example.org", 403)
	check("GET", "/", "127.0.0.1:0", 403)
	f.mu.Lock()
	count := len(f.requests)
	f.mu.Unlock()
	if count != 0 {
		t.Fatalf("rejected requests made %d API calls", count)
	}
	if body := check("GET", "/", "", 200); !strings.Contains(body, "<td>factory</td>") {
		t.Error("missing server row")
	}
	if body := check("HEAD", "/", "", 200); body != "" {
		t.Error("HEAD returned content")
	}
	// The client rejects reflected credentials before decoding the API error.
	for _, tc := range []struct {
		action, wantCode string
	}{
		{integrationRawCanary + " " + f.credentialFile, "unavailable"},
		{integrationRawCanary + " " + f.auth.credential.Token + " " + f.credentialFile, "invalid_response"},
	} {
		f.mu.Lock()
		f.listFailure = tc.action
		f.mu.Unlock()
		body := check("GET", "/", "", 502)
		for _, part := range []string{"<main>", "<h1>", "<code>" + tc.wantCode + "</code>", "Check the API"} {
			if !strings.Contains(body, part) {
				t.Errorf("%s error page missing %q", tc.wantCode, part)
			}
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Equal(f.requests, []string{"GET /v1/servers", "GET /v1/servers", "GET /v1/servers", "GET /v1/servers"}) {
		t.Error("expected one GET /v1/servers per accepted request and no other calls")
	}
}
