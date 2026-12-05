// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestUIReceiptRequestsRequireExactHostAndOriginFormPath(t *testing.T) {
	fixture := newUIFixture(t)
	code, output, stderr := fixture.run(t, "--context", "ui-fixture", "--output", "json", "--no-wait", "server", "stop", "factory")
	if code != 0 || stderr != "" {
		t.Fatal("receipt setup failed")
	}
	id := integrationField(t, output, "operationID")
	endpoint, err := url.Parse(fixture.start(t, false))
	if err != nil {
		t.Fatal(err)
	}
	origin := endpoint.Scheme + "://" + endpoint.Host
	mutations := fixture.mutationCount()

	for _, route := range []struct{ name, path, escapedPath string }{
		{"list", "/operations", "/oper%61tions"},
		{"receipt", "/operations/" + id, "/operations/%61" + strings.TrimPrefix(id, "a")},
	} {
		t.Run(route.name, func(t *testing.T) {
			for _, test := range []struct {
				name, method, target, host string
				wantStatus                 int
				wantError                  string
			}{
				{"canonical HEAD", http.MethodHead, route.path, endpoint.Host, http.StatusOK, ""},
				{"same authority in absolute form", http.MethodGet, origin + route.path, endpoint.Host, http.StatusForbidden, "invalid_host"},
				{"Host missing bound port", http.MethodGet, route.path, endpoint.Hostname(), http.StatusForbidden, "invalid_host"},
				{"escaped spelling", http.MethodGet, route.escapedPath, endpoint.Host, http.StatusNotFound, "not_found"},
				{"empty query", http.MethodGet, route.path + "?", endpoint.Host, http.StatusNotFound, "not_found"},
				{"nonempty query", http.MethodGet, route.path + "?view=status", endpoint.Host, http.StatusNotFound, "not_found"},
				{"API path", http.MethodGet, "/v1" + route.path, endpoint.Host, http.StatusNotFound, "not_found"},
				{"non-read method", http.MethodPost, route.path, endpoint.Host, http.StatusMethodNotAllowed, "method_not_allowed"},
			} {
				t.Run(test.name, func(t *testing.T) {
					before := len(fixture.snapshot())
					status, headers, body := sendReceiptRequestTarget(t, endpoint.Host, test.method, test.target, test.host)
					if status != test.wantStatus {
						t.Errorf("status = %d, want %d", status, test.wantStatus)
					}
					var wantReads []string
					if test.wantStatus == http.StatusOK {
						wantReads = []string{http.MethodGet + " /v1" + route.path}
					}
					if reads := fixture.snapshot()[before:]; !slices.Equal(reads, wantReads) {
						t.Errorf("upstream requests = %q, want %q", reads, wantReads)
					}
					assertUIHeaders(t, headers)
					fixture.assertSafe(t, body+fmt.Sprint(headers))
					if headers.Get("Location") != "" {
						t.Error("local request unexpectedly redirected")
					}
					if test.wantStatus == http.StatusMethodNotAllowed && headers.Get("Allow") != "GET, HEAD" {
						t.Error("method rejection did not advertise GET and HEAD")
					}
					if test.wantError != "" {
						assertReceiptErrorRecovery(t, body, test.wantError)
					} else if body != "" {
						t.Error("HEAD returned a body")
					}
				})
			}
		})
	}
	if fixture.mutationCount() != mutations {
		t.Error("receipt navigation changed the upstream mutation count")
	}
}

// Send the target as written so the client cannot canonicalize its spelling or follow a redirect.
func sendReceiptRequestTarget(t *testing.T, address, method, target, host string) (int, http.Header, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", method, target, host); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: method})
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
