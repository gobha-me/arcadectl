// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/adminclient"
)

type readFunc func(context.Context, string, any) (string, error)

func (read readFunc) Read(ctx context.Context, path string, out any) (string, error) {
	return read(ctx, path, out)
}

func (readFunc) Submit(context.Context, string, []byte, string, adminclient.Conditional) (adminv1.Operation, error) {
	panic("unexpected upstream mutation")
}

func testHandler(t *testing.T, client AdminClient, host string) http.Handler {
	t.Helper()
	handler, err := NewHandler(client, host)
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func TestHandlerServesFixedReadRoutes(t *testing.T) {
	tests := []struct {
		method, route, apiPath, want string
	}{
		{http.MethodGet, "/?target=ignored", "/v1/servers", "&lt;server&gt;"},
		{http.MethodGet, "/operations", "/v1/operations", "sample-operation"},
		{http.MethodHead, "/operations", "/v1/operations", ""},
	}
	for _, tt := range tests {
		t.Run(tt.method+" "+tt.route, func(t *testing.T) {
			request := httptest.NewRequest(tt.method, tt.route, nil)
			calls := 0
			handler := testHandler(t, readFunc(func(ctx context.Context, path string, out any) (string, error) {
				calls++
				if ctx != request.Context() || path != tt.apiPath {
					t.Fatalf("unexpected read route %q or request context", path)
				}
				switch data := out.(type) {
				case *adminv1.ServerList:
					data.Items = []adminv1.Server{{Name: "<server>"}}
				case *adminv1.OperationList:
					data.Items = []adminv1.Operation{{OperationID: "sample-operation", PollURL: "hidden-upstream-value"}}
				default:
					t.Fatalf("unexpected read type %T", out)
				}
				return "", nil
			}), "example.com")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusOK || calls != 1 {
				t.Fatalf("status = %d, upstream calls = %d", response.Code, calls)
			}
			if response.Header().Get("Content-Type") != "text/html; charset=utf-8" ||
				response.Header().Get("Cache-Control") != "no-store" ||
				response.Header().Get("Referrer-Policy") != "same-origin" ||
				!strings.Contains(response.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
				t.Fatalf("unexpected response headers %v", response.Header())
			}
			body := response.Body.String()
			if strings.Contains(body, "hidden-upstream-value") || !strings.Contains(body, tt.want) {
				t.Fatalf("unexpected body %q", body)
			}
			if tt.method == http.MethodHead && body != "" {
				t.Fatalf("HEAD body = %q", body)
			}
		})
	}
}

func TestHandlerRejectsUnknownRoutesAndMethods(t *testing.T) {
	handler := testHandler(t, readFunc(func(context.Context, string, any) (string, error) {
		t.Fatal("unexpected upstream read")
		return "", nil
	}), "example.com")
	for _, tt := range []struct {
		method, path string
		status       int
	}{
		{http.MethodGet, "/example", http.StatusNotFound},
		{http.MethodPost, "/operations", http.StatusMethodNotAllowed},
		{http.MethodPost, "/", http.StatusMethodNotAllowed},
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(tt.method, tt.path, nil))
		if response.Code != tt.status {
			t.Errorf("%s %s status = %d, want %d", tt.method, tt.path, response.Code, tt.status)
		}
	}
}

func TestHandlerDoesNotDiscloseUpstreamErrors(t *testing.T) {
	handler := testHandler(t, readFunc(func(context.Context, string, any) (string, error) {
		return "", errors.New("private upstream failure")
	}), "example.com")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if response.Code != http.StatusBadGateway || strings.Contains(response.Body.String(), "private upstream failure") {
		t.Fatalf("status = %d, body = %q", response.Code, response.Body.String())
	}
}

func TestHandlerValidatesConfiguredAuthorityBeforeReading(t *testing.T) {
	const allowedHost = "ui.example.test:8080"
	tests := []struct {
		name, configured, authority string
		wantStatus                  int
		wantRead                    bool
	}{
		{"exact", allowedHost, allowedHost, http.StatusOK, true},
		{"wrong port", allowedHost, "ui.example.test:8081", http.StatusMisdirectedRequest, false},
		{"wrong host", allowedHost, "different.example.test:8080", http.StatusMisdirectedRequest, false},
		{"missing Host", allowedHost, "", http.StatusMisdirectedRequest, false},
		{"unconfigured", "", allowedHost, http.StatusMisdirectedRequest, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			read := false
			handler := testHandler(t, readFunc(func(context.Context, string, any) (string, error) {
				read = true
				return "", nil
			}), tt.configured)
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.Host = tt.authority
			request.Header.Set("X-Forwarded-Host", allowedHost)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != tt.wantStatus || read != tt.wantRead {
				t.Fatalf("status = %d, upstream read = %t", response.Code, read)
			}
		})
	}
}

func TestHandlerShowsCredentialUpdate(t *testing.T) {
	handler := testHandler(t, readFunc(func(context.Context, string, any) (string, error) {
		return "", adminclient.ErrUICredentialUpdating
	}), "example.com")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "credential is updating") {
		t.Fatalf("status = %d, body = %q", response.Code, response.Body.String())
	}
}
