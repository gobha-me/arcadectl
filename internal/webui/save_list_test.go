// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
)

type saveListFixture struct {
	readFunc
	saves func(context.Context, string, string) (adminv1.SaveList, error)
}

func (fixture saveListFixture) ReadSaveList(ctx context.Context, name, etag string) (adminv1.SaveList, error) {
	return fixture.saves(ctx, name, etag)
}

func TestServerDetailSaveList(t *testing.T) {
	for _, tt := range []struct {
		name, method, game, upstreamName, message string
		items                                     []adminv1.SaveListItem
		err                                       error
		readList                                  bool
	}{
		{"populated", "GET", "factorio", "factory", "world &amp; friends.zip", []adminv1.SaveListItem{{Name: "world & friends.zip", Bytes: 42}}, nil, true},
		{"empty", "GET", "factorio", "factory", "No saves found.", []adminv1.SaveListItem{}, nil, true},
		{"unavailable", "GET", "factorio", "factory", "Save list is temporarily unavailable.", nil, errors.New("private upstream message"), true},
		{"head", "HEAD", "factorio", "factory", "", nil, nil, false},
		{"other game", "GET", "another-game", "factory", "", nil, nil, false},
		{"different identity", "GET", "factorio", "replacement", "", nil, nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			request := httptest.NewRequest(tt.method, "/servers/factory", nil)
			var calls []string
			fixture := saveListFixture{
				readFunc: func(ctx context.Context, path string, out any) (string, error) {
					if ctx != request.Context() || path != "/v1/servers/factory" {
						t.Fatalf("unexpected status request %q", path)
					}
					calls = append(calls, "status")
					*out.(*adminv1.Server) = adminv1.Server{Name: tt.upstreamName, Game: tt.game, Phase: "Starting", DesiredState: "Stopped"}
					return "etag", nil
				},
				saves: func(ctx context.Context, name, etag string) (adminv1.SaveList, error) {
					if name != "factory" || etag != "etag" || ctx != request.Context() {
						t.Fatalf("unexpected save request %q", name)
					}
					calls = append(calls, "saves")
					return adminv1.SaveList{Version: "v1", Items: tt.items}, tt.err
				},
			}
			response := httptest.NewRecorder()
			testHandler(t, fixture, "example.com").ServeHTTP(response, request)
			expected := []string{"status"}
			if tt.readList {
				expected = append(expected, "saves")
			}
			body := response.Body.String()
			if response.Code != http.StatusOK || !slices.Equal(calls, expected) ||
				!strings.Contains(body, tt.message) || strings.Contains(body, "private upstream message") {
				t.Fatalf("status = %d, calls = %v, body = %q", response.Code, calls, body)
			}
			if tt.method == http.MethodHead && body != "" {
				t.Fatalf("HEAD body = %q", body)
			}
			if tt.method == http.MethodGet && !strings.Contains(body, "Starting") {
				t.Fatal("server status was lost")
			}
			if strings.Contains(body, "id=\"save-list-heading\"") != tt.readList {
				t.Fatal("unexpected saves section state")
			}
			if tt.name == "populated" && !strings.Contains(body, "42 bytes") {
				t.Fatal("save size was lost")
			}
		})
	}
}
