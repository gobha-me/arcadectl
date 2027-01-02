// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/adminclient"
)

type saveRemovalFixture struct {
	saveListFixture
	remove func(string, string, string, string) (string, error)
}

func (f saveRemovalFixture) RemoveSave(_ context.Context, server, save, etag, key string) (string, error) {
	return f.remove(server, save, etag, key)
}

func TestSaveRemovalFormRequiresExactConfirmationAndPreservesRetry(t *testing.T) {
	const etag = `"server:original:7"`
	const name = "world save.zip"
	var key string
	var calls int
	var upstream error
	fixture := saveRemovalFixture{
		saveListFixture: saveListFixture{
			readFunc: func(_ context.Context, path string, out any) (string, error) {
				if path != "/v1/servers/factory" {
					t.Fatalf("unexpected read %q", path)
				}
				*out.(*adminv1.Server) = adminv1.Server{Name: "factory", Game: "factorio",
					DesiredState: "Stopped", Phase: "Stopped", Generation: 7, ObservedGeneration: 7}
				return etag, nil
			},
			saves: func(_ context.Context, _, _ string) (adminv1.SaveList, error) {
				return adminv1.SaveList{Version: "v1", Items: []adminv1.SaveListItem{{Name: name}}}, nil
			},
		},
		remove: func(server, save, currentETag, currentKey string) (string, error) {
			calls++
			if server != "factory" || save != name || currentETag != etag || currentKey == "" {
				t.Fatalf("incorrect removal target or missing key: %q %q %q", server, save, currentETag)
			}
			if key != "" && key != currentKey {
				t.Fatal("retry changed the idempotency key")
			}
			key = currentKey
			return uiTestReceipt, upstream
		},
	}
	handler := testHandler(t, fixture, uiTestHost)
	token, cookie := loadForm(t, handler, "/servers/factory", removeSaveAction, nil)
	post := func(confirmation string) *httptest.ResponseRecorder {
		t.Helper()
		values := url.Values{"form": {token}, "confirm": {confirmation}}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, formPost(removeSaveAction, values.Encode(), cookie))
		return response
	}
	if response := post("world"); response.Code != http.StatusBadRequest || calls != 0 {
		t.Fatalf("wrong confirmation: %d, submissions %d", response.Code, calls)
	}
	upstream = &adminclient.Error{Code: "commit_unknown", OperationID: uiTestReceipt, Ambiguous: true}
	response := post(name)
	if response.Code != http.StatusServiceUnavailable || calls != 1 ||
		extractForm(t, response.Body.String(), removeSaveAction) != token {
		t.Fatalf("uncertain removal: %d, submissions %d", response.Code, calls)
	}
	upstream = nil
	response = post(name)
	if response.Code != http.StatusAccepted || calls != 2 || !strings.Contains(response.Body.String(), uiTestReceipt) ||
		!strings.Contains(response.Body.String(), "Save removal accepted") {
		t.Fatalf("accepted removal: %d, submissions %d", response.Code, calls)
	}
}

func TestSaveRemovalFormWaitsForObservedStop(t *testing.T) {
	for _, test := range []struct {
		name, phase, desired string
		observed             int64
	}{
		{"running", "Ready", "Running", 8},
		{"stopping", "Stopping", "Stopped", 8},
		{"stale stopped observation", "Stopped", "Stopped", 7},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := saveRemovalFixture{saveListFixture: saveListFixture{
				readFunc: func(_ context.Context, _ string, out any) (string, error) {
					*out.(*adminv1.Server) = adminv1.Server{Name: "factory", Game: "factorio",
						Phase: test.phase, DesiredState: test.desired, Generation: 8, ObservedGeneration: test.observed}
					return `"server:original:8"`, nil
				},
				saves: func(context.Context, string, string) (adminv1.SaveList, error) {
					return adminv1.SaveList{Version: "v1", Items: []adminv1.SaveListItem{{Name: "world.zip"}}}, nil
				},
			}}
			response := httptest.NewRecorder()
			testHandler(t, fixture, uiTestHost).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://"+uiTestHost+"/servers/factory", nil))
			text := response.Body.String()
			if response.Code != http.StatusOK || strings.Contains(text, "/actions/remove-save") ||
				!strings.Contains(text, "Stop this server before removing a save.") {
				t.Fatalf("incorrect controls for %s: %d", test.name, response.Code)
			}
		})
	}
}
