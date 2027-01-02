// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/saveworker"
)

const saveListPath = "/v1/servers/factory/saves"

func TestSaveListRejectsChangedSnapshotIdentity(t *testing.T) {
	server, _, _ := testBoundary(t)
	releases := 0
	if err := server.RegisterSaveList(func(context.Context, string, string) (SaveListSnapshot, error) {
		return SaveListSnapshot{Release: func() error { releases++; return nil }}, nil
	}); err != nil {
		t.Fatal(err)
	}
	request := authorizedRequest(http.MethodGet, saveListPath)
	request.Header.Set("If-Match", "\"server:original:7\"")
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusPreconditionFailed || releases != 1 {
		t.Fatalf("changed snapshot: status = %d, releases = %d", response.Code, releases)
	}
}

func TestSaveListAuthorizesAndValidatesBeforeAcquisition(t *testing.T) {
	server, auth, audit := testBoundary(t)
	if err := server.RegisterSaveList(func(context.Context, string, string) (SaveListSnapshot, error) {
		t.Fatal("request reached snapshot acquisition")
		return SaveListSnapshot{}, nil
	}); err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		writer  *httptest.ResponseRecorder
		request *http.Request
		status  int
	}{
		{httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, saveListPath, nil), http.StatusUnauthorized},
		{httptest.NewRecorder(), authorizedRequest(http.MethodGet, "/v1/servers/Invalid/saves"), http.StatusBadRequest},
		{httptest.NewRecorder(), authorizedRequest(http.MethodHead, saveListPath), http.StatusMethodNotAllowed},
	} {
		server.ServeHTTP(test.writer, test.request)
		if test.writer.Code != test.status {
			t.Fatalf("response = %d; want %d", test.writer.Code, test.status)
		}
	}
	auth.principal.Roles = nil
	noRole := httptest.NewRecorder()
	server.ServeHTTP(noRole, authorizedRequest(http.MethodGet, saveListPath))
	if noRole.Code != http.StatusForbidden || audit.events[len(audit.events)-1].Action != ActionSaveList {
		t.Fatalf("role denial: %d, %v", noRole.Code, audit.events)
	}
}

func TestSaveListReturnsSnapshotMetadataOnlyAfterRelease(t *testing.T) {
	for _, populated := range []bool{false, true} {
		t.Run(map[bool]string{false: "empty", true: "populated"}[populated], func(t *testing.T) {
			server, _, _ := testBoundary(t)
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = root.Close() })
			want := []adminv1.SaveListItem{}
			if populated {
				for filename, data := range map[string]string{"b.zip": "bbb", "a.zip": "", ".hold": "hidden"} {
					if err := root.WriteFile(filename, []byte(data), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				want = []adminv1.SaveListItem{{Name: "a.zip", Bytes: 0}, {Name: "b.zip", Bytes: 3}}
			}

			writer := httptest.NewRecorder()
			releases := 0
			if err := server.RegisterSaveList(func(_ context.Context, namespace, name string) (SaveListSnapshot, error) {
				if namespace != "arcadectl-system" || name != "factory" {
					t.Fatalf("wrong target: %q %q", namespace, name)
				}
				return SaveListSnapshot{Root: root, ServerUID: "original", ServerGeneration: 7, Release: func() error {
					releases++
					if writer.Body.Len() != 0 || writer.Header().Get("Content-Type") != "" {
						t.Fatal("response was committed before snapshot release")
					}
					return nil
				}}, nil
			}); err != nil {
				t.Fatal(err)
			}
			request := authorizedRequest(http.MethodGet, saveListPath)
			const serverETag = "\"server:original:7\""
			request.Header.Set("If-Match", serverETag)
			server.ServeHTTP(writer, request)
			if writer.Header().Get(adminv1.SaveServerETagHeader) != serverETag {
				t.Fatal("matched snapshot identity was not confirmed")
			}

			var got adminv1.SaveList
			if err := json.Unmarshal(writer.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if writer.Code != http.StatusOK || releases != 1 || got.Version != "v1" || !reflect.DeepEqual(got.Items, want) {
				t.Fatalf("wrong snapshot response: %+v, status %d and %d releases", got, writer.Code, releases)
			}
		})
	}
}

func TestSaveListNeverReturnsMetadataWhenReleaseFails(t *testing.T) {
	server, _, audit := testBoundary(t)
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	if err := root.WriteFile("world.zip", []byte("archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	releases := 0
	releaseErr := errors.New("raw snapshot failure")
	if err := server.RegisterSaveList(func(context.Context, string, string) (SaveListSnapshot, error) {
		return SaveListSnapshot{Root: root, Release: func() error {
			releases++
			return releaseErr
		}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	writer := httptest.NewRecorder()
	server.ServeHTTP(writer, authorizedRequest(http.MethodGet, saveListPath))
	event := audit.events[len(audit.events)-1]
	if writer.Code != http.StatusServiceUnavailable || releases != 1 ||
		strings.Contains(writer.Body.String(), "world.zip") || strings.Contains(writer.Body.String(), "raw snapshot failure") ||
		event.Outcome != "unavailable" {
		t.Fatalf("incorrect release failure response: %d, %q, releases %d, audit %+v", writer.Code, writer.Body.String(), releases, event)
	}
}

func TestReadSaveListSnapshotRetainsEnumerationAndReleaseFailure(t *testing.T) {
	releaseErr := errors.New("release failed")
	releases := 0
	saves, err := readSaveListSnapshot(t.Context(), SaveListSnapshot{Release: func() error {
		releases++
		return releaseErr
	}})
	if !errors.Is(err, saveworker.ErrInput) || !errors.Is(err, releaseErr) || releases != 1 || saves != nil {
		t.Fatalf("lost an enumeration or release failure: %v, releases=%d, saves=%v", err, releases, saves)
	}
}
