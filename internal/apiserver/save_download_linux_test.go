// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/saveworker"
)

const saveDownloadPath = "/v1/servers/factory/saves/world.zip/download"

func TestSaveDownloadRejectsSnapshotOutsideServerPrecondition(t *testing.T) {
	server, _, _ := testBoundary(t)
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	const archive = "archive from another server generation"
	if err := root.WriteFile("world.zip", []byte(archive), 0o600); err != nil {
		t.Fatal(err)
	}
	releases := 0
	if err := server.RegisterSaveDownload(func(context.Context, string, string, string) (SaveDownloadSnapshot, error) {
		return SaveDownloadSnapshot{
			Root: root, Selection: saveworker.FrozenSaveSelection{Name: "world.zip", Origin: saveworker.PreexistingSaveOrigin},
			Release: func() error { releases++; return nil },
		}, nil
	}); err != nil {
		t.Fatal(err)
	}
	request := authorizedRequest(http.MethodGet, saveDownloadPath)
	request.Header.Set("If-Match", "\"server:original:7\"")
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusPreconditionFailed || releases != 1 ||
		strings.Contains(response.Body.String(), archive) || response.Header().Get("Content-Disposition") != "" {
		t.Fatalf("changed snapshot produced status %d with %d releases", response.Code, releases)
	}
}

func TestSaveDownloadAuthorizesBeforeAcquiringSnapshot(t *testing.T) {
	server, auth, audit := testBoundary(t)
	if err := server.RegisterSaveDownload(func(context.Context, string, string, string) (SaveDownloadSnapshot, error) {
		t.Fatal("non-authorized request reached snapshot acquisition")
		return SaveDownloadSnapshot{}, nil
	}); err != nil {
		t.Fatal(err)
	}

	noCredential := httptest.NewRecorder()
	server.ServeHTTP(noCredential, httptest.NewRequest(http.MethodGet, saveDownloadPath, nil))
	if noCredential.Code != http.StatusUnauthorized {
		t.Fatalf("missing credential: %d", noCredential.Code)
	}
	auth.principal.Roles = nil
	noRole := httptest.NewRecorder()
	server.ServeHTTP(noRole, authorizedRequest(http.MethodGet, saveDownloadPath))
	if noRole.Code != http.StatusForbidden || audit.events[len(audit.events)-1].Action != ActionSaveDownload {
		t.Fatalf("role denial: %d, %v", noRole.Code, audit.events)
	}
}

func TestSaveDownloadStreamsAuthorizedSnapshotAndAuditsCleanupFailure(t *testing.T) {
	server, _, audit := testBoundary(t)
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	const body = "synthetic archive bytes"
	if err := root.WriteFile("world.zip", []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	releases := 0
	if err := server.RegisterSaveDownload(func(_ context.Context, namespace, name, save string) (SaveDownloadSnapshot, error) {
		if namespace != "arcadectl-system" || name != "factory" || save != "world.zip" {
			t.Fatalf("incorrect server or archive passed to acquisition: %q %q %q", namespace, name, save)
		}
		return SaveDownloadSnapshot{
			Root:             root,
			ServerUID:        "original",
			ServerGeneration: 7,
			Selection:        saveworker.FrozenSaveSelection{Name: save, Origin: saveworker.PreexistingSaveOrigin},
			Release: func() error {
				releases++
				return errors.New("raw cleanup error")
			},
		}, nil
	}); err != nil {
		t.Fatal(err)
	}

	writer := httptest.NewRecorder()
	request := authorizedRequest(http.MethodGet, saveDownloadPath)
	const serverETag = "\"server:original:7\""
	request.Header.Set("If-Match", serverETag)
	server.ServeHTTP(writer, request)
	if writer.Header().Get(adminv1.SaveServerETagHeader) != serverETag {
		t.Fatal("matched download identity was not confirmed")
	}
	if writer.Code != http.StatusOK || writer.Body.String() != body || releases != 1 {
		t.Fatalf("download returned %d, %q, with %d release calls", writer.Code, writer.Body.String(), releases)
	}
	event := audit.events[len(audit.events)-1]
	if event.Action != ActionSaveDownload || event.Outcome != "unavailable" || event.Status != http.StatusOK {
		t.Fatalf("incorrect committed outcome: %+v", event)
	}
}

func TestSaveDownloadRejectsMismatchedSnapshotBeforeCommittingArchive(t *testing.T) {
	server, _, _ := testBoundary(t)
	releases := 0
	if err := server.RegisterSaveDownload(func(context.Context, string, string, string) (SaveDownloadSnapshot, error) {
		return SaveDownloadSnapshot{
			Selection: saveworker.FrozenSaveSelection{Name: "different.zip", Origin: saveworker.PreexistingSaveOrigin},
			Release: func() error {
				releases++
				return errors.New("raw cleanup error")
			},
		}, nil
	}); err != nil {
		t.Fatal(err)
	}
	writer := httptest.NewRecorder()
	server.ServeHTTP(writer, authorizedRequest(http.MethodGet, saveDownloadPath))
	if writer.Code != http.StatusServiceUnavailable || writer.Header().Get("Content-Disposition") != "" ||
		releases != 1 || strings.Contains(writer.Body.String(), "raw cleanup error") {
		t.Fatalf("mismatch response: %d, %q, releases=%d", writer.Code, writer.Body.String(), releases)
	}
}

func TestSaveDownloadDoesNotAcquireForInvalidNamesOrHead(t *testing.T) {
	server, _, _ := testBoundary(t)
	if err := server.RegisterSaveDownload(func(context.Context, string, string, string) (SaveDownloadSnapshot, error) {
		t.Fatal("invalid request reached snapshot acquisition")
		return SaveDownloadSnapshot{}, nil
	}); err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		method string
		path   string
		status int
	}{
		{http.MethodGet, "/v1/servers/Invalid/saves/world.zip/download", http.StatusBadRequest},
		{http.MethodGet, "/v1/servers/factory/saves/.hidden.zip/download", http.StatusBadRequest},
		{http.MethodGet, saveDownloadPath + "?source=other", http.StatusBadRequest},
		{http.MethodHead, saveDownloadPath, http.StatusMethodNotAllowed},
	} {
		writer := httptest.NewRecorder()
		server.ServeHTTP(writer, authorizedRequest(test.method, test.path))
		if writer.Code != test.status {
			t.Fatalf("%s %s: got %d, want %d", test.method, test.path, writer.Code, test.status)
		}
	}
}
