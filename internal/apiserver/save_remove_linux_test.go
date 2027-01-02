// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/operations"
	"github.com/gobha-me/arcadectl/internal/saveworker"
)

const saveRemovalPath = "/v1/servers/game/saves/world.zip"
const saveRemovalKey = "test-save-removal-key"
const saveRemovalETag = `"server:uid-game:7"`

func TestSaveRemovalDeniesBeforeAdmission(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*http.Request, *fakeAuthentication, *fakeAudit, *unreadBody)
		status int
	}{
		{"nonadmin", func(_ *http.Request, auth *fakeAuthentication, _ *fakeAudit, _ *unreadBody) {
			auth.principal.Roles = nil
		}, http.StatusForbidden},
		{"failed intent audit", func(_ *http.Request, _ *fakeAuthentication, audit *fakeAudit, _ *unreadBody) {
			audit.failAt = 1
		}, http.StatusServiceUnavailable},
		{"unexpected body", func(r *http.Request, _ *fakeAuthentication, _ *fakeAudit, body *unreadBody) {
			r.Body = body
		}, http.StatusBadRequest},
		{"duplicate key", func(r *http.Request, _ *fakeAuthentication, _ *fakeAudit, _ *unreadBody) {
			r.Header.Add("Idempotency-Key", saveRemovalKey)
		}, http.StatusBadRequest},
		{"invalid basename", func(r *http.Request, _ *fakeAuthentication, _ *fakeAudit, _ *unreadBody) {
			r.URL.Path = "/v1/servers/game/saves/world.txt"
		}, http.StatusBadRequest},
		{"missing identity", func(r *http.Request, _ *fakeAuthentication, _ *fakeAudit, _ *unreadBody) {
			r.Header.Del("If-Match")
		}, http.StatusPreconditionRequired},
		{"duplicate identity", func(r *http.Request, _ *fakeAuthentication, _ *fakeAudit, _ *unreadBody) {
			r.Header.Add("If-Match", saveRemovalETag)
		}, http.StatusBadRequest},
		{"unrelated identity type", func(r *http.Request, _ *fakeAuthentication, _ *fakeAudit, _ *unreadBody) {
			r.Header.Set("If-Match", `"operation:uid-game:7"`)
		}, http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, auth, audit := testBoundary(t)
			entered := false
			if err := server.RegisterSaveRemoval(func(context.Context, SaveMutationRequest) error {
				entered = true
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			request := authorizedRequest(http.MethodDelete, saveRemovalPath)
			request.Header.Set("Idempotency-Key", saveRemovalKey)
			request.Header.Set("If-Match", saveRemovalETag)
			body := &unreadBody{}
			test.change(request, auth, audit, body)
			response := httptest.NewRecorder()
			server.ServeHTTP(response, request)
			if response.Code != test.status || entered || body.reads != 0 {
				t.Fatalf("status %d, backend entered %v, body reads %d", response.Code, entered, body.reads)
			}
		})
	}
}

func TestSaveRemovalReturnsExactAdmissionOutcome(t *testing.T) {
	for _, test := range []struct {
		name      string
		err       error
		status    int
		code      string
		includeID bool
	}{
		{"admitted", nil, http.StatusAccepted, "", true},
		{"stale identity", ErrSaveTargetChanged, http.StatusPreconditionFailed, "precondition_failed", false},
		{"not stopped", ErrSaveRemovalRequiresStop, http.StatusConflict, "save_requires_stopped_server", false},
		{"conflicting replay", ErrSaveRemovalConflict, http.StatusConflict, "idempotency_conflict", true},
		{"uncertain cleanup", errors.Join(saveworker.ErrRemovalCleanupUnconfirmed, ErrSaveRemovalRequiresStop),
			http.StatusServiceUnavailable, "commit_unknown", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, auth, audit := testBoundary(t)
			id, err := operations.ReceiptName(server.namespace, auth.principal.ID, saveRemovalKey)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := operations.KeyDigest(server.namespace, auth.principal.ID, saveRemovalKey)
			if err != nil {
				t.Fatal(err)
			}
			entered := false
			if err := server.RegisterSaveRemoval(func(_ context.Context, intent SaveMutationRequest) error {
				entered = true
				if len(audit.events) != 1 || audit.events[0].Phase != "intent" || audit.events[0].Action != ActionSaveRemove {
					t.Fatalf("missing removal intent: %#v", audit.events)
				}
				if intent.Namespace != server.namespace || intent.ServerName != "game" || intent.SaveName != "world.zip" ||
					intent.OperationID != id || intent.KeyDigest != digest || intent.Principal.ID != auth.principal.ID ||
					intent.RequestID != audit.events[0].RequestID || !intent.AdmittedAt.Equal(testNow) ||
					intent.ExpectedServer != (operations.Precondition{Kind: "server", UID: "uid-game", Generation: 7}) {
					t.Fatalf("bad admission identity: %+v", intent)
				}
				return test.err
			}); err != nil {
				t.Fatal(err)
			}

			request := authorizedRequest(http.MethodDelete, saveRemovalPath)
			request.Header.Set("Idempotency-Key", saveRemovalKey)
			request.Header.Set("If-Match", saveRemovalETag)
			response := httptest.NewRecorder()
			server.ServeHTTP(response, request)
			if response.Code != test.status || !entered {
				t.Fatalf("status %d, backend entered %v: %s", response.Code, entered, response.Body)
			}
			var result adminv1.Error
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			wantID := ""
			if test.includeID {
				wantID = id
			}
			if result.Version != "v1" || result.Code != test.code || result.OperationID != wantID {
				t.Fatalf("unexpected removal response: %s", response.Body)
			}
		})
	}
}

func TestSaveRemovalRetryKeepsOperationIdentity(t *testing.T) {
	server, _, _ := testBoundary(t)
	var first SaveMutationRequest
	if err := server.RegisterSaveRemoval(func(_ context.Context, intent SaveMutationRequest) error {
		if first.OperationID == "" {
			first = intent
			return saveworker.ErrRemovalReceiptUnconfirmed
		}
		if intent.OperationID != first.OperationID || intent.KeyDigest != first.KeyDigest ||
			intent.Namespace != first.Namespace || intent.ServerName != first.ServerName || intent.SaveName != first.SaveName ||
			intent.RequestID == first.RequestID || intent.ExpectedServer != first.ExpectedServer {
			t.Fatalf("retry did not preserve intent with a new audit request: %+v", intent)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	for _, status := range []int{http.StatusServiceUnavailable, http.StatusAccepted} {
		request := authorizedRequest(http.MethodDelete, saveRemovalPath)
		request.Header.Set("Idempotency-Key", saveRemovalKey)
		request.Header.Set("If-Match", saveRemovalETag)
		response := httptest.NewRecorder()
		server.ServeHTTP(response, request)
		var result adminv1.Error
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if response.Code != status || first.OperationID == "" || result.OperationID != first.OperationID {
			t.Fatalf("expected status %d for exact operation, got %d: %s", status, response.Code, response.Body)
		}
	}
}

func TestSaveRemovalAdmissionAndListAcrossLocalCompletion(t *testing.T) {
	server, auth, _ := testBoundary(t)
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	upload, err := operations.ReceiptName(server.namespace, auth.principal.ID, saveUploadKey)
	if err != nil {
		t.Fatal(err)
	}
	const saveName = "world.zip"
	const archive = "PK\x03\x04archive"
	staged, err := saveworker.StageUpload(t.Context(), root, upload, saveName, strings.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	if err := saveworker.CompleteUpload(t.Context(), root, upload, staged, func(context.Context, string, saveworker.StagedUpload) error {
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if err := server.RegisterSaveList(func(context.Context, string, string) (SaveListSnapshot, error) {
		snapshot, err := os.OpenRoot(dir)
		if err != nil {
			return SaveListSnapshot{}, err
		}
		return SaveListSnapshot{Root: snapshot, Release: snapshot.Close}, nil
	}); err != nil {
		t.Fatal(err)
	}
	assertListed := func(want bool) {
		t.Helper()
		response := httptest.NewRecorder()
		server.ServeHTTP(response, authorizedRequest(http.MethodGet, "/v1/servers/game/saves"))
		var listing adminv1.SaveList
		if err := json.Unmarshal(response.Body.Bytes(), &listing); err != nil || response.Code != http.StatusOK {
			t.Fatalf("list returned %d: %s", response.Code, response.Body)
		}
		if want {
			if len(listing.Items) != 1 || listing.Items[0].Name != saveName || listing.Items[0].Bytes != int64(len(archive)) {
				t.Fatalf("missing exact public archive: %v", listing.Items)
			}
		} else if len(listing.Items) != 0 {
			t.Fatalf("public list exposed removal evidence: %v", listing.Items)
		}
	}
	assertListed(true)

	var admitted SaveMutationRequest
	if err := server.RegisterSaveRemoval(func(_ context.Context, intent SaveMutationRequest) error {
		admitted = intent
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	request := authorizedRequest(http.MethodDelete, saveRemovalPath)
	request.Header.Set("Idempotency-Key", saveRemovalKey)
	request.Header.Set("If-Match", saveRemovalETag)
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || admitted.SaveName != saveName || admitted.OperationID == "" {
		t.Fatalf("unexpected admission reply %d: %s", response.Code, response.Body)
	}
	assertListed(true)

	remove := admitted.OperationID
	if err := saveworker.HoldCompletedSave(t.Context(), root, upload, remove, staged); err != nil {
		t.Fatal(err)
	}
	assertListed(true)

	lostReceipt := errors.New("fixture receipt acknowledgement unavailable")
	complete := false
	record := func(_ context.Context, uploadID, removalID string, received saveworker.StagedUpload) error {
		if uploadID != upload || removalID != remove || received != staged {
			t.Fatal("completion lost the original exact archive binding")
		}
		if !complete {
			return lostReceipt
		}
		return nil
	}
	if err := saveworker.CompleteHeldRemoval(t.Context(), root, upload, remove, staged, record); !errors.Is(err, saveworker.ErrRemovalReceiptUnconfirmed) {
		t.Fatalf("expected unconfirmed completion: %v", err)
	}
	assertListed(false)
	holding := "." + remove + ".remove"
	if body, err := root.ReadFile(holding); err != nil || string(body) != archive {
		t.Fatalf("removal evidence did not preserve the original archive: %v", err)
	}

	complete = true
	if err := saveworker.CompleteHeldRemoval(t.Context(), root, upload, remove, staged, record); err != nil {
		t.Fatal(err)
	}
	assertListed(false)
	if _, err := root.Lstat(holding); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("confirmed completion retained its holding alias: %v", err)
	}
}
