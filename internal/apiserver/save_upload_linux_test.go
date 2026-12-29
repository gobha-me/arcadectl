// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/iotest"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/operations"
	"github.com/gobha-me/arcadectl/internal/saveworker"
)

const saveUploadPath = "/v1/servers/game/saves/world.zip/upload"
const saveUploadKey = "test-save-upload-key"

func TestSaveUploadGuardsBeforeBodyRead(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*http.Request, *fakeAuthentication, *fakeAudit)
		status int
	}{
		{"unauthenticated", func(r *http.Request, _ *fakeAuthentication, _ *fakeAudit) { r.Header.Del("Authorization") }, 401},
		{"forbidden", func(_ *http.Request, auth *fakeAuthentication, _ *fakeAudit) { auth.principal.Roles = nil }, 403},
		{"failed audit", func(_ *http.Request, _ *fakeAuthentication, audit *fakeAudit) { audit.failAt = 1 }, 503},
		{"invalid name", func(r *http.Request, _ *fakeAuthentication, _ *fakeAudit) {
			r.URL.Path = strings.Replace(r.URL.Path, "world.zip", "world.txt", 1)
		}, 400},
		{"missing key", func(r *http.Request, _ *fakeAuthentication, _ *fakeAudit) { r.Header.Del("Idempotency-Key") }, 400},
		{"oversized declaration", func(r *http.Request, _ *fakeAuthentication, _ *fakeAudit) {
			r.ContentLength = saveworker.MaxUploadBytes + 1
		}, 413},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, auth, audit := testBoundary(t)
			entered := false
			if err := server.RegisterSaveUpload(func(context.Context, SaveUploadRequest) error {
				entered = true
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			request := authorizedRequest(http.MethodPost, saveUploadPath)
			request.Header.Set("Idempotency-Key", saveUploadKey)
			request.Header.Set("If-Match", saveRemovalETag)
			body := &unreadBody{}
			request.Body = body
			test.change(request, auth, audit)
			response := httptest.NewRecorder()
			server.ServeHTTP(response, request)
			if response.Code != test.status || entered || body.reads != 0 {
				t.Fatalf("status %d, backend entered %v, reads %d", response.Code, entered, body.reads)
			}
		})
	}
}

func TestSaveUploadBindsAdmissionAndReportsUncertainty(t *testing.T) {
	for _, test := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"accepted", nil, 202, ""},
		{"overflow", &http.MaxBytesError{Limit: saveworker.MaxUploadBytes}, 413, "save_too_large"},
		{"overflow with cleanup failure", errors.Join(saveworker.ErrTooLarge, saveworker.ErrCleanup), 503, "commit_unknown"},
		{"conflict", ErrSaveUploadConflict, 409, "idempotency_conflict"},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, auth, audit := testBoundary(t)
			id, err := operations.ReceiptName(server.namespace, auth.principal.ID, saveUploadKey)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := operations.KeyDigest(server.namespace, auth.principal.ID, saveUploadKey)
			if err != nil {
				t.Fatal(err)
			}
			const archive = "PK\x03\x04test"
			if err := server.RegisterSaveUpload(func(_ context.Context, upload SaveUploadRequest) error {
				if len(audit.events) != 1 || audit.events[0].Phase != "intent" || audit.events[0].Action != ActionSaveUpload {
					t.Fatalf("missing upload intent: %#v", audit.events)
				}
				if upload.Namespace != server.namespace || upload.ServerName != "game" || upload.SaveName != "world.zip" ||
					upload.OperationID != id || upload.KeyDigest != digest || upload.Principal.ID != auth.principal.ID ||
					upload.RequestID != audit.events[0].RequestID || !upload.AdmittedAt.Equal(testNow) {
					t.Fatalf("bad admission identity: %+v", upload)
				}
				body, err := io.ReadAll(upload.Body)
				if err != nil || string(body) != archive {
					t.Fatalf("bad archive body: %v", err)
				}
				return test.err
			}); err != nil {
				t.Fatal(err)
			}
			request := authorizedRequest(http.MethodPost, saveUploadPath)
			request.Header.Set("Idempotency-Key", saveUploadKey)
			request.Header.Set("If-Match", saveRemovalETag)
			request.Body = io.NopCloser(strings.NewReader(archive))
			request.ContentLength = int64(len(archive))
			response := httptest.NewRecorder()
			server.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status %d: %s", response.Code, response.Body)
			}
			var result adminv1.Error
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			wantID := id
			if test.status == 413 {
				wantID = ""
			}
			if result.Code != test.code || result.OperationID != wantID {
				t.Fatalf("unexpected response: %s", response.Body)
			}
		})
	}
}

func TestSaveUploadReportsDefiniteStoppedServerRefusal(t *testing.T) {
	server, _, audit := testBoundary(t)
	if err := server.RegisterSaveUpload(func(_ context.Context, upload SaveUploadRequest) error {
		if len(audit.events) != 1 || audit.events[0].Phase != "intent" || audit.events[0].Action != ActionSaveUpload {
			t.Fatalf("missing upload intent before the stopped check: %#v", audit.events)
		}
		return ErrSaveRemovalRequiresStop
	}); err != nil {
		t.Fatal(err)
	}
	request := authorizedRequest(http.MethodPost, saveUploadPath)
	request.Header.Set("Idempotency-Key", saveUploadKey)
	request.Header.Set("If-Match", saveRemovalETag)
	body := &unreadBody{}
	request.Body = body
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)

	var result adminv1.Error
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusConflict || result.Code != "save_requires_stopped_server" || result.OperationID != "" {
		t.Fatalf("definite stopped-server rejection was not reported: %d %s", response.Code, response.Body)
	}
	if body.reads != 0 {
		t.Fatalf("read %d times after denying admission", body.reads)
	}
}

type saveUploadZeroReader struct{}

func (saveUploadZeroReader) Read(buffer []byte) (int, error) {
	clear(buffer)
	return len(buffer), nil
}

func TestSaveUploadEnforcesStreamingLimit(t *testing.T) {
	for _, test := range []struct {
		name   string
		length int64
		status int
	}{
		{"exact limit", saveworker.MaxUploadBytes, http.StatusAccepted},
		{"over limit", saveworker.MaxUploadBytes + 1, http.StatusRequestEntityTooLarge},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, _, _ := testBoundary(t)
			var received int64
			if err := server.RegisterSaveUpload(func(_ context.Context, upload SaveUploadRequest) error {
				var err error
				received, err = io.Copy(io.Discard, upload.Body)
				return err
			}); err != nil {
				t.Fatal(err)
			}

			request := authorizedRequest(http.MethodPost, saveUploadPath)
			request.Header.Set("Idempotency-Key", saveUploadKey)
			request.Header.Set("If-Match", saveRemovalETag)
			request.ContentLength = -1
			request.Body = io.NopCloser(io.LimitReader(saveUploadZeroReader{}, test.length))
			response := httptest.NewRecorder()
			server.ServeHTTP(response, request)
			if response.Code != test.status || received != saveworker.MaxUploadBytes {
				t.Fatalf("status %d, backend received %d bytes", response.Code, received)
			}
		})
	}
}

func TestSaveUploadStreamsToLocalStaging(t *testing.T) {
	var archive bytes.Buffer
	zipFile := zip.NewWriter(&archive)
	entry, err := zipFile.Create("world.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(entry, "fixture"); err != nil {
		t.Fatal(err)
	}
	if err := zipFile.Close(); err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name   string
		body   io.Reader
		status int
	}{
		{"valid archive", bytes.NewReader(archive.Bytes()), http.StatusAccepted},
		{"plain text", strings.NewReader("invalid archive"), http.StatusBadRequest},
		{"interrupted stream", io.MultiReader(bytes.NewReader(archive.Bytes()[:8]), iotest.ErrReader(io.ErrUnexpectedEOF)), http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()

			server, _, _ := testBoundary(t)
			var staged saveworker.StagedUpload
			if err := server.RegisterSaveUpload(func(ctx context.Context, upload SaveUploadRequest) error {
				var err error
				staged, err = saveworker.StageUpload(ctx, root, upload.OperationID, upload.SaveName, upload.Body)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			request := authorizedRequest(http.MethodPost, saveUploadPath)
			request.Header.Set("Idempotency-Key", saveUploadKey)
			request.Header.Set("If-Match", saveRemovalETag)
			request.Body = io.NopCloser(test.body)
			request.ContentLength = -1
			response := httptest.NewRecorder()
			server.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status %d: %s", response.Code, response.Body)
			}

			files, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if response.Code != http.StatusAccepted {
				if len(files) != 0 {
					t.Fatalf("failed admission left %d entries", len(files))
				}
				return
			}
			var admitted adminv1.SaveUploadAccepted
			if err := json.Unmarshal(response.Body.Bytes(), &admitted); err != nil {
				t.Fatal(err)
			}
			if len(files) != 1 || files[0].Name() != "."+admitted.OperationID+".part" ||
				staged.StageName != files[0].Name() || staged.SaveName != "world.zip" {
				t.Fatalf("response did not match the sole staged entry: %s", response.Body)
			}
			body, err := root.ReadFile(staged.StageName)
			if err != nil || !bytes.Equal(body, archive.Bytes()) {
				t.Fatalf("archive changed in transit: %v", err)
			}
		})
	}
}

func TestSaveUploadRequiresExactServerPreconditionBeforeRead(t *testing.T) {
	server, _, _ := testBoundary(t)
	entered := false
	if err := server.RegisterSaveUpload(func(_ context.Context, upload SaveUploadRequest) error {
		entered = true
		if upload.ExpectedServer.Kind != "server" || upload.ExpectedServer.UID != "uid-game" ||
			upload.ExpectedServer.Generation != 7 {
			t.Fatal("upload lost its exact server precondition")
		}
		return ErrSaveTargetChanged
	}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		tag    string
		status int
		called bool
	}{
		{"", http.StatusPreconditionRequired, false},
		{`"operation:uid-game:7"`, http.StatusBadRequest, false},
		{saveRemovalETag, http.StatusPreconditionFailed, true},
	} {
		entered = false
		request := authorizedRequest(http.MethodPost, saveUploadPath)
		request.Header.Set("Idempotency-Key", saveUploadKey)
		if test.tag != "" {
			request.Header.Set("If-Match", test.tag)
		}
		body := &unreadBody{}
		request.Body = body
		response := httptest.NewRecorder()
		server.ServeHTTP(response, request)
		if response.Code != test.status || entered != test.called || body.reads != 0 {
			t.Fatalf("upload precondition status %d, admitted %t, reads %d", response.Code, entered, body.reads)
		}
	}
}
