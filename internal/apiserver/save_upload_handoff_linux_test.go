// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/operations"
	"github.com/gobha-me/arcadectl/internal/privatefs"
	"github.com/gobha-me/arcadectl/internal/saveworker"
)

const handoffArchive = "PK\x03\x04archive"

func uploadHandoffClaim(t *testing.T, server *Server, auth *fakeAuthentication) saveworker.StoppedSaveClaim {
	t.Helper()
	operation, err := operations.ReceiptName(server.namespace, auth.principal.ID, saveUploadKey)
	if err != nil {
		t.Fatal(err)
	}
	return saveworker.StoppedSaveClaim{
		Operation: operation, Namespace: server.namespace, ServerName: "game", ServerUID: "uid-game", Generation: 7,
		ClaimName: "save-volume", ClaimUID: "claim-uid", LeaseUID: "lease-uid", Fence: "original-fence",
	}
}

func openUploadHandoff(t *testing.T, volume string, claim saveworker.StoppedSaveClaim, resolution SaveUploadResolution) (ResolvedSaveUpload, func()) {
	t.Helper()
	saves := filepath.Join(volume, "saves")
	if resolution == SaveUploadFresh {
		if err := os.Mkdir(saves, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(saves)
	if err != nil {
		t.Fatal(err)
	}
	store, err := privatefs.Open(filepath.Join(volume, "private"), resolution == SaveUploadFresh)
	if err != nil {
		_ = root.Close()
		t.Fatal(err)
	}
	closeVolume := func() {
		if err := errors.Join(root.Close(), store.Close()); err != nil {
			t.Fatal(err)
		}
	}
	return ResolvedSaveUpload{
		Resolution: resolution, Claim: claim, Saves: root, Recorder: saveworker.NewLocalUploadCompletionRecorder(store),
		Observe: func(context.Context) (saveworker.StoppedSaveClaim, error) { return claim, nil },
	}, closeVolume
}

func uploadHandoffRequest(t *testing.T, server *Server, path string, body io.Reader, length int64, status int, code, operation string) {
	t.Helper()
	request := authorizedRequest(http.MethodPost, path)
	request.Header.Set("Idempotency-Key", saveUploadKey)
	request.Header.Set("If-Match", saveRemovalETag)
	request.Body = io.NopCloser(body)
	request.ContentLength = length
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)

	var result adminv1.Error
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if response.Code != status || result.Code != code || result.OperationID != operation {
		t.Fatalf("got %d %s, want %d, code %q, operation %q", response.Code, response.Body, status, code, operation)
	}
}

func TestSaveUploadHandoffFreshFraming(t *testing.T) {
	for _, test := range []struct {
		name   string
		length int64
		status int
		code   string
	}{
		{"known length", int64(len(handoffArchive)), 202, ""},
		{"unknown length", -1, 202, ""},
		{"short declaration", int64(len(handoffArchive)) - 1, 400, "invalid_request"},
		{"long declaration", int64(len(handoffArchive)) + 1, 400, "invalid_request"},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, auth, audit := testBoundary(t)
			claim := uploadHandoffClaim(t, server, auth)
			volume := t.TempDir()
			resolved, closeVolume := openUploadHandoff(t, volume, claim, SaveUploadFresh)
			defer closeVolume()
			if err := server.RegisterSaveUpload(func(ctx context.Context, upload SaveUploadRequest) error {
				if len(audit.events) != 1 || audit.events[0].Phase != "intent" || audit.events[0].Action != ActionSaveUpload {
					t.Fatalf("missing authenticated audit intent: %#v", audit.events)
				}
				return resolved.Upload(ctx, upload)
			}); err != nil {
				t.Fatal(err)
			}

			var operation string
			if test.status == 202 {
				operation = claim.Operation
			}
			uploadHandoffRequest(t, server, saveUploadPath, strings.NewReader(handoffArchive), test.length, test.status, test.code, operation)
			saves, err := fs.ReadDir(resolved.Saves.FS(), ".")
			receipts, receiptErr := os.ReadDir(filepath.Join(volume, "private"))
			if err != nil || receiptErr != nil {
				t.Fatal(errors.Join(err, receiptErr))
			}
			if test.status != 202 {
				if len(saves) != 0 || len(receipts) != 0 {
					t.Fatalf("bad framing left save or receipt entries: %v %v", saves, receipts)
				}
				return
			}
			if len(saves) != 1 || saves[0].Name() != "world.zip" || len(receipts) != 2 ||
				receipts[0].Name() != "upload-admission-"+operation+".json" || receipts[1].Name() != "upload-completion-"+operation+".json" {
				t.Fatalf("unexpected save and private receipt entries: %v %v", saves, receipts)
			}
			if body, err := resolved.Saves.ReadFile("world.zip"); err != nil || string(body) != handoffArchive {
				t.Fatalf("unexpected published archive: %q, %v", body, err)
			}
		})
	}
}

func TestSaveUploadHandoffRetryAfterReopen(t *testing.T) {
	server, auth, _ := testBoundary(t)
	claim := uploadHandoffClaim(t, server, auth)
	volume := t.TempDir()
	fresh, closeFresh := openUploadHandoff(t, volume, claim, SaveUploadFresh)
	stage := "." + claim.Operation + ".part"
	length := int64(len(handoffArchive))
	var staged os.FileInfo
	t.Run("interrupted after admission", func(t *testing.T) {
		defer closeFresh()
		checks := 0
		fresh.Observe = func(context.Context) (saveworker.StoppedSaveClaim, error) {
			checks++
			if checks > 3 {
				return saveworker.StoppedSaveClaim{}, errors.New("grant observation interrupted")
			}
			return claim, nil
		}
		if err := server.RegisterSaveUpload(fresh.Upload); err != nil {
			t.Fatal(err)
		}
		uploadHandoffRequest(t, server, saveUploadPath, strings.NewReader(handoffArchive), length, 503, "commit_unknown", claim.Operation)
		var err error
		staged, err = fresh.Saves.Lstat(stage)
		if err != nil {
			t.Fatal(err)
		}
	})
	if staged == nil {
		t.Fatal("initial request left no stage to recover")
	}

	server, auth, _ = testBoundary(t)
	original, closeOriginal := openUploadHandoff(t, volume, uploadHandoffClaim(t, server, auth), SaveUploadOriginal)
	defer closeOriginal()
	other, closeOther := openUploadHandoff(t, t.TempDir(), claim, SaveUploadFresh)
	defer closeOther()
	resolved := original
	if err := server.RegisterSaveUpload(func(ctx context.Context, request SaveUploadRequest) error {
		return resolved.Upload(ctx, request)
	}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name      string
		change    func(*ResolvedSaveUpload)
		status    int
		code      string
		operation string
	}{
		{"unresolved", func(r *ResolvedSaveUpload) { r.Resolution = 0 }, 503, "commit_unknown", claim.Operation},
		{"other operation", func(r *ResolvedSaveUpload) { r.Claim.Operation = "another-operation" }, 503, "commit_unknown", claim.Operation},
		{"other namespace", func(r *ResolvedSaveUpload) { r.Claim.Namespace = "other" }, 412, "precondition_failed", ""},
		{"other server", func(r *ResolvedSaveUpload) { r.Claim.ServerName = "other" }, 412, "precondition_failed", ""},
		{"other UID", func(r *ResolvedSaveUpload) { r.Claim.ServerUID = "other" }, 412, "precondition_failed", ""},
		{"other generation", func(r *ResolvedSaveUpload) { r.Claim.Generation++ }, 412, "precondition_failed", ""},
		{"already admitted", func(r *ResolvedSaveUpload) { r.Resolution = SaveUploadFresh }, 409, "idempotency_conflict", claim.Operation},
	} {
		t.Run(test.name, func(t *testing.T) {
			resolved = original
			test.change(&resolved)
			body := &unreadBody{}
			uploadHandoffRequest(t, server, saveUploadPath, body, length, test.status, test.code, test.operation)
			if body.reads != 0 {
				t.Fatalf("read body %d times with a rejected handoff", body.reads)
			}
		})
	}

	for _, test := range []struct {
		name      string
		path      string
		body      io.Reader
		length    int64
		change    func(*ResolvedSaveUpload)
		status    int
		code      string
		operation string
	}{
		{"other basename", strings.Replace(saveUploadPath, "world.zip", "other.zip", 1),
			strings.NewReader(handoffArchive), length, nil, 409, "idempotency_conflict", claim.Operation},
		{"different length", saveUploadPath, strings.NewReader(handoffArchive[:len(handoffArchive)-1]),
			length - 1, nil, 409, "idempotency_conflict", claim.Operation},
		{"different digest", saveUploadPath, strings.NewReader("PK\x03\x04Archive"),
			length, nil, 409, "idempotency_conflict", claim.Operation},
		{"short declaration", saveUploadPath, strings.NewReader(handoffArchive), length - 1, nil, 400, "invalid_request", ""},
		{"long declaration", saveUploadPath, strings.NewReader(handoffArchive), length + 1, nil, 400, "invalid_request", ""},
		{"invalid ZIP prefix", saveUploadPath, strings.NewReader("not a ZIP"), -1, nil, 400, "invalid_request", ""},
		{"read failure after matching bytes", saveUploadPath,
			io.MultiReader(strings.NewReader(handoffArchive), iotest.ErrReader(io.ErrUnexpectedEOF)), length,
			nil, 400, "invalid_request", ""},
		{"over limit", saveUploadPath,
			io.MultiReader(strings.NewReader(handoffArchive), io.LimitReader(saveUploadZeroReader{}, saveworker.MaxUploadBytes-length+1)),
			length, nil, 413, "save_too_large", ""},
		{"different recorded grant", saveUploadPath, strings.NewReader(handoffArchive), length,
			func(r *ResolvedSaveUpload) { r.Claim.Fence = "replacement-fence" }, 409, "idempotency_conflict", claim.Operation},
		{"stale live grant", saveUploadPath, strings.NewReader(handoffArchive), length,
			func(r *ResolvedSaveUpload) {
				r.Observe = func(context.Context) (saveworker.StoppedSaveClaim, error) {
					stale := claim
					stale.ClaimUID = "replacement-claim"
					return stale, nil
				}
			}, 503, "commit_unknown", claim.Operation},
		{"missing original receipt", saveUploadPath, strings.NewReader(handoffArchive), length,
			func(r *ResolvedSaveUpload) { r.Saves, r.Recorder = other.Saves, other.Recorder }, 503, "commit_unknown", claim.Operation},
		{"different save root", saveUploadPath, strings.NewReader(handoffArchive), length,
			func(r *ResolvedSaveUpload) { r.Saves = other.Saves }, 409, "idempotency_conflict", claim.Operation},
	} {
		t.Run(test.name, func(t *testing.T) {
			resolved = original
			if test.change != nil {
				test.change(&resolved)
			}
			uploadHandoffRequest(t, server, test.path, test.body, test.length, test.status, test.code, test.operation)
			for root, wantEntries := range map[*os.Root]int{original.Saves: 1, other.Saves: 0} {
				if entries, err := fs.ReadDir(root.FS(), "."); err != nil || len(entries) != wantEntries ||
					(wantEntries == 1 && entries[0].Name() != stage) {
					t.Fatalf("unexpected saves after retry: %v, %v", entries, err)
				}
			}
		})
	}

	resolved = original
	uploadHandoffRequest(t, server, saveUploadPath, strings.NewReader(handoffArchive), length, 202, "", claim.Operation)
	if final, err := original.Saves.Lstat("world.zip"); err != nil || !os.SameFile(staged, final) {
		t.Fatalf("retry did not publish the original stage inode: %v", err)
	}
	if _, err := original.Saves.Lstat(stage); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("completed retry left its stage: %v", err)
	}
	if err := original.Saves.Remove("world.zip"); err != nil {
		t.Fatal(err)
	}
	uploadHandoffRequest(t, server, saveUploadPath, strings.NewReader(handoffArchive), -1, 202, "", claim.Operation)
	if entries, err := fs.ReadDir(original.Saves.FS(), "."); err != nil || len(entries) != 0 {
		t.Fatalf("completed retry republished the save: %v, %v", entries, err)
	}
}
