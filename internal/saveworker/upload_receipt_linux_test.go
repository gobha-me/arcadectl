// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package saveworker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/gobha-me/arcadectl/internal/privatefs"
)

var uploadReceiptClaim = StoppedSaveClaim{
	Operation: testOperation, Namespace: "test", ServerName: "game", ServerUID: "server-uid",
	Generation: 4, ClaimName: "world", ClaimUID: "claim-uid", LeaseUID: "lease-uid", Fence: "grant",
}

func openUploadReceiptFiles(t *testing.T, path string, create bool) *privatefs.Store {
	t.Helper()
	files, err := privatefs.Open(path, create)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = files.Close() })
	return files
}

func TestLocalUploadCompletionRecordsAndReplays(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private")
	files := openUploadReceiptFiles(t, path, true)
	recorder := NewLocalUploadCompletionRecorder(files)
	root := temporaryRoot(t)
	staged := stageForPublish(t, root)
	claim := uploadReceiptClaim
	checks := 0
	ctx := t.Context()
	observe := func(observedCtx context.Context) (StoppedSaveClaim, error) {
		if observedCtx != ctx {
			t.Fatal("claim observation received a different context")
		}
		checks++
		return claim, nil
	}

	if err := recorder.CompleteOrRecoverClaimedUpload(ctx, root, claim, staged, observe); err != nil || checks != 3 {
		t.Fatalf("completion with %d fence checks: %v", checks, err)
	}
	if _, err := root.Lstat(staged.StageName); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("stage should be retired after durable completion: %v", err)
	}
	if body, err := root.ReadFile(staged.SaveName); err != nil || !bytes.Equal(body, testArchive) {
		t.Fatalf("published archive changed: %v", err)
	}
	name := "upload-completion-" + claim.Operation + ".json"
	body, original, err := files.Read(name, uploadCompletionMaxBytes)
	var stored uploadCompletionWitness
	if err != nil || json.Unmarshal(body, &stored) != nil ||
		stored != (uploadCompletionWitness{Version: "v1", Claim: claim, Archive: staged}) {
		t.Fatalf("stored receipt differs from the verified claim and archive: %v", err)
	}

	if err := files.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openUploadReceiptFiles(t, path, false)
	replay := NewLocalUploadCompletionRecorder(reopened)
	if err := replay.Confirm(t.Context(), claim, staged); err != nil {
		t.Fatalf("confirm after reopen: %v", err)
	}
	if err := replay.CompleteOrRecoverClaimedUpload(ctx, root, claim, staged, observe); err != nil || checks != 4 {
		t.Fatalf("cleanup replay with %d fence checks: %v", checks, err)
	}
	if body, err := root.ReadFile(staged.SaveName); err != nil || !bytes.Equal(body, testArchive) {
		t.Fatalf("published archive changed during replay: %v", err)
	}
	if err := replay.Record(t.Context(), claim, staged); err != nil {
		t.Fatalf("exact recorder replay: %v", err)
	}
	if _, current, err := reopened.Read(name, uploadCompletionMaxBytes); err != nil || current != original {
		t.Fatalf("record replay changed the original receipt: %v", err)
	}
}

func TestLocalUploadCompletionConflictPreservesReceiptAndStage(t *testing.T) {
	files := openUploadReceiptFiles(t, filepath.Join(t.TempDir(), "private"), true)
	recorder := NewLocalUploadCompletionRecorder(files)
	root := temporaryRoot(t)
	staged := stageForPublish(t, root)
	claim := uploadReceiptClaim
	replacement := claim
	replacement.LeaseUID, replacement.Fence = "next-lease", "next-grant"
	checks := 0
	observe := func(context.Context) (StoppedSaveClaim, error) {
		checks++
		if checks == 3 {
			return replacement, nil
		}
		return claim, nil
	}
	if err := CompleteClaimedUpload(t.Context(), root, claim, staged, observe, recorder.Record); !errors.Is(err, ErrCompletedStageCleanup) || !errors.Is(err, ErrSaveClaimChanged) {
		t.Fatalf("cleanup should stop at the changed fence: %v", err)
	}
	assertEntry(t, root, staged)
	name := "upload-completion-" + claim.Operation + ".json"
	_, original, err := files.Read(name, uploadCompletionMaxBytes)
	if err != nil {
		t.Fatal(err)
	}

	err = CompleteClaimedUpload(t.Context(), root, replacement, staged,
		func(context.Context) (StoppedSaveClaim, error) { return replacement, nil }, recorder.Record)
	if !errors.Is(err, ErrCompletionUnconfirmed) || !errors.Is(err, ErrUploadCompletionConflict) {
		t.Fatalf("different grant was accepted for the same operation: %v", err)
	}
	assertEntry(t, root, staged)
	otherArchive := staged
	otherArchive.Digest[0] ^= 1
	if err := recorder.Confirm(t.Context(), claim, otherArchive); !errors.Is(err, ErrUploadCompletionConflict) {
		t.Fatalf("different archive digest was accepted: %v", err)
	}
	if err := recorder.Confirm(t.Context(), claim, staged); err != nil {
		t.Fatalf("original receipt no longer confirms: %v", err)
	}
	if _, current, err := files.Read(name, uploadCompletionMaxBytes); err != nil || current != original {
		t.Fatalf("conflict changed the original receipt: %v", err)
	}
}

type interruptedUploadReceiptFiles struct {
	*privatefs.Store
	beforeCreate, afterCreate, beforeConfirm bool
	afterPin                                 func(string)
}

func (f interruptedUploadReceiptFiles) CreateExclusive(name string, body []byte) (privatefs.FileIdentity, error) {
	if f.beforeCreate {
		return privatefs.FileIdentity{}, syscall.EIO
	}
	id, err := f.Store.CreateExclusive(name, body)
	if err == nil && f.afterCreate {
		return id, privatefs.ErrDurability
	}
	return id, err
}

func (f interruptedUploadReceiptFiles) Pin(name string, limit int64) ([]byte, privatefs.FileIdentity, *privatefs.FilePin, error) {
	body, id, pin, err := f.Store.Pin(name, limit)
	if err == nil && f.afterPin != nil {
		f.afterPin(name)
	}
	if err == nil && f.beforeConfirm {
		_ = f.Store.Close()
	}
	return body, id, pin, err
}

func TestLocalUploadCompletionRecoversInterruptedPersistence(t *testing.T) {
	for _, scenario := range []struct {
		name  string
		fault interruptedUploadReceiptFiles
		want  error
	}{
		{"before creation", interruptedUploadReceiptFiles{beforeCreate: true}, syscall.EIO},
		{"after publication", interruptedUploadReceiptFiles{afterCreate: true}, privatefs.ErrDurability},
		{"before durable readback", interruptedUploadReceiptFiles{beforeConfirm: true}, privatefs.ErrUnsafe},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			root := temporaryRoot(t)
			staged := stageForPublish(t, root)
			path := filepath.Join(t.TempDir(), "private")
			fault := scenario.fault
			fault.Store = openUploadReceiptFiles(t, path, true)
			recorder := LocalUploadCompletionRecorder{files: fault}
			claim := uploadReceiptClaim
			observe := func(context.Context) (StoppedSaveClaim, error) { return claim, nil }
			err := CompleteClaimedUpload(t.Context(), root, claim, staged, observe, recorder.Record)
			if !errors.Is(err, ErrCompletionUnconfirmed) || !errors.Is(err, scenario.want) {
				t.Fatalf("interrupted receipt reported an unexpected result: %v", err)
			}
			assertEntry(t, root, staged)
			if err := fault.Store.Close(); err != nil {
				t.Fatal(err)
			}
			reopenedRoot, err := os.OpenRoot(root.Name())
			if err != nil {
				t.Fatal(err)
			}
			defer reopenedRoot.Close()
			reopened := openUploadReceiptFiles(t, path, false)
			retry := NewLocalUploadCompletionRecorder(reopened)
			name := "upload-completion-" + claim.Operation + ".json"
			_, original, err := reopened.Read(name, uploadCompletionMaxBytes)
			if fault.beforeCreate && !errors.Is(err, privatefs.ErrNotFound) || !fault.beforeCreate && err != nil {
				t.Fatalf("unexpected receipt visibility before retry: %v", err)
			}
			if !fault.beforeCreate {
				// Removing the final alias distinguishes cleanup from publication
				// replay while the exact stage is still present.
				if err := reopenedRoot.Remove(staged.SaveName); err != nil {
					t.Fatal(err)
				}
			}
			if err := retry.CompleteOrRecoverClaimedUpload(t.Context(), reopenedRoot, claim, staged, observe); err != nil {
				t.Fatalf("retry failed: %v", err)
			}
			body, err := reopenedRoot.ReadFile(staged.SaveName)
			if fault.beforeCreate && (err != nil || !bytes.Equal(body, testArchive)) ||
				!fault.beforeCreate && !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("unexpected final alias after retry: %v", err)
			}
			if err := retry.Confirm(t.Context(), claim, staged); err != nil {
				t.Fatalf("retry did not produce a durable receipt: %v", err)
			}
			if _, current, err := reopened.Read(name, uploadCompletionMaxBytes); err != nil || !fault.beforeCreate && current != original {
				t.Fatalf("retry changed visible receipt evidence: %v", err)
			}
			if _, err := reopenedRoot.Lstat(staged.StageName); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("stage still present after durable retry: %v", err)
			}
		})
	}
}

func TestCompleteOrRecoverClaimedUploadRefusesUnprovenMutation(t *testing.T) {
	for _, test := range []struct {
		name                    string
		witness, stale, noStage bool
		want, cause             error
	}{
		{name: "missing witness and stage", noStage: true, want: ErrStageMismatch},
		{name: "missing witness with stale fence", stale: true, want: ErrSaveClaimChanged},
		{name: "exact witness with stale fence", witness: true, stale: true, want: ErrCompletedStageCleanup, cause: ErrSaveClaimChanged},
		{name: "conflicting grant", witness: true, want: ErrUploadCompletionConflict},
		{name: "unsafe initial read", want: ErrCompletionUnconfirmed, cause: privatefs.ErrUnsafe},
		{name: "witness disappears after pin", witness: true, want: ErrCompletionUnconfirmed, cause: privatefs.ErrNotFound},
		{name: "cancelled during read", witness: true, want: ErrCompletionUnconfirmed, cause: context.Canceled},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "private")
			files := openUploadReceiptFiles(t, path, true)
			recorder := NewLocalUploadCompletionRecorder(files)
			root := temporaryRoot(t)
			staged := stageForPublish(t, root)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			claim := uploadReceiptClaim
			if test.witness {
				if err := PublishUpload(ctx, root, claim.Operation, staged); err != nil {
					t.Fatal(err)
				}
				if err := recorder.Record(ctx, claim, staged); err != nil {
					t.Fatal(err)
				}
				if err := root.Remove(staged.SaveName); err != nil {
					t.Fatal(err)
				}
			}
			if test.noStage {
				if err := root.Remove(staged.StageName); err != nil {
					t.Fatal(err)
				}
			}
			if test.want == ErrUploadCompletionConflict {
				claim.Fence = "new-grant"
			}
			observed := claim
			if test.stale {
				observed.Fence = "new-grant"
			}
			name := "upload-completion-" + claim.Operation + ".json"
			switch test.cause {
			case privatefs.ErrUnsafe:
				if err := os.Symlink("missing", filepath.Join(path, name)); err != nil {
					t.Fatal(err)
				}
			case privatefs.ErrNotFound:
				recorder.files = interruptedUploadReceiptFiles{Store: files, afterPin: func(name string) {
					if err := os.Rename(filepath.Join(path, name), filepath.Join(path, "removed.json")); err != nil {
						t.Fatal(err)
					}
				}}
			case context.Canceled:
				recorder.files = interruptedUploadReceiptFiles{Store: files, afterPin: func(string) { cancel() }}
			}

			err := recorder.CompleteOrRecoverClaimedUpload(ctx, root, claim, staged,
				func(context.Context) (StoppedSaveClaim, error) { return observed, nil })
			if !errors.Is(err, test.want) || test.cause != nil && !errors.Is(err, test.cause) {
				t.Fatalf("completion returned %v, want %v (cause %v)", err, test.want, test.cause)
			}
			if !test.noStage {
				assertEntry(t, root, staged)
			}
			if _, err := root.Lstat(staged.SaveName); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("final alias published without confirmation: %v", err)
			}
		})
	}
}

func TestLocalUploadCompletionConcurrentRecordKeepsOneResult(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private")
	first := NewLocalUploadCompletionRecorder(openUploadReceiptFiles(t, path, true))
	second := NewLocalUploadCompletionRecorder(openUploadReceiptFiles(t, path, false))
	root := temporaryRoot(t)
	staged := stageForPublish(t, root)
	if err := PublishUpload(t.Context(), root, testOperation, staged); err != nil {
		t.Fatal(err)
	}
	claim := uploadReceiptClaim
	other := claim
	other.Fence = "different-grant"
	start := make(chan struct{})
	firstResult, secondResult := make(chan error, 1), make(chan error, 1)
	go func() {
		<-start
		firstResult <- first.Record(t.Context(), claim, staged)
	}()
	go func() {
		<-start
		secondResult <- second.Record(t.Context(), other, staged)
	}()
	close(start)
	firstErr, secondErr := <-firstResult, <-secondResult
	if firstErr == nil && errors.Is(secondErr, ErrUploadCompletionConflict) {
		if err := second.Confirm(t.Context(), claim, staged); err != nil {
			t.Fatalf("first receipt did not survive: %v", err)
		}
	} else if secondErr == nil && errors.Is(firstErr, ErrUploadCompletionConflict) {
		if err := first.Confirm(t.Context(), other, staged); err != nil {
			t.Fatalf("second receipt did not survive: %v", err)
		}
	} else {
		t.Fatalf("expected one recorded result and one conflict, got %v and %v", firstErr, secondErr)
	}
}
