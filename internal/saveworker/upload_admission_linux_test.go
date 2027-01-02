// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package saveworker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/gobha-me/arcadectl/internal/privatefs"
)

var testArchiveIdentity = UploadArchiveIdentity{SaveName: testSave, Bytes: int64(len(testArchive)), Digest: sha256.Sum256(testArchive)}

func observeUploadReceiptClaim(context.Context) (StoppedSaveClaim, error) {
	return uploadReceiptClaim, nil
}

func assertNoUploadEntry(t *testing.T, root *os.Root, name string) {
	t.Helper()
	if _, err := root.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected %q to be absent: %v", name, err)
	}
}

func TestLocalUploadAdmissionCompletesAndRecovers(t *testing.T) {
	for _, phase := range []string{"fresh", "admission before publication", "publication before completion", "completion after stage cleanup"} {
		t.Run(phase, func(t *testing.T) {
			ctx := t.Context()
			claim := uploadReceiptClaim
			root := temporaryRoot(t)
			path := filepath.Join(t.TempDir(), "private")
			files := openUploadReceiptFiles(t, path, true)
			recorder := NewLocalUploadCompletionRecorder(files)
			checks := 0
			observe := func(context.Context) (StoppedSaveClaim, error) {
				checks++
				return claim, nil
			}
			archive, err := recorder.AdmitClaimedUpload(ctx, root, claim, testSave, bytes.NewReader(testArchive), observe)
			if err != nil || archive != testArchiveIdentity || checks != 3 {
				t.Fatalf("admit with %d grant checks: %+v, %v", checks, archive, err)
			}
			name := uploadAdmissionName(claim.Operation)
			body, original, err := files.Read(name, uploadCompletionMaxBytes)
			var admission uploadCompletionWitness
			if err != nil || json.Unmarshal(body, &admission) != nil || admission.Version != uploadAdmissionVersion ||
				admission.Claim != claim || admission.Archive.archiveIdentity() != archive {
				t.Fatalf("unexpected durable admission: %+v, %v", admission, err)
			}
			staged := admission.Archive
			assertEntry(t, root, staged)
			assertNoUploadEntry(t, root, testSave)
			stageInfo, err := root.Lstat(staged.StageName)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := files.Read(uploadCompletionName(claim.Operation), uploadCompletionMaxBytes); err != privatefs.ErrNotFound {
				t.Fatalf("unexpected completion before publication: %v", err)
			}

			wantChecks := 3
			switch phase {
			case "publication before completion":
				err := recorder.CompleteAdmittedClaimedUpload(ctx, root, claim, archive, func(context.Context) (StoppedSaveClaim, error) {
					checks++
					if checks == 5 {
						return StoppedSaveClaim{}, syscall.EIO
					}
					return claim, nil
				})
				if !errors.Is(err, ErrCompletionUnconfirmed) || !errors.Is(err, ErrSaveClaimChanged) {
					t.Fatalf("expected interruption after publication: %v", err)
				}
				assertEntry(t, root, staged)
				if final, err := root.Lstat(testSave); err != nil || !os.SameFile(stageInfo, final) {
					t.Fatalf("expected publication before interruption: %v", err)
				}
				if _, _, err := files.Read(uploadCompletionName(claim.Operation), uploadCompletionMaxBytes); err != privatefs.ErrNotFound {
					t.Fatalf("unexpected completion record after interrupted publication: %v", err)
				}
			case "completion after stage cleanup":
				if err := recorder.CompleteAdmittedClaimedUpload(ctx, root, claim, archive, observe); err != nil {
					t.Fatal(err)
				}
				assertNoUploadEntry(t, root, staged.StageName)
				if err := root.Remove(testSave); err != nil {
					t.Fatal(err)
				}
				wantChecks = 1
			}
			if phase != "fresh" {
				rootPath := root.Name()
				if err := errors.Join(files.Close(), root.Close()); err != nil {
					t.Fatal(err)
				}
				root, err = os.OpenRoot(rootPath)
				if err != nil {
					t.Fatal(err)
				}
				defer root.Close()
				files = openUploadReceiptFiles(t, path, false)
				recorder = NewLocalUploadCompletionRecorder(files)
			}
			checks = 0
			if err := recorder.CompleteAdmittedClaimedUpload(ctx, root, claim, testArchiveIdentity, observe); err != nil || checks != wantChecks {
				t.Fatalf("complete with %d grant checks, want %d: %v", checks, wantChecks, err)
			}
			assertNoUploadEntry(t, root, staged.StageName)
			if phase == "completion after stage cleanup" {
				assertNoUploadEntry(t, root, testSave)
			} else {
				if final, err := root.Lstat(testSave); err != nil || !os.SameFile(stageInfo, final) {
					t.Fatalf("publication should retain the original stage inode: %v", err)
				}
				if final, err := root.ReadFile(testSave); err != nil || !bytes.Equal(final, testArchive) {
					t.Fatalf("published archive differs from the admitted bytes: %v", err)
				}
			}
			if err := recorder.Confirm(ctx, claim, staged); err != nil {
				t.Fatalf("completion did not leave an exact durable witness: %v", err)
			}
			if _, current, err := files.Read(name, uploadCompletionMaxBytes); err != nil || current != original {
				t.Fatalf("completion changed the admission witness: %v", err)
			}
			readAgain := bytes.NewReader(testArchive)
			if _, err := recorder.AdmitClaimedUpload(ctx, root, claim, testSave, readAgain, observe); !errors.Is(err, ErrUploadAdmissionConflict) || readAgain.Len() != len(testArchive) {
				t.Fatalf("a new stage was attempted for an already admitted operation: %v", err)
			}
			assertNoUploadEntry(t, root, staged.StageName)
		})
	}
}

func TestLocalUploadAdmissionRejectsMismatchedRetry(t *testing.T) {
	root := temporaryRoot(t)
	files := openUploadReceiptFiles(t, filepath.Join(t.TempDir(), "private"), true)
	recorder := NewLocalUploadCompletionRecorder(files)
	ctx := t.Context()
	claim := uploadReceiptClaim
	archive, err := recorder.AdmitClaimedUpload(ctx, root, claim, testSave, bytes.NewReader(testArchive), observeUploadReceiptClaim)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		change func(*StoppedSaveClaim, *UploadArchiveIdentity)
	}{
		{"namespace", func(c *StoppedSaveClaim, _ *UploadArchiveIdentity) { c.Namespace = "other" }},
		{"server name", func(c *StoppedSaveClaim, _ *UploadArchiveIdentity) { c.ServerName = "other" }},
		{"server UID", func(c *StoppedSaveClaim, _ *UploadArchiveIdentity) { c.ServerUID = "other" }},
		{"generation", func(c *StoppedSaveClaim, _ *UploadArchiveIdentity) { c.Generation++ }},
		{"claim name", func(c *StoppedSaveClaim, _ *UploadArchiveIdentity) { c.ClaimName = "other" }},
		{"claim UID", func(c *StoppedSaveClaim, _ *UploadArchiveIdentity) { c.ClaimUID = "other" }},
		{"lease UID", func(c *StoppedSaveClaim, _ *UploadArchiveIdentity) { c.LeaseUID = "other" }},
		{"fence", func(c *StoppedSaveClaim, _ *UploadArchiveIdentity) { c.Fence = "other" }},
		{"archive basename", func(_ *StoppedSaveClaim, a *UploadArchiveIdentity) { a.SaveName = "other.zip" }},
		{"archive size", func(_ *StoppedSaveClaim, a *UploadArchiveIdentity) { a.Bytes++ }},
		{"archive digest", func(_ *StoppedSaveClaim, a *UploadArchiveIdentity) { a.Digest[0] ^= 1 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			otherClaim, otherArchive := claim, archive
			test.change(&otherClaim, &otherArchive)
			observe := func(context.Context) (StoppedSaveClaim, error) { return otherClaim, nil }
			if err := recorder.CompleteAdmittedClaimedUpload(ctx, root, otherClaim, otherArchive, observe); !errors.Is(err, ErrUploadAdmissionConflict) {
				t.Fatalf("mismatched retry: %v", err)
			}
			assertNoUploadEntry(t, root, otherArchive.SaveName)
		})
	}
	otherGrant := claim
	otherGrant.Fence = "other"
	if err := recorder.CompleteAdmittedClaimedUpload(ctx, root, claim, archive,
		func(context.Context) (StoppedSaveClaim, error) { return otherGrant, nil }); !errors.Is(err, ErrSaveClaimChanged) {
		t.Fatalf("retry with stale grant: %v", err)
	}
	wrongRoot := temporaryRoot(t)
	if err := recorder.CompleteAdmittedClaimedUpload(ctx, wrongRoot, claim, archive, observeUploadReceiptClaim); !errors.Is(err, ErrUploadAdmissionConflict) {
		t.Fatalf("retry with a different save root: %v", err)
	}
	assertNoUploadEntry(t, wrongRoot, testSave)
	stageName := "." + claim.Operation + ".part"
	if err := root.Rename(stageName, "original.part"); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(stageName, testArchive, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := recorder.CompleteAdmittedClaimedUpload(ctx, root, claim, archive, observeUploadReceiptClaim); !errors.Is(err, ErrStageMismatch) || !errors.Is(err, ErrUploadAdmissionConflict) {
		t.Fatalf("retry with a same-byte replacement stage: %v", err)
	}
	if replacement, err := root.ReadFile(stageName); err != nil || !bytes.Equal(replacement, testArchive) {
		t.Fatalf("replacement stage was not preserved: %v", err)
	}
	assertNoUploadEntry(t, root, testSave)
}

func TestLocalUploadAdmissionFailsClosed(t *testing.T) {
	for _, test := range []struct {
		name  string
		fault interruptedUploadReceiptFiles
		want  error
	}{
		{"orphan before admission create", interruptedUploadReceiptFiles{beforeCreate: true}, syscall.EIO},
		{"create durability unconfirmed", interruptedUploadReceiptFiles{afterCreate: true}, privatefs.ErrDurability},
		{"pin confirmation unconfirmed", interruptedUploadReceiptFiles{beforeConfirm: true}, privatefs.ErrUnsafe},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := t.Context()
			root := temporaryRoot(t)
			path := filepath.Join(t.TempDir(), "private")
			fault := test.fault
			fault.Store = openUploadReceiptFiles(t, path, true)
			recorder := LocalUploadCompletionRecorder{files: fault}
			claim := uploadReceiptClaim
			_, err := recorder.AdmitClaimedUpload(ctx, root, claim, testSave, bytes.NewReader(testArchive), observeUploadReceiptClaim)
			if !errors.Is(err, ErrUploadAdmissionUnconfirmed) || !errors.Is(err, test.want) {
				t.Fatalf("unexpected interrupted admission: %v", err)
			}
			assertNoUploadEntry(t, root, testSave)
			stageName := "." + claim.Operation + ".part"
			if stage, err := root.ReadFile(stageName); err != nil || !bytes.Equal(stage, testArchive) {
				t.Fatalf("uncertainty should preserve the stage: %v", err)
			}
			if err := fault.Store.Close(); err != nil {
				t.Fatal(err)
			}
			reopened := NewLocalUploadCompletionRecorder(openUploadReceiptFiles(t, path, false))
			err = reopened.CompleteAdmittedClaimedUpload(ctx, root, claim, testArchiveIdentity, observeUploadReceiptClaim)
			if fault.beforeCreate {
				if !errors.Is(err, ErrUploadAdmissionMissing) {
					t.Fatalf("orphan stage has no durable admission: %v", err)
				}
				if _, err := reopened.AdmitClaimedUpload(ctx, root, claim, testSave, bytes.NewReader(testArchive), observeUploadReceiptClaim); !errors.Is(err, ErrPending) {
					t.Fatalf("fresh admission should refuse the orphan stage: %v", err)
				}
				assertNoUploadEntry(t, root, testSave)
				if stage, err := root.ReadFile(stageName); err != nil || !bytes.Equal(stage, testArchive) {
					t.Fatalf("orphan stage was changed: %v", err)
				}
			} else if err != nil {
				t.Fatalf("durable readback on reopen should permit recovery: %v", err)
			}
		})
	}
}

func TestLocalUploadAdmissionRechecksGrantBeforeRecording(t *testing.T) {
	root := temporaryRoot(t)
	files := openUploadReceiptFiles(t, filepath.Join(t.TempDir(), "private"), true)
	recorder := NewLocalUploadCompletionRecorder(files)
	claim := uploadReceiptClaim
	checks := 0
	observe := func(context.Context) (StoppedSaveClaim, error) {
		checks++
		changed := claim
		if checks > 1 {
			changed.Fence = "replaced"
		}
		return changed, nil
	}
	_, err := recorder.AdmitClaimedUpload(t.Context(), root, claim, testSave, bytes.NewReader(testArchive), observe)
	if !errors.Is(err, ErrSaveClaimChanged) {
		t.Fatalf("a changed grant should prevent admission: %v", err)
	}
	if _, _, err := files.Read(uploadAdmissionName(claim.Operation), uploadCompletionMaxBytes); err != privatefs.ErrNotFound {
		t.Fatalf("unexpected admission under a changed grant: %v", err)
	}
	if stage, err := root.ReadFile("." + claim.Operation + ".part"); err != nil || !bytes.Equal(stage, testArchive) {
		t.Fatalf("changed grant should preserve the sealed stage: %v", err)
	}
	assertNoUploadEntry(t, root, testSave)
}

func TestLocalUploadAdmissionReportsUnconfirmedAfterGrantChangesDuringRecording(t *testing.T) {
	ctx := t.Context()
	root := temporaryRoot(t)
	files := openUploadReceiptFiles(t, filepath.Join(t.TempDir(), "private"), true)
	recorder := NewLocalUploadCompletionRecorder(files)
	claim := uploadReceiptClaim
	observe := func(context.Context) (StoppedSaveClaim, error) {
		_, _, err := files.Read(uploadAdmissionName(claim.Operation), uploadCompletionMaxBytes)
		switch err {
		case nil:
			changed := claim
			changed.Fence = "replacement"
			return changed, nil
		case privatefs.ErrNotFound:
			return claim, nil
		default:
			t.Fatalf("observe admission receipt: %v", err)
			return StoppedSaveClaim{}, err
		}
	}

	archive, err := recorder.AdmitClaimedUpload(ctx, root, claim, testSave, bytes.NewReader(testArchive), observe)
	if archive != (UploadArchiveIdentity{}) || !errors.Is(err, ErrUploadAdmissionUnconfirmed) ||
		!errors.Is(err, ErrSaveClaimChanged) {
		t.Fatalf("admission with revoked grant: %+v, %v", archive, err)
	}
	receipt, err := recorder.loadUploadAdmission(ctx, claim.Operation)
	if err != nil {
		t.Fatal(err)
	}
	assertEntry(t, root, receipt.Archive)
	assertNoUploadEntry(t, root, testSave)
	if err := recorder.CompleteAdmittedClaimedUpload(ctx, root, claim, testArchiveIdentity, observe); !errors.Is(err, ErrSaveClaimChanged) {
		t.Fatalf("completed with a revoked grant: %v", err)
	}
	assertNoUploadEntry(t, root, testSave)
}

func TestLocalUploadAdmissionRespectsExistingCompletion(t *testing.T) {
	root := temporaryRoot(t)
	files := openUploadReceiptFiles(t, filepath.Join(t.TempDir(), "private"), true)
	recorder := NewLocalUploadCompletionRecorder(files)
	staged := stageForPublish(t, root)
	claim := uploadReceiptClaim
	if err := recorder.CompleteOrRecoverClaimedUpload(t.Context(), root, claim, staged, observeUploadReceiptClaim); err != nil {
		t.Fatal(err)
	}
	if _, err := recorder.AdmitClaimedUpload(t.Context(), root, claim, testSave, bytes.NewReader(testArchive), observeUploadReceiptClaim); !errors.Is(err, ErrUploadAdmissionConflict) {
		t.Fatalf("existing completion should prevent fresh admission: %v", err)
	}
	assertNoUploadEntry(t, root, staged.StageName)
	if _, _, err := files.Read(uploadAdmissionName(claim.Operation), uploadCompletionMaxBytes); err != privatefs.ErrNotFound {
		t.Fatalf("unexpected admission for previously completed upload: %v", err)
	}
}

func TestLocalUploadAdmissionRejectsCorruptOrVanishedReceipt(t *testing.T) {
	for _, receipt := range []string{"wrong kind", "noncanonical", "vanished after pin"} {
		t.Run(receipt, func(t *testing.T) {
			ctx := t.Context()
			root := temporaryRoot(t)
			staged := stageForPublish(t, root)
			path := filepath.Join(t.TempDir(), "private")
			files := openUploadReceiptFiles(t, path, true)
			recorder := NewLocalUploadCompletionRecorder(files)
			claim := uploadReceiptClaim
			version := uploadAdmissionVersion
			if receipt == "wrong kind" {
				version = "v1"
			}
			body, err := encodeUploadWitness(version, claim, staged)
			if err != nil {
				t.Fatal(err)
			}
			if receipt == "noncanonical" {
				body = append(body, '\n')
			}
			if _, err := files.CreateExclusive(uploadAdmissionName(claim.Operation), body); err != nil {
				t.Fatal(err)
			}
			if receipt == "vanished after pin" {
				recorder.files = interruptedUploadReceiptFiles{Store: files, afterPin: func(name string) {
					if err := os.Rename(filepath.Join(path, name), filepath.Join(path, "moved.json")); err != nil {
						t.Fatal(err)
					}
				}}
			}
			err = recorder.CompleteAdmittedClaimedUpload(ctx, root, claim, testArchiveIdentity, observeUploadReceiptClaim)
			if !errors.Is(err, ErrUploadAdmissionUnconfirmed) || errors.Is(err, ErrUploadAdmissionMissing) {
				t.Fatalf("receipt should be inconclusive: %v", err)
			}
			assertEntry(t, root, staged)
			assertNoUploadEntry(t, root, testSave)
		})
	}
}
