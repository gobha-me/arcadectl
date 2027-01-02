// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package saveworker

import (
	"bytes"
	"context"
	"errors"
	"os"
	"syscall"
	"testing"
)

func stageForPublish(t *testing.T, root *os.Root) StagedUpload {
	t.Helper()
	result, err := StageUpload(t.Context(), root, testOperation, testSave, bytes.NewReader(testArchive))
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestPublishUploadRetainsStageAcrossUncertainSync(t *testing.T) {
	root := temporaryRoot(t)
	staged := stageForPublish(t, root)
	interrupted := publishUpload(t.Context(), root, testOperation, staged, func(*os.File) error { return syscall.EIO })
	if !errors.Is(interrupted, ErrPublicationUnconfirmed) {
		t.Fatalf("expected uncertain publication, got %v", interrupted)
	}
	final, err := root.Lstat(testSave)
	if err != nil {
		t.Fatal(err)
	}
	stage, err := root.Lstat(staged.StageName)
	if err != nil || !os.SameFile(stage, final) {
		t.Fatalf("expected both names to identify the staged file: %v", err)
	}
	if err := PublishUpload(t.Context(), root, testOperation, staged); err != nil {
		t.Fatal(err)
	}
	assertEntry(t, root, staged)
	after, err := root.Lstat(testSave)
	if err != nil || !os.SameFile(final, after) {
		t.Fatalf("retry replaced the final file: %v", err)
	}
}

func TestPublishUploadNeverAdoptsEqualBytesFromAnotherFile(t *testing.T) {
	root := temporaryRoot(t)
	staged := stageForPublish(t, root)
	if err := root.WriteFile(testSave, testArchive, 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := root.Lstat(testSave)
	if err != nil {
		t.Fatal(err)
	}
	if err := PublishUpload(t.Context(), root, testOperation, staged); !errors.Is(err, ErrPublicationConflict) {
		t.Fatalf("expected distinct equal-byte file to conflict, got %v", err)
	}
	after, err := root.Lstat(testSave)
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("existing final file was replaced: %v", err)
	}
	assertEntry(t, root, staged)
}

func TestPublishUploadCannotRecoverWithoutStage(t *testing.T) {
	root := temporaryRoot(t)
	staged := stageForPublish(t, root)
	if err := root.Link(staged.StageName, testSave); err != nil {
		t.Fatal(err)
	}
	if err := root.Remove(staged.StageName); err != nil {
		t.Fatal(err)
	}
	if err := PublishUpload(t.Context(), root, testOperation, staged); !errors.Is(err, ErrStageMismatch) {
		t.Fatalf("final without a live stage was adopted: %v", err)
	}
	if _, err := root.Lstat(testSave); err != nil {
		t.Fatal(err)
	}
}

func TestPublishUploadRejectsChangedStageContentWithSameLength(t *testing.T) {
	root := temporaryRoot(t)
	staged := stageForPublish(t, root)
	changed := bytes.Clone(testArchive)
	changed[len(changed)-1] ^= 1
	if err := root.WriteFile(staged.StageName, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := PublishUpload(t.Context(), root, testOperation, staged); !errors.Is(err, ErrStageMismatch) {
		t.Fatalf("changed content was accepted: %v", err)
	}
	if _, err := root.Lstat(testSave); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected final entry after a mismatch: %v", err)
	}
}

func TestPublishUploadRejectsWrongRootAndCancelledRequest(t *testing.T) {
	root := temporaryRoot(t)
	staged := stageForPublish(t, root)
	if err := PublishUpload(t.Context(), temporaryRoot(t), testOperation, staged); !errors.Is(err, ErrStageMismatch) {
		t.Fatalf("unexpected wrong-root result: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := PublishUpload(ctx, root, testOperation, staged); !errors.Is(err, context.Canceled) {
		t.Fatalf("unexpected cancelled result: %v", err)
	}
	if _, err := root.Lstat(testSave); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected final entry after cancellation: %v", err)
	}
}

func TestPublishUploadDoesNotFollowSubstitutedNames(t *testing.T) {
	t.Run("stage symlink", func(t *testing.T) {
		root := temporaryRoot(t)
		staged := stageForPublish(t, root)
		if err := root.Rename(staged.StageName, "retained"); err != nil {
			t.Fatal(err)
		}
		if err := root.Symlink("retained", staged.StageName); err != nil {
			t.Fatal(err)
		}
		if err := PublishUpload(t.Context(), root, testOperation, staged); !errors.Is(err, ErrStageMismatch) {
			t.Fatalf("stage symlink was accepted: %v", err)
		}
		if _, err := root.Lstat(testSave); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected final entry: %v", err)
		}
	})
	t.Run("occupied final symlink", func(t *testing.T) {
		root := temporaryRoot(t)
		staged := stageForPublish(t, root)
		if err := root.Symlink(staged.StageName, testSave); err != nil {
			t.Fatal(err)
		}
		if err := PublishUpload(t.Context(), root, testOperation, staged); !errors.Is(err, ErrPublicationConflict) {
			t.Fatalf("final symlink was accepted: %v", err)
		}
		if target, err := root.Readlink(testSave); err != nil || target != staged.StageName {
			t.Fatalf("final symlink changed: %q, %v", target, err)
		}
	})
}

func TestPublishUploadPreservesWinnerAcrossDistinctReceipts(t *testing.T) {
	root := temporaryRoot(t)
	first := stageForPublish(t, root)
	secondOperation := testOperation[:len(testOperation)-1] + "b"
	second, err := StageUpload(t.Context(), root, secondOperation, testSave, bytes.NewReader(testArchive))
	if err != nil {
		t.Fatal(err)
	}
	if err := PublishUpload(t.Context(), root, testOperation, first); err != nil {
		t.Fatal(err)
	}
	if err := PublishUpload(t.Context(), root, secondOperation, second); !errors.Is(err, ErrPublicationConflict) {
		t.Fatalf("unexpected second receipt result: %v", err)
	}
	published, err := root.Lstat(testSave)
	if err != nil {
		t.Fatal(err)
	}
	stage, err := root.Lstat(first.StageName)
	if err != nil || !os.SameFile(stage, published) {
		t.Fatalf("first receipt no longer owns final: %v", err)
	}
	assertEntry(t, root, second)
}
