// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package saveworker

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"testing"
)

const removalOperation = "ao-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
const removalHoldingName = "." + removalOperation + ".remove"

func TestHeldRemovalRecoversFromDirectorySyncFailures(t *testing.T) {
	root := temporaryRoot(t)
	ctx := t.Context()
	staged := completedForDownload(t, root)
	syncFailure := func(*os.File) error { return errors.New("directory sync failed") }

	if err := holdCompletedSave(ctx, root, testOperation, removalOperation, staged, syncFailure); !errors.Is(err, ErrRemovalUnconfirmed) {
		t.Fatalf("uncertain hold reported %v", err)
	}
	if err := HoldCompletedSave(ctx, root, testOperation, removalOperation, staged); err != nil {
		t.Fatal(err)
	}
	if data, err := root.ReadFile(testSave); err != nil || !bytes.Equal(data, testArchive) {
		t.Fatalf("hold changed the public save: %v", err)
	}
	if err := removeHeldSave(ctx, root, testOperation, removalOperation, staged, syncFailure); !errors.Is(err, ErrRemovalUnconfirmed) {
		t.Fatalf("uncertain unlink reported %v", err)
	}
	if err := RemoveHeldSave(ctx, root, testOperation, removalOperation, staged); err != nil {
		t.Fatal(err)
	}
	if _, err := root.Lstat(testSave); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("public save is still present: %v", err)
	}
	if data, err := root.ReadFile(removalHoldingName); err != nil || !bytes.Equal(data, testArchive) {
		t.Fatalf("retry lost holding evidence: %v", err)
	}
}

func TestHeldRemovalPreservesForeignEntries(t *testing.T) {
	t.Run("equal bytes under holding name", func(t *testing.T) {
		root := temporaryRoot(t)
		staged := completedForDownload(t, root)
		if err := root.WriteFile(removalHoldingName, testArchive, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := HoldCompletedSave(t.Context(), root, testOperation, removalOperation, staged); !errors.Is(err, ErrRemovalConflict) {
			t.Fatalf("foreign holding entry reported %v", err)
		}
		if err := RemoveHeldSave(t.Context(), root, testOperation, removalOperation, staged); !errors.Is(err, ErrRemovalMismatch) {
			t.Fatalf("foreign holding entry authorized unlink: %v", err)
		}
		if _, err := root.Lstat(testSave); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("later public save with equal bytes", func(t *testing.T) {
		root := temporaryRoot(t)
		staged := completedForDownload(t, root)
		if err := HoldCompletedSave(t.Context(), root, testOperation, removalOperation, staged); err != nil {
			t.Fatal(err)
		}
		if err := root.WriteFile("new.zip", testArchive, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := root.Rename("new.zip", testSave); err != nil {
			t.Fatal(err)
		}
		if err := RemoveHeldSave(t.Context(), root, testOperation, removalOperation, staged); !errors.Is(err, ErrRemovalConflict) {
			t.Fatalf("later public save reported %v", err)
		}
		public, err := root.Lstat(testSave)
		if err != nil {
			t.Fatal(err)
		}
		held, err := root.Lstat(removalHoldingName)
		if err != nil || os.SameFile(public, held) {
			t.Fatalf("replacement or held file was lost: %v", err)
		}
	})
}

func TestHeldRemovalRejectsAbsentEvidence(t *testing.T) {
	root := temporaryRoot(t)
	staged := completedForDownload(t, root)
	if err := RemoveHeldSave(t.Context(), root, testOperation, removalOperation, staged); !errors.Is(err, ErrRemovalMismatch) {
		t.Fatalf("missing holding link authorized unlink: %v", err)
	}
	if err := root.Remove(testSave); err != nil {
		t.Fatal(err)
	}
	if err := HoldCompletedSave(t.Context(), root, testOperation, removalOperation, staged); !errors.Is(err, ErrRemovalMismatch) {
		t.Fatalf("missing source authorized a hold: %v", err)
	}
	if err := RemoveHeldSave(t.Context(), root, testOperation, removalOperation, staged); !errors.Is(err, ErrRemovalMismatch) {
		t.Fatalf("two absent names authorized completion: %v", err)
	}
	if err := HoldCompletedSave(t.Context(), root, testOperation, testOperation, staged); !errors.Is(err, ErrInput) {
		t.Fatalf("upload operation was accepted as removal operation: %v", err)
	}
}
