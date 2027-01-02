// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package saveworker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"testing"
)

func completedForDownload(t *testing.T, root *os.Root) StagedUpload {
	t.Helper()
	staged := stageForPublish(t, root)
	err := CompleteUpload(t.Context(), root, testOperation, staged, func(context.Context, string, StagedUpload) error {
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return staged
}

func TestOpenCompletedSaveReadsOriginalFromPinnedDescriptor(t *testing.T) {
	root := temporaryRoot(t)
	staged := completedForDownload(t, root)
	r, err := OpenCompletedSave(t.Context(), root, testOperation, staged)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := root.WriteFile("new.zip", []byte("later save"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := root.Rename("new.zip", testSave); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(got, testArchive) {
		t.Fatalf("pinned descriptor did not contain the complete selected save: %q, %v", got, err)
	}
}

func TestOpenCompletedSaveRejectsReplacementAndMutatedBytes(t *testing.T) {
	for _, mode := range []string{"new inode with equal bytes", "same inode with different bytes", "symbolic link"} {
		t.Run(mode, func(t *testing.T) {
			root := temporaryRoot(t)
			staged := completedForDownload(t, root)
			switch mode {
			case "new inode with equal bytes":
				if err := root.WriteFile("new.zip", testArchive, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := root.Rename("new.zip", testSave); err != nil {
					t.Fatal(err)
				}
			case "same inode with different bytes":
				contents := bytes.Clone(testArchive)
				contents[len(contents)-1] ^= 1
				if err := root.WriteFile(testSave, contents, 0o600); err != nil {
					t.Fatal(err)
				}
			case "symbolic link":
				if err := root.Rename(testSave, "original.zip"); err != nil {
					t.Fatal(err)
				}
				if err := root.Symlink("original.zip", testSave); err != nil {
					t.Fatal(err)
				}
			}
			r, err := OpenCompletedSave(t.Context(), root, testOperation, staged)
			if r != nil || !errors.Is(err, ErrDownloadMismatch) {
				t.Fatalf("unexpected download result: %v, %v", r, err)
			}
		})
	}
}

func TestOpenCompletedSaveValidatesDirectoryAndCancellation(t *testing.T) {
	root := temporaryRoot(t)
	staged := completedForDownload(t, root)
	if r, err := OpenCompletedSave(t.Context(), temporaryRoot(t), testOperation, staged); r != nil || !errors.Is(err, ErrDownloadMismatch) {
		t.Fatalf("wrong-root request was accepted: %v, %v", r, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if r, err := OpenCompletedSave(ctx, root, testOperation, staged); r != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled request was accepted: %v, %v", r, err)
	}
	if err := root.Remove(testSave); err != nil {
		t.Fatal(err)
	}
	if r, err := OpenCompletedSave(t.Context(), root, testOperation, staged); r != nil || !errors.Is(err, ErrDownloadMismatch) {
		t.Fatalf("missing save was accepted: %v, %v", r, err)
	}
}

func TestOpenPreexistingSaveReturnsMetadataAndBytesFromThePinnedFile(t *testing.T) {
	root := temporaryRoot(t)
	if err := root.WriteFile("world.zip", testArchive, 0o600); err != nil {
		t.Fatal(err)
	}
	file, entry, err := OpenPreexistingSave(t.Context(), root, "world.zip")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if entry != (SaveEntry{Name: "world.zip", Bytes: int64(len(testArchive))}) {
		t.Fatalf("unexpected entry: %+v", entry)
	}
	if err := root.WriteFile("later.zip", []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := root.Rename("later.zip", "world.zip"); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(file)
	if err != nil || !bytes.Equal(got, testArchive) || int64(len(got)) != entry.Bytes {
		t.Fatalf("descriptor disagreed with returned metadata: %q, %v", got, err)
	}
}

func TestOpenPreexistingSaveRejectsInvalidOrSubstitutedEntries(t *testing.T) {
	root := temporaryRoot(t)
	if err := root.Mkdir("directory.zip", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile("target.zip", testArchive, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := root.Symlink("target.zip", "link.zip"); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"missing.zip", "directory.zip", "link.zip"} {
		file, _, err := OpenPreexistingSave(t.Context(), root, name)
		if file != nil || !errors.Is(err, ErrFrozenSaveMismatch) {
			t.Fatalf("%s: file=%v error=%v", name, file, err)
		}
	}
	for _, name := range []string{"../world.zip", ".hidden.zip", "not-an-archive"} {
		file, _, err := OpenPreexistingSave(t.Context(), root, name)
		if file != nil || !errors.Is(err, ErrInput) {
			t.Fatalf("%s: file=%v error=%v", name, file, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if file, _, err := OpenPreexistingSave(ctx, root, "world.zip"); file != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled request returned %v, %v", file, err)
	}
}
