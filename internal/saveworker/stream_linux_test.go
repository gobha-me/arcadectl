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

func TestStreamFrozenSaveUsesExactManagedOrPreexistingSource(t *testing.T) {
	root := temporaryRoot(t)
	staged := completedForDownload(t, root)
	if err := root.WriteFile("older.zip", testArchive, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, selection := range []FrozenSaveSelection{
		{Name: testSave, Origin: ManagedSaveOrigin, UploadOperation: testOperation, Completion: &staged},
		{Name: "older.zip", Origin: PreexistingSaveOrigin},
	} {
		t.Run(selection.Name, func(t *testing.T) {
			releases := 0
			var stream io.Reader
			release := func() error {
				releases++
				file := stream.(*io.LimitedReader).R.(contextReader).body.(*os.File)
				if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
					t.Fatalf("descriptor was not closed before snapshot release: %v", err)
				}
				return nil
			}
			err := StreamFrozenSave(t.Context(), root, selection, release, func(entry SaveEntry, reader io.Reader) error {
				stream = reader
				if releases != 0 {
					t.Fatal("snapshot released while reading")
				}
				got, err := io.ReadAll(reader)
				if err != nil || !bytes.Equal(got, testArchive) || entry.Name != selection.Name || entry.Bytes != int64(len(got)) {
					t.Fatalf("incorrect archive stream: %v, %+v", err, entry)
				}
				return nil
			})
			if err != nil || releases != 1 {
				t.Fatalf("stream failed: %v, releases=%d", err, releases)
			}
		})
	}
}

func TestStreamFrozenSaveRejectsMissingManagedReceiptWithoutFallback(t *testing.T) {
	root := temporaryRoot(t)
	staged := completedForDownload(t, root)
	releaseErr := errors.New("snapshot release failed")
	releases := 0
	for _, selection := range []FrozenSaveSelection{
		{Name: testSave, Origin: ManagedSaveOrigin, UploadOperation: testOperation},
		{Name: "other.zip", Origin: ManagedSaveOrigin, UploadOperation: testOperation, Completion: &staged},
	} {
		err := StreamFrozenSave(t.Context(), root, selection, func() error {
			releases++
			return releaseErr
		}, func(SaveEntry, io.Reader) error {
			t.Fatal("managed error started a fallback stream")
			return nil
		})
		if !errors.Is(err, ErrDownloadMismatch) || !errors.Is(err, releaseErr) {
			t.Fatalf("lost failure: %v", err)
		}
	}
	if releases != 2 {
		t.Fatalf("release calls=%d, want 2", releases)
	}
}

func TestStreamFrozenSaveRejectsPartialAndCancelledReads(t *testing.T) {
	root := temporaryRoot(t)
	if err := root.WriteFile("older.zip", testArchive, 0o600); err != nil {
		t.Fatal(err)
	}
	selection := FrozenSaveSelection{Name: "older.zip", Origin: PreexistingSaveOrigin}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	releases := 0
	releaseErr := errors.New("snapshot release failed")
	release := func() error {
		releases++
		return releaseErr
	}
	err := StreamFrozenSave(ctx, root, selection, release, func(SaveEntry, io.Reader) error {
		return nil
	})
	if !errors.Is(err, io.ErrUnexpectedEOF) || !errors.Is(err, releaseErr) {
		t.Fatalf("partial stream returned %v", err)
	}
	err = StreamFrozenSave(ctx, root, selection, release, func(_ SaveEntry, reader io.Reader) error {
		cancel()
		if _, err := reader.Read(make([]byte, 1)); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled read returned %v", err)
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) || !errors.Is(err, releaseErr) || releases != 2 {
		t.Fatalf("cancelled stream returned %v with %d releases", err, releases)
	}
}
