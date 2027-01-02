// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package saveworker

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
)

func TestListFrozenSavesFiltersAndSortsPublicEntries(t *testing.T) {
	root := temporaryRoot(t)
	files := map[string]string{
		"Zeta.zip": "save1", "Alpha 2.zip": "save2", ".private.zip": "hidden",
		"unsafe..zip": "bad name", ".upload.part": "stage", "unrelated.txt": "ordinary file",
	}
	for name, contents := range files {
		if err := root.WriteFile(name, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := root.Mkdir("directory.zip", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := root.Symlink("Zeta.zip", "link.zip"); err != nil {
		t.Fatal(err)
	}
	got, err := ListFrozenSaves(t.Context(), root)
	want := []SaveEntry{{Name: "Alpha 2.zip", Bytes: 5}, {Name: "Zeta.zip", Bytes: 5}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("list = %v, %v; want %v", got, err, want)
	}
}

func TestListFrozenSavesReadsMoreThanOneDirectoryBatch(t *testing.T) {
	root := temporaryRoot(t)
	for index := 159; index >= 0; index-- {
		name := fmt.Sprintf("save-%03d.zip", index)
		if err := root.WriteFile(name, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := ListFrozenSaves(t.Context(), root)
	if err != nil || len(got) != 160 || got[0].Name != "save-000.zip" || got[159].Name != "save-159.zip" {
		t.Fatalf("list across batches returned %d entries: %v", len(got), err)
	}
}

func TestListFrozenSavesEmptyAndCancelled(t *testing.T) {
	root := temporaryRoot(t)
	got, err := ListFrozenSaves(t.Context(), root)
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("empty list = %v, %v", got, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := ListFrozenSaves(ctx, root); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled list = %v, %v", got, err)
	}
}
