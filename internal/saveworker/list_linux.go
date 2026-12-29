// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package saveworker

import (
	"context"
	"io"
	"os"
	"slices"
	"strings"
)

type SaveEntry struct {
	Name  string
	Bytes int64
}

// ListFrozenSaves reads metadata from an already pinned, immutable save source.
// Only regular files with accepted public save names appear in the result.
// The caller supplies and holds the read snapshot for the entire operation.
func ListFrozenSaves(ctx context.Context, root *os.Root) ([]SaveEntry, error) {
	if ctx == nil || root == nil {
		return nil, ErrInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()

	saves := make([]SaveEntry, 0)
	for {
		entries, readErr := dir.ReadDir(128)
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			name := entry.Name()
			if !ValidSaveName(name) {
				continue
			}
			info, err := root.Lstat(name)
			if err != nil {
				return nil, err
			}
			if info.Mode().IsRegular() {
				saves = append(saves, SaveEntry{Name: name, Bytes: info.Size()})
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, readErr
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	slices.SortFunc(saves, func(a, b SaveEntry) int { return strings.Compare(a.Name, b.Name) })
	return saves, nil
}
