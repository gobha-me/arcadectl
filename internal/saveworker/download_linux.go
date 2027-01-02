// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package saveworker

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
)

var (
	ErrDownloadMismatch   = errors.New("completed save no longer matches its receipt")
	ErrFrozenSaveMismatch = errors.New("archive could not be verified in the frozen save source")
)

// OpenPreexistingSave opens a public archive on an authorized immutable source.
// The caller establishes that the archive predates managed upload receipts and
// keeps the source immutable until the file is closed. A missing or unreadable
// managed receipt must never fall back to this method. The caller closes file.
func OpenPreexistingSave(ctx context.Context, root *os.Root, name string) (*os.File, SaveEntry, error) {
	if ctx == nil || root == nil || !ValidSaveName(name) {
		return nil, SaveEntry{}, ErrInput
	}
	if err := ctx.Err(); err != nil {
		return nil, SaveEntry{}, err
	}
	file, info, err := openRegularSaveEntry(root, name)
	if err != nil {
		return nil, SaveEntry{}, ErrFrozenSaveMismatch
	}
	current, statErr := root.Lstat(name)
	if statErr != nil || !current.Mode().IsRegular() || !os.SameFile(info, current) || current.Size() != info.Size() {
		_ = file.Close()
		return nil, SaveEntry{}, ErrFrozenSaveMismatch
	}
	if err := ctx.Err(); err != nil {
		_ = file.Close()
		return nil, SaveEntry{}, err
	}
	return file, SaveEntry{Name: name, Bytes: info.Size()}, nil
}

// OpenCompletedSave verifies a completed upload against a frozen read source.
// The caller must verify the durable completion receipt and hold the source
// immutable for the entire read. A pinned descriptor survives name replacement
// but cannot protect against an in-place writer. The caller closes the file.
func OpenCompletedSave(ctx context.Context, root *os.Root, operation string, staged StagedUpload) (*os.File, error) {
	if !validPublication(ctx, root, operation, staged) {
		return nil, ErrInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := openPublicationDirectory(root, staged.Directory)
	if err != nil {
		return nil, ErrDownloadMismatch
	}
	defer dir.Close()

	file, _, err := openVerifiedSaveEntry(ctx, root, staged.SaveName, staged)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrStageMismatch) {
		return nil, ErrDownloadMismatch
	}
	if err != nil {
		return nil, err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		_ = file.Close()
		return nil, ErrDownloadMismatch
	}
	if err := ctx.Err(); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}
