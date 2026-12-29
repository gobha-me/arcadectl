// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package saveworker

import (
	"context"
	"errors"
	"io/fs"
	"os"
)

var (
	ErrRemovalMismatch    = errors.New("save removal evidence cannot be verified")
	ErrRemovalConflict    = errors.New("save removal name belongs to a different file")
	ErrRemovalUnconfirmed = errors.New("save removal durability is unconfirmed")
)

// HoldCompletedSave creates and syncs a no-replace holding link for a completed save.
// The caller must verify the upload receipt, record the removal intent durably and
// hold the exclusive stopped-world claim across all removal phases.
func HoldCompletedSave(ctx context.Context, root *os.Root, upload, removal string, staged StagedUpload) error {
	return holdCompletedSave(ctx, root, upload, removal, staged, (*os.File).Sync)
}

// RemoveHeldSave unlinks the public name and syncs the directory. The caller
// keeps the same stopped-world claim and must verify a durable holding receipt
// before calling. The holding link stays available for retries until the caller
// durably records removal completion.
func RemoveHeldSave(ctx context.Context, root *os.Root, upload, removal string, staged StagedUpload) error {
	return removeHeldSave(ctx, root, upload, removal, staged, (*os.File).Sync)
}

func validRemoval(ctx context.Context, root *os.Root, upload, removal string, staged StagedUpload) bool {
	return validPublication(ctx, root, upload, staged) && removal != upload && operationPattern.MatchString(removal)
}

func openRemovalDirectory(ctx context.Context, root *os.Root, upload, removal string, staged StagedUpload) (*os.File, error) {
	if !validRemoval(ctx, root, upload, removal, staged) {
		return nil, ErrInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := openPublicationDirectory(root, staged.Directory)
	if err != nil {
		return nil, ErrRemovalMismatch
	}
	return dir, nil
}

func verifyRemovalEntry(ctx context.Context, root *os.Root, name string, staged StagedUpload) (os.FileInfo, error) {
	file, info, err := openVerifiedSaveEntry(ctx, root, name, staged)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrStageMismatch) {
		return nil, ErrRemovalMismatch
	}
	if err != nil {
		return nil, err
	}
	_ = file.Close()
	return info, nil
}

func holdCompletedSave(ctx context.Context, root *os.Root, upload, removal string, staged StagedUpload, syncDirectory func(*os.File) error) error {
	dir, err := openRemovalDirectory(ctx, root, upload, removal, staged)
	if err != nil {
		return err
	}
	defer dir.Close()

	save, err := verifyRemovalEntry(ctx, root, staged.SaveName, staged)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	holdingName := "." + removal + ".remove"
	if err := root.Link(staged.SaveName, holdingName); err != nil && !errors.Is(err, fs.ErrExist) {
		return ErrRemovalUnconfirmed
	}
	holding, err := root.Lstat(holdingName)
	if err != nil {
		return ErrRemovalUnconfirmed
	}
	if !holding.Mode().IsRegular() || !os.SameFile(save, holding) {
		return ErrRemovalConflict
	}
	if holding.Size() != staged.Bytes || syncDirectory(dir) != nil {
		return ErrRemovalUnconfirmed
	}
	return nil
}

func removeHeldSave(ctx context.Context, root *os.Root, upload, removal string, staged StagedUpload, syncDirectory func(*os.File) error) error {
	dir, err := openRemovalDirectory(ctx, root, upload, removal, staged)
	if err != nil {
		return err
	}
	defer dir.Close()

	holding, err := verifyRemovalEntry(ctx, root, "."+removal+".remove", staged)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	public, err := root.Lstat(staged.SaveName)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// The verified holding link is evidence for a retry after unlink.
	case err != nil:
		return ErrRemovalUnconfirmed
	case !public.Mode().IsRegular() || !os.SameFile(holding, public):
		return ErrRemovalConflict
	default:
		if err := root.Remove(staged.SaveName); err != nil {
			return ErrRemovalUnconfirmed
		}
	}
	if syncDirectory(dir) != nil {
		return ErrRemovalUnconfirmed
	}
	return nil
}
