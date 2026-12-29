// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package saveworker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"os"
	"syscall"
)

var (
	ErrStageMismatch          = errors.New("save staging receipt cannot be verified")
	ErrPublicationConflict    = errors.New("save name already belongs to a different file")
	ErrPublicationUnconfirmed = errors.New("save publication durability is unconfirmed")
)

// PublishUpload publishes an exact staged file without overwriting another
// save. The caller must hold the exclusive stopped-world claim and have a
// durable staging receipt. It records completion after this returns nil, then
// cleans the stage separately. This operation leaves the staging name in place
// on every outcome, including a successful retry.
func PublishUpload(ctx context.Context, root *os.Root, operation string, staged StagedUpload) error {
	return publishUpload(ctx, root, operation, staged, (*os.File).Sync)
}

func validPublication(ctx context.Context, root *os.Root, operation string, staged StagedUpload) bool {
	return ctx != nil && root != nil && validUploadWitness(operation, staged)
}

func validUploadWitness(operation string, staged StagedUpload) bool {
	return operationPattern.MatchString(operation) &&
		staged.StageName == "."+operation+".part" && ValidSaveName(staged.SaveName) &&
		staged.Bytes >= int64(len(zipSignature)) && staged.Bytes <= MaxUploadBytes
}

func openPublicationDirectory(root *os.Root, expected diskIdentity) (*os.File, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, ErrStageMismatch
	}
	observed, err := identity(dir)
	if err != nil || observed != expected {
		_ = dir.Close()
		return nil, ErrStageMismatch
	}
	return dir, nil
}

func verifyStagingEntry(ctx context.Context, root *os.Root, staged StagedUpload) (os.FileInfo, error) {
	file, info, err := openVerifiedSaveEntry(ctx, root, staged.StageName, staged)
	if err != nil {
		return nil, err
	}
	_ = file.Close()
	return info, nil
}

func openRegularSaveEntry(root *os.Root, name string) (*os.File, os.FileInfo, error) {
	// Do not follow a substituted symlink or block on a substituted FIFO.
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, fs.ErrNotExist
	}
	if err != nil {
		return nil, nil, ErrStageMismatch
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, nil, ErrStageMismatch
	}
	return file, info, nil
}

func openVerifiedSaveEntry(ctx context.Context, root *os.Root, name string, staged StagedUpload) (*os.File, os.FileInfo, error) {
	stage, info, err := openRegularSaveEntry(root, name)
	if err != nil {
		return nil, nil, err
	}
	retain := false
	defer func() {
		if !retain {
			_ = stage.Close()
		}
	}()
	if info.Size() != staged.Bytes {
		return nil, nil, ErrStageMismatch
	}
	observed, err := identity(stage)
	if err != nil || observed != staged.File {
		return nil, nil, ErrStageMismatch
	}

	hash := sha256.New()
	reader := contextReader{Context: ctx, body: stage}
	length, err := io.Copy(hash, io.LimitReader(reader, staged.Bytes+1))
	if cancelled := ctx.Err(); cancelled != nil {
		return nil, nil, cancelled
	}
	if err != nil || length != staged.Bytes || !bytes.Equal(hash.Sum(nil), staged.Digest[:]) {
		return nil, nil, ErrStageMismatch
	}
	current, err := root.Lstat(name)
	if err != nil || !current.Mode().IsRegular() || !os.SameFile(info, current) || current.Size() != staged.Bytes {
		return nil, nil, ErrStageMismatch
	}
	retain = true
	return stage, info, nil
}

func publishUpload(ctx context.Context, root *os.Root, operation string, staged StagedUpload, syncDirectory func(*os.File) error) error {
	if !validPublication(ctx, root, operation, staged) {
		return ErrInput
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	dir, err := openPublicationDirectory(root, staged.Directory)
	if err != nil {
		return err
	}
	defer dir.Close()

	info, err := verifyStagingEntry(ctx, root, staged)
	if errors.Is(err, fs.ErrNotExist) {
		return ErrStageMismatch
	}
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	linkErr := root.Link(staged.StageName, staged.SaveName)
	if linkErr != nil && !errors.Is(linkErr, fs.ErrExist) {
		return ErrPublicationUnconfirmed
	}
	final, err := root.Lstat(staged.SaveName)
	if err != nil {
		return ErrPublicationUnconfirmed
	}
	if !final.Mode().IsRegular() || !os.SameFile(info, final) {
		return ErrPublicationConflict
	}
	if final.Size() != staged.Bytes || syncDirectory(dir) != nil {
		return ErrPublicationUnconfirmed
	}
	return nil
}
