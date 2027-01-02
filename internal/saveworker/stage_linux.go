// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

// Package saveworker operates under a filesystem root the caller has already
// pinned and authorized for a stopped server.
package saveworker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"os"
	"regexp"
	"syscall"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
)

// MaxUploadBytes bounds the archive itself. The HTTP entry point must
// separately enforce its limit on the complete request body.
const MaxUploadBytes = adminv1.MaxSaveUploadBytes

var (
	ErrInput       = errors.New("invalid save upload")
	ErrTooLarge    = errors.New("save upload exceeds its byte limit")
	ErrPending     = errors.New("save upload already has a staging entry")
	ErrStorage     = errors.New("unable to stage save upload")
	ErrCleanup     = errors.New("incomplete save staging entry may remain")
	ErrUnconfirmed = errors.New("save staging durability is unconfirmed")
)

var operationPattern = regexp.MustCompile("^ao-[a-z2-7]{52}$")

// ValidSaveName reports whether name is an accepted public archive basename.
func ValidSaveName(name string) bool {
	return adminv1.ValidSaveName(name)
}

var zipSignature = [4]byte{'P', 'K', 3, 4}

type diskIdentity struct {
	Device uint64
	Inode  uint64
}

// StagedUpload identifies the file and directory for a later publish step.
// It carries no proof of a controller lease or permission to publish.
type StagedUpload struct {
	StageName string
	SaveName  string
	Bytes     int64
	Digest    [sha256.Size]byte
	Directory diskIdentity
	File      diskIdentity
}

type stageSync struct {
	file      func(*os.File) error
	directory func(*os.File) error
}

// StageUpload writes a private staging file without altering any final save
// name. ErrUnconfirmed returns the retained entry's identity for readback.
// ErrCleanup requires cleanup of an incomplete stage before retrying. An
// interrupted source must support cancellation if its Read can block.
func StageUpload(ctx context.Context, root *os.Root, operation, saveName string, body io.Reader) (StagedUpload, error) {
	return stageUpload(ctx, root, operation, saveName, body, MaxUploadBytes, stageSync{(*os.File).Sync, (*os.File).Sync})
}

type contextReader struct {
	context.Context
	body io.Reader
}

func (reader contextReader) Read(buffer []byte) (int, error) {
	if err := reader.Err(); err != nil {
		return 0, err
	}
	return reader.body.Read(buffer)
}

func stageUpload(
	ctx context.Context, root *os.Root, operation, saveName string, body io.Reader, limit int64, sync stageSync,
) (StagedUpload, error) {
	return stageUploadWithLength(ctx, root, operation, saveName, body, limit, -1, sync)
}

func stageUploadWithLength(
	ctx context.Context, root *os.Root, operation, saveName string, body io.Reader, limit, contentLength int64, sync stageSync,
) (result StagedUpload, failure error) {
	var empty StagedUpload
	if ctx == nil || root == nil || body == nil || limit < int64(len(zipSignature)) || !operationPattern.MatchString(operation) ||
		!ValidSaveName(saveName) {
		return empty, ErrInput
	}
	reader := contextReader{ctx, body}
	if err := readUploadPrefix(reader); err != nil {
		return empty, err
	}

	dir, err := root.Open(".")
	if err != nil {
		return empty, ErrStorage
	}
	defer dir.Close()
	directory, err := identity(dir)
	if err != nil {
		return empty, ErrStorage
	}

	stageName := "." + operation + ".part"
	stage, err := root.OpenFile(stageName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	switch {
	case errors.Is(err, fs.ErrExist):
		return empty, ErrPending
	case err != nil:
		return empty, ErrStorage
	}

	retained := false
	defer func() {
		stage.Close()
		if !retained {
			if err := root.Remove(stageName); err != nil && !errors.Is(err, fs.ErrNotExist) {
				failure = errors.Join(failure, ErrCleanup)
			}
		}
	}()

	digest := sha256.New()
	written, err := copyUploadArchive(ctx, reader, io.MultiWriter(stage, digest), limit, contentLength)
	if err != nil {
		return empty, err
	}
	file, err := identity(stage)
	if err != nil || sync.file(stage) != nil || stage.Close() != nil {
		return empty, ErrStorage
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}

	result = StagedUpload{
		StageName: stageName, SaveName: saveName, Bytes: written,
		Digest: [sha256.Size]byte(digest.Sum(nil)), Directory: directory, File: file,
	}
	retained = true
	// Once the staging entry is retained, report its sync outcome even when
	// the request has been cancelled. The receipt owner must reconcile it.
	if sync.directory(dir) != nil {
		return result, ErrUnconfirmed
	}
	return result, nil
}

func readUploadPrefix(reader io.Reader) error {
	var signature bytes.Buffer
	// Copy preserves a terminal source error returned with the last
	// signature bytes. The limited reader keeps this buffer at four bytes.
	if _, err := io.Copy(&signature, io.LimitReader(reader, int64(len(zipSignature)))); err != nil {
		return err
	}
	if !bytes.Equal(signature.Bytes(), zipSignature[:]) {
		return ErrInput
	}
	return nil
}

// copyUploadArchive includes the validated prefix in the destination and byte
// count. Check framing only after the bounded read establishes EOF.
func copyUploadArchive(ctx context.Context, reader io.Reader, target io.Writer, limit, contentLength int64) (int64, error) {
	if _, err := target.Write(zipSignature[:]); err != nil {
		return 0, ErrStorage
	}
	limited := &io.LimitedReader{R: reader, N: limit - int64(len(zipSignature))}
	written, err := io.Copy(target, limited)
	if err != nil {
		return 0, err
	}
	if limited.N == 0 {
		var excess [1]byte
		switch _, err = io.ReadFull(reader, excess[:]); {
		case err == nil:
			return 0, ErrTooLarge
		case !errors.Is(err, io.EOF):
			return 0, err
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	length := written + int64(len(zipSignature))
	if contentLength >= 0 && length != contentLength {
		return 0, ErrInput
	}
	return length, nil
}

func identity(file *os.File) (diskIdentity, error) {
	info, err := file.Stat()
	if err != nil {
		return diskIdentity{}, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return diskIdentity{}, ErrStorage
	}
	return diskIdentity{Device: uint64(stat.Dev), Inode: stat.Ino}, nil
}
