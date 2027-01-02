// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package saveworker

import (
	"context"
	"errors"
	"io"
	"os"
)

type SaveReadOrigin uint8

const (
	PreexistingSaveOrigin SaveReadOrigin = iota + 1
	ManagedSaveOrigin
)

// FrozenSaveSelection carries provenance established by the controller.
// Only a managed upload has an upload operation and verified completion receipt.
type FrozenSaveSelection struct {
	Name            string
	Origin          SaveReadOrigin
	UploadOperation string
	Completion      *StagedUpload
}

// StreamFrozenSave consumes an authorized immutable snapshot synchronously.
// The caller supplies the trusted selection and transfers release ownership on
// entry. The descriptor closes before release, including on an early read or
// consumer failure. The consumer must finish reading and writing before return.
func StreamFrozenSave(
	ctx context.Context, root *os.Root, selection FrozenSaveSelection,
	release func() error, consume func(SaveEntry, io.Reader) error,
) (err error) {
	if release == nil {
		return ErrInput
	}
	defer func() { err = errors.Join(err, release()) }()
	if consume == nil {
		return ErrInput
	}

	file, entry, err := openFrozenSelection(ctx, root, selection)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	reader := &io.LimitedReader{R: contextReader{Context: ctx, body: file}, N: entry.Bytes}
	consumeErr := consume(entry, reader)
	if cancelled := ctx.Err(); consumeErr != nil || cancelled != nil {
		return errors.Join(consumeErr, cancelled)
	}
	if reader.N != 0 {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func openFrozenSelection(ctx context.Context, root *os.Root, selection FrozenSaveSelection) (*os.File, SaveEntry, error) {
	switch selection.Origin {
	case PreexistingSaveOrigin:
		if selection.UploadOperation != "" || selection.Completion != nil {
			return nil, SaveEntry{}, ErrInput
		}
		return OpenPreexistingSave(ctx, root, selection.Name)
	case ManagedSaveOrigin:
		if selection.Completion == nil || selection.Completion.SaveName != selection.Name {
			return nil, SaveEntry{}, ErrDownloadMismatch
		}
		file, err := OpenCompletedSave(ctx, root, selection.UploadOperation, *selection.Completion)
		if err != nil {
			return nil, SaveEntry{}, err
		}
		// OpenCompletedSave verified this length against the pinned descriptor.
		return file, SaveEntry{Name: selection.Name, Bytes: selection.Completion.Bytes}, nil
	default:
		return nil, SaveEntry{}, ErrInput
	}
}
