// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"os"

	"github.com/gobha-me/arcadectl/internal/saveworker"
)

// ResolvedSaveRemoval is the trusted handoff for one guarded request. The
// caller resolves the exact original upload and holds the removal grant on
// the same pinned claim through Remove.
type ResolvedSaveRemoval struct {
	Claim, OriginalUpload saveworker.StoppedSaveClaim
	Saves                 *os.Root
	Recorder              saveworker.LocalUploadCompletionRecorder
	Observe               func(context.Context) (saveworker.StoppedSaveClaim, error)
	AdmitNew              bool
}

func (resolved ResolvedSaveRemoval) Remove(ctx context.Context, request SaveMutationRequest) error {
	claim, expected := resolved.Claim, request.ExpectedServer
	if claim.Operation != request.OperationID {
		return saveworker.ErrRemovalReceiptUnconfirmed
	}
	if expected.Kind != "server" || claim.Namespace != request.Namespace || claim.ServerName != request.ServerName ||
		claim.ServerUID != expected.UID || claim.Generation != expected.Generation {
		return ErrSaveTargetChanged
	}
	err := resolved.Recorder.RemoveManagedSave(ctx, resolved.Saves, claim, resolved.OriginalUpload, request.SaveName, resolved.Observe, resolved.AdmitNew)
	if err == saveworker.ErrRemovalReceiptConflict {
		return ErrSaveRemovalConflict
	}
	return err
}
