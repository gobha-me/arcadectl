// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package saveworker

import (
	"context"
	"encoding/json"
	"errors"
	"os"

	"github.com/gobha-me/arcadectl/internal/privatefs"
)

var ErrRemovalReceiptConflict = errors.New("save removal conflicts with the recorded intent")

// RemoveManagedSave removes only a confirmed managed upload on the original
// claim. The caller holds and observes the exact removal grant and serializes
// work for the operation. Pass admitNew only for a resolved new operation.
// The private store lives on the pinned volume.
func (r LocalUploadCompletionRecorder) RemoveManagedSave(
	ctx context.Context, root *os.Root, removal, original StoppedSaveClaim, name string,
	observe func(context.Context) (StoppedSaveClaim, error), admitNew bool,
) error {
	if ctx == nil || observe == nil || !ValidSaveName(name) || !removal.valid() || !operationPattern.MatchString(removal.Operation) ||
		removal.Operation == original.Operation || removal.Namespace != original.Namespace ||
		removal.ServerName != original.ServerName || removal.ServerUID != original.ServerUID ||
		removal.ClaimName != original.ClaimName || removal.ClaimUID != original.ClaimUID {
		return ErrInput
	}
	if err := removal.verify(ctx, observe); err != nil {
		return err
	}
	staged, err := r.managedUploadAdmission(ctx, original)
	if err != nil {
		return err
	}
	if name == staged.SaveName {
		if err := r.Confirm(ctx, original, staged); err != nil {
			return err
		}
	}
	if !validRemoval(ctx, root, original.Operation, removal.Operation, staged) {
		return ErrInput
	}
	// Bind the removal grant to the original upload operation, inode, digest
	// and length. Replay can clean up only the original holding link.
	receipt, err := encodeUploadWitness("removal-v1", removal, staged)
	if err != nil {
		return err
	}
	body, err := json.Marshal(struct {
		Upload string          `json:"upload"`
		Intent json.RawMessage `json:"intent"`
	}{Upload: original.Operation, Intent: receipt})
	if err != nil || len(body) > uploadCompletionMaxBytes {
		return ErrInput
	}
	prefix := "removal-" + removal.Operation
	intent, holding, completion := prefix+"-intent.json", prefix+"-holding.json", prefix+"-completion.json"
	intentMissing, intentErr := r.confirm(ctx, intent, body)
	if name != staged.SaveName {
		// The exact recorded intent proves which filename this key selected.
		if intentErr == nil {
			return ErrRemovalReceiptConflict
		}
		return ErrDownloadMismatch
	}
	if !intentMissing && errors.Is(intentErr, ErrUploadCompletionConflict) {
		return ErrRemovalReceiptConflict
	}
	if admitNew != intentMissing || (!intentMissing && intentErr != nil) {
		return errors.Join(ErrRemovalReceiptUnconfirmed, intentErr)
	}
	holdMissing, holdErr := r.confirm(ctx, holding, body)
	if !holdMissing && holdErr != nil {
		return errors.Join(ErrRemovalHoldUnconfirmed, holdErr)
	}
	completionMissing, completionErr := r.confirm(ctx, completion, body)
	if !completionMissing {
		if completionErr != nil || intentMissing || holdMissing {
			return errors.Join(ErrRemovalReceiptUnconfirmed, completionErr)
		}
		return CleanupClaimedRemoval(ctx, root, original.Operation, removal, staged, observe)
	}
	if intentMissing {
		if !holdMissing {
			return ErrRemovalReceiptUnconfirmed
		}
		if err := r.recordRemovalPhase(ctx, intent, body); err != nil {
			return err
		}
	}
	if holdMissing {
		err := PrepareClaimedRemoval(ctx, root, original.Operation, removal, staged, observe,
			func(ctx context.Context, _ string, _ StoppedSaveClaim, _ StagedUpload) error {
				return r.recordRemovalPhase(ctx, holding, body)
			})
		if err != nil {
			return err
		}
	}
	return CompleteClaimedRemoval(ctx, root, original.Operation, removal, staged, observe,
		func(ctx context.Context, _ string, _ StoppedSaveClaim, _ StagedUpload) error {
			return r.recordRemovalPhase(ctx, completion, body)
		})
}

func (r LocalUploadCompletionRecorder) recordRemovalPhase(ctx context.Context, name string, body []byte) error {
	// A write or sync error may have left a visible receipt. Confirm a
	// prior exclusive create before allowing the next storage effect.
	if _, err := r.files.CreateExclusive(name, body); err != nil && !errors.Is(err, privatefs.ErrExists) {
		return errors.Join(ErrRemovalReceiptUnconfirmed, err)
	}
	_, err := r.confirm(ctx, name, body)
	if errors.Is(err, ErrUploadCompletionConflict) {
		return ErrRemovalReceiptConflict
	}
	if err != nil {
		return errors.Join(ErrRemovalReceiptUnconfirmed, err)
	}
	return nil
}
