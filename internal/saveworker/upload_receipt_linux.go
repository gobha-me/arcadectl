// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package saveworker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"unicode/utf8"

	"github.com/gobha-me/arcadectl/internal/privatefs"
)

// ErrUploadCompletionConflict means the operation already has different
// completion evidence in the private store.
var ErrUploadCompletionConflict = errors.New("save upload completion receipt conflicts with the recorded result")

const uploadCompletionMaxBytes = 4096

// LocalUploadCompletionRecorder keeps local upload admission and completion
// witnesses. The caller owns the opened, durable private store, separate from
// the save directory and within the worker's authorized storage lifetime.
type LocalUploadCompletionRecorder struct {
	files uploadCompletionFiles
}

type uploadCompletionFiles interface {
	CreateExclusive(string, []byte) (privatefs.FileIdentity, error)
	Pin(string, int64) ([]byte, privatefs.FileIdentity, *privatefs.FilePin, error)
}

// NewLocalUploadCompletionRecorder uses an already opened private store.
func NewLocalUploadCompletionRecorder(files *privatefs.Store) LocalUploadCompletionRecorder {
	return LocalUploadCompletionRecorder{files: files}
}

type uploadCompletionWitness struct {
	Version string           `json:"version"`
	Claim   StoppedSaveClaim `json:"claim"`
	Archive StagedUpload     `json:"archive"`
}

// CompleteOrRecoverClaimedUpload completes or resumes an upload under the
// controller's exclusive stopped-world grant. The caller holds that grant
// throughout and supplies the live claim observer and exact staged receipt.
// An absent witness permits publication. A confirmed durable witness permits
// only stage cleanup, including a retry after the stage was already retired.
// CompleteAdmittedClaimedUpload verifies write-ahead admission before calling
// this method.
func (r LocalUploadCompletionRecorder) CompleteOrRecoverClaimedUpload(
	ctx context.Context, root *os.Root, claim StoppedSaveClaim, staged StagedUpload,
	observe func(context.Context) (StoppedSaveClaim, error),
) error {
	if root == nil || observe == nil {
		return ErrInput
	}
	name, body, err := r.witness(ctx, claim, staged)
	if err != nil {
		return err
	}
	switch missing, err := r.confirm(ctx, name, body); {
	case missing:
		return CompleteClaimedUpload(ctx, root, claim, staged, observe, r.Record)
	case err == nil:
		return CleanupClaimedUpload(ctx, root, claim, staged, observe)
	case errors.Is(err, ErrUploadCompletionConflict):
		return err
	default:
		return errors.Join(ErrCompletionUnconfirmed, err)
	}
}

// Record is the completion callback for CompleteClaimedUpload. It requires
// the caller's verified claim and published staging result.
func (r LocalUploadCompletionRecorder) Record(ctx context.Context, claim StoppedSaveClaim, staged StagedUpload) error {
	name, body, err := r.witness(ctx, claim, staged)
	if err != nil {
		return err
	}
	if _, err := r.files.CreateExclusive(name, body); err != nil && !errors.Is(err, privatefs.ErrExists) {
		// The name may be visible after a failed sync. Leave both it and the
		// stage in place until a retry can establish the exact durable result.
		return err
	}
	_, err = r.confirm(ctx, name, body)
	return err
}

// Confirm checks an existing receipt for an exact durable match. After
// confirmation the caller can retry CleanupClaimedUpload with the exclusive
// claim held.
func (r LocalUploadCompletionRecorder) Confirm(ctx context.Context, claim StoppedSaveClaim, staged StagedUpload) error {
	name, body, err := r.witness(ctx, claim, staged)
	if err != nil {
		return err
	}
	_, err = r.confirm(ctx, name, body)
	return err
}

// Only the initial lookup can establish absence. If a pinned witness vanishes
// during confirmation, the result is inconclusive even if the error is the same.
func (r LocalUploadCompletionRecorder) confirm(ctx context.Context, name string, expected []byte) (missing bool, err error) {
	body, _, pin, err := r.files.Pin(name, uploadCompletionMaxBytes)
	if err != nil {
		return err == privatefs.ErrNotFound, err
	}
	defer pin.Close()
	if !bytes.Equal(body, expected) {
		return false, ErrUploadCompletionConflict
	}
	if err := pin.Confirm(); err != nil {
		return false, err
	}
	return false, ctx.Err()
}

func (r LocalUploadCompletionRecorder) witness(ctx context.Context, claim StoppedSaveClaim, staged StagedUpload) (string, []byte, error) {
	if ctx == nil || r.files == nil || !claim.valid() || !validUploadWitness(claim.Operation, staged) {
		return "", nil, ErrInput
	}
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	body, err := encodeUploadWitness("v1", claim, staged)
	if err != nil {
		return "", nil, err
	}
	return uploadCompletionName(claim.Operation), body, nil
}

func uploadCompletionName(operation string) string {
	return "upload-completion-" + operation + ".json"
}

func encodeUploadWitness(version string, claim StoppedSaveClaim, staged StagedUpload) ([]byte, error) {
	// JSON replaces invalid UTF-8. Reject it so distinct claim identities
	// cannot serialize to the same witness. Bound the input before encoding.
	remaining := uploadCompletionMaxBytes
	for _, field := range []string{claim.Namespace, claim.ServerName, claim.ServerUID, claim.ClaimName, claim.ClaimUID, claim.LeaseUID, claim.Fence} {
		if len(field) > remaining || !utf8.ValidString(field) {
			return nil, ErrInput
		}
		remaining -= len(field)
	}
	body, err := json.Marshal(uploadCompletionWitness{Version: version, Claim: claim, Archive: staged})
	if err != nil || len(body) > uploadCompletionMaxBytes {
		return nil, ErrInput
	}
	return body, nil
}

// ConfirmedManagedSave resolves only the supplied original upload on this
// private store. Its caller must already have pinned the retained volume and
// resolved the original upload claim. A missing receipt is never preexisting
// save provenance.
func (r LocalUploadCompletionRecorder) ConfirmedManagedSave(ctx context.Context, original StoppedSaveClaim, name string) (FrozenSaveSelection, error) {
	if !ValidSaveName(name) {
		return FrozenSaveSelection{}, ErrInput
	}
	staged, err := r.managedUploadAdmission(ctx, original)
	if err != nil {
		return FrozenSaveSelection{}, err
	}
	if staged.SaveName != name {
		return FrozenSaveSelection{}, ErrDownloadMismatch
	}
	if err := r.Confirm(ctx, original, staged); err != nil {
		return FrozenSaveSelection{}, err
	}
	return FrozenSaveSelection{Name: name, Origin: ManagedSaveOrigin, UploadOperation: original.Operation, Completion: &staged}, nil
}

func (r LocalUploadCompletionRecorder) managedUploadAdmission(ctx context.Context, original StoppedSaveClaim) (StagedUpload, error) {
	if ctx == nil || r.files == nil || !original.valid() || !operationPattern.MatchString(original.Operation) {
		return StagedUpload{}, ErrInput
	}
	receipt, err := r.loadUploadAdmission(ctx, original.Operation)
	if err != nil {
		return StagedUpload{}, err
	}
	if receipt.Claim != original {
		return StagedUpload{}, ErrDownloadMismatch
	}
	return receipt.Archive, nil
}
