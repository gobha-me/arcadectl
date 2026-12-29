// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package saveworker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"unicode/utf8"

	"github.com/gobha-me/arcadectl/internal/privatefs"
)

// ErrUploadCompletionConflict means the operation already has different
// completion evidence in the private store.
var ErrUploadCompletionConflict = errors.New("save upload completion receipt conflicts with the recorded result")

const uploadCompletionMaxBytes = 4096

// LocalUploadCompletionRecorder keeps local completion witnesses. The caller
// owns the opened, durable private store, separate from the save directory.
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
	return r.confirm(ctx, name, body)
}

// Confirm checks an existing receipt for an exact durable match. After
// confirmation the caller can retry CleanupClaimedUpload with the exclusive
// claim held.
func (r LocalUploadCompletionRecorder) Confirm(ctx context.Context, claim StoppedSaveClaim, staged StagedUpload) error {
	name, body, err := r.witness(ctx, claim, staged)
	if err != nil {
		return err
	}
	return r.confirm(ctx, name, body)
}

func (r LocalUploadCompletionRecorder) confirm(ctx context.Context, name string, expected []byte) error {
	body, _, pin, err := r.files.Pin(name, uploadCompletionMaxBytes)
	if err != nil {
		return err
	}
	defer pin.Close()
	if !bytes.Equal(body, expected) {
		return ErrUploadCompletionConflict
	}
	if err := pin.Confirm(); err != nil {
		return err
	}
	return ctx.Err()
}

func (r LocalUploadCompletionRecorder) witness(ctx context.Context, claim StoppedSaveClaim, staged StagedUpload) (string, []byte, error) {
	if ctx == nil || r.files == nil || !claim.valid() || !validUploadWitness(claim.Operation, staged) {
		return "", nil, ErrInput
	}
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	// JSON replaces invalid UTF-8. Reject it so distinct claim identities
	// cannot serialize to the same witness. Bound the input before encoding.
	remaining := uploadCompletionMaxBytes
	for _, field := range []string{claim.Namespace, claim.ServerName, claim.ServerUID, claim.ClaimName, claim.ClaimUID, claim.LeaseUID, claim.Fence} {
		if len(field) > remaining || !utf8.ValidString(field) {
			return "", nil, ErrInput
		}
		remaining -= len(field)
	}
	body, err := json.Marshal(uploadCompletionWitness{Version: "v1", Claim: claim, Archive: staged})
	if err != nil || len(body) > uploadCompletionMaxBytes {
		return "", nil, ErrInput
	}
	return "upload-completion-" + claim.Operation + ".json", body, nil
}
