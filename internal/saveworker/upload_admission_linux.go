// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package saveworker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/gobha-me/arcadectl/internal/privatefs"
)

var (
	ErrUploadAdmissionMissing     = errors.New("save upload has no admission receipt")
	ErrUploadAdmissionUnconfirmed = errors.New("durable save upload admission receipt is unconfirmed")
	ErrUploadAdmissionConflict    = errors.New("save upload conflicts with existing receipt or stage evidence")
)

const uploadAdmissionVersion = "admission-v1"

// UploadArchiveIdentity identifies the archive bytes supplied for a retry.
type UploadArchiveIdentity struct {
	SaveName string
	Bytes    int64
	Digest   [sha256.Size]byte
}

func (staged StagedUpload) archiveIdentity() UploadArchiveIdentity {
	return UploadArchiveIdentity{SaveName: staged.SaveName, Bytes: staged.Bytes, Digest: staged.Digest}
}

// AdmitClaimedUpload stages a fresh request and durably records its verified
// claim and stage. The worker holds the exclusive stopped-world grant and
// serializes work for this operation across staging, admission and completion.
// Only a stage created and sealed by this call can receive a fresh admission.
func (r LocalUploadCompletionRecorder) AdmitClaimedUpload(
	ctx context.Context, root *os.Root, claim StoppedSaveClaim, saveName string, body io.Reader,
	observe func(context.Context) (StoppedSaveClaim, error),
) (UploadArchiveIdentity, error) {
	return r.AdmitClaimedUploadWithLength(ctx, root, claim, saveName, body, -1, observe)
}

// AdmitClaimedUploadWithLength checks a known stream length before sealing the
// stage and recording admission. A negative length indicates unknown framing.
func (r LocalUploadCompletionRecorder) AdmitClaimedUploadWithLength(
	ctx context.Context, root *os.Root, claim StoppedSaveClaim, saveName string, body io.Reader, contentLength int64,
	observe func(context.Context) (StoppedSaveClaim, error),
) (UploadArchiveIdentity, error) {
	var empty UploadArchiveIdentity
	if ctx == nil || root == nil || observe == nil || r.files == nil || body == nil ||
		!claim.valid() || !operationPattern.MatchString(claim.Operation) || !ValidSaveName(saveName) {
		return empty, ErrInput
	}
	if err := claim.verify(ctx, observe); err != nil {
		return empty, err
	}
	name := uploadAdmissionName(claim.Operation)
	for _, existing := range []string{name, uploadCompletionName(claim.Operation)} {
		_, _, pin, err := r.files.Pin(existing, uploadCompletionMaxBytes)
		switch err {
		case privatefs.ErrNotFound:
			continue
		case nil:
			_ = pin.Close()
			return empty, ErrUploadAdmissionConflict
		default:
			return empty, errors.Join(ErrUploadAdmissionUnconfirmed, err)
		}
	}
	staged, err := stageUploadWithLength(ctx, root, claim.Operation, saveName, body, MaxUploadBytes, contentLength,
		stageSync{(*os.File).Sync, (*os.File).Sync})
	if err != nil {
		return empty, err
	}
	dir, err := openPublicationDirectory(root, staged.Directory)
	if err != nil {
		return empty, err
	}
	defer dir.Close()
	if _, err := verifyStagingEntry(ctx, root, staged); err != nil {
		return empty, err
	}
	encoded, err := encodeUploadWitness(uploadAdmissionVersion, claim, staged)
	if err != nil {
		return empty, err
	}
	if err := claim.verify(ctx, observe); err != nil {
		return empty, err
	}
	if _, err := r.files.CreateExclusive(name, encoded); err != nil {
		if errors.Is(err, privatefs.ErrExists) {
			return empty, ErrUploadAdmissionConflict
		}
		return empty, errors.Join(ErrUploadAdmissionUnconfirmed, err)
	}
	receipt, err := r.loadUploadAdmission(ctx, claim.Operation)
	if err != nil {
		return empty, errors.Join(ErrUploadAdmissionUnconfirmed, err)
	}
	if receipt.Claim != claim || receipt.Archive != staged {
		return empty, ErrUploadAdmissionConflict
	}
	if err := claim.verify(ctx, observe); err != nil {
		return empty, errors.Join(ErrUploadAdmissionUnconfirmed, err)
	}
	return staged.archiveIdentity(), nil
}

// RetryAdmittedClaimedUpload hashes the supplied bounded archive through EOF
// before resuming durable admission. The caller must resolve the original
// operation, save root, private recorder and exclusive grant first.
func (r LocalUploadCompletionRecorder) RetryAdmittedClaimedUpload(
	ctx context.Context, root *os.Root, claim StoppedSaveClaim, saveName string, body io.Reader, contentLength int64,
	observe func(context.Context) (StoppedSaveClaim, error),
) error {
	if ctx == nil || body == nil || !ValidSaveName(saveName) {
		return ErrInput
	}
	reader := contextReader{ctx, body}
	if err := readUploadPrefix(reader); err != nil {
		return err
	}
	digest := sha256.New()
	length, err := copyUploadArchive(ctx, reader, digest, MaxUploadBytes, contentLength)
	if err != nil {
		return err
	}
	archive := UploadArchiveIdentity{SaveName: saveName, Bytes: length, Digest: [sha256.Size]byte(digest.Sum(nil))}
	return r.CompleteAdmittedClaimedUpload(ctx, root, claim, archive, observe)
}

// CompleteAdmittedClaimedUpload loads a durable admission and resumes it with
// the exact claim and archive identity. On a retry, archive must come from the
// request being retried or a trusted worker handoff for that request. The
// caller serializes this operation, holds the exclusive grant, and supplies a
// live observer throughout publication, completion recording and stage cleanup.
func (r LocalUploadCompletionRecorder) CompleteAdmittedClaimedUpload(
	ctx context.Context, root *os.Root, claim StoppedSaveClaim, archive UploadArchiveIdentity,
	observe func(context.Context) (StoppedSaveClaim, error),
) error {
	if ctx == nil || root == nil || observe == nil || r.files == nil ||
		!claim.valid() || !operationPattern.MatchString(claim.Operation) {
		return ErrInput
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	receipt, err := r.loadUploadAdmission(ctx, claim.Operation)
	if err != nil {
		return err
	}
	if receipt.Claim != claim || receipt.Archive.archiveIdentity() != archive {
		return ErrUploadAdmissionConflict
	}
	err = r.CompleteOrRecoverClaimedUpload(ctx, root, claim, receipt.Archive, observe)
	if errors.Is(err, ErrStageMismatch) {
		return errors.Join(ErrUploadAdmissionConflict, err)
	}
	return err
}

func uploadAdmissionName(operation string) string {
	return "upload-admission-" + operation + ".json"
}

func (r LocalUploadCompletionRecorder) loadUploadAdmission(ctx context.Context, operation string) (uploadCompletionWitness, error) {
	var empty, receipt uploadCompletionWitness
	body, _, pin, err := r.files.Pin(uploadAdmissionName(operation), uploadCompletionMaxBytes)
	if err == privatefs.ErrNotFound {
		return empty, ErrUploadAdmissionMissing
	}
	if err != nil {
		return empty, errors.Join(ErrUploadAdmissionUnconfirmed, err)
	}
	defer pin.Close()
	if json.Unmarshal(body, &receipt) != nil || receipt.Claim.Operation != operation ||
		!receipt.Claim.valid() || !validUploadWitness(operation, receipt.Archive) {
		return empty, ErrUploadAdmissionUnconfirmed
	}
	canonical, err := encodeUploadWitness(uploadAdmissionVersion, receipt.Claim, receipt.Archive)
	if err != nil || !bytes.Equal(body, canonical) {
		return empty, ErrUploadAdmissionUnconfirmed
	}
	if err := pin.Confirm(); err != nil {
		return empty, errors.Join(ErrUploadAdmissionUnconfirmed, err)
	}
	return receipt, ctx.Err()
}
