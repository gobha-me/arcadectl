// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"errors"
	"os"

	"github.com/gobha-me/arcadectl/internal/saveworker"
)

// SaveUploadResolution is supplied by the authority that resolves an upload
// operation and its pinned volume under the exclusive stopped-server grant.
type SaveUploadResolution uint8

const (
	// SaveUploadFresh requires authoritative confirmation that the operation
	// is new. A missing receipt on a selected volume cannot establish this.
	SaveUploadFresh SaveUploadResolution = iota + 1
	// SaveUploadOriginal requires authoritative lookup of the original
	// operation and volume, including after a worker restart.
	SaveUploadOriginal
)

// ResolvedSaveUpload is the trusted caller's handoff for one guarded request.
// The caller holds the exclusive grant and serializes the operation throughout
// Upload. Saves and Recorder must pin the resolved volume, with the root-private
// recorder outside the public save directory. Observe verifies the live grant.
type ResolvedSaveUpload struct {
	Resolution SaveUploadResolution
	Claim      saveworker.StoppedSaveClaim
	Saves      *os.Root
	Recorder   saveworker.LocalUploadCompletionRecorder
	Observe    func(context.Context) (saveworker.StoppedSaveClaim, error)
}

// Upload admits and completes a fresh stream synchronously or verifies a retry
// stream and resumes its admission. Resolve the grant and volume inside the
// guarded SaveUploadAdmission callback before calling Upload.
func (resolved ResolvedSaveUpload) Upload(ctx context.Context, request SaveUploadRequest) error {
	claim, expected := resolved.Claim, request.ExpectedServer
	if (resolved.Resolution != SaveUploadFresh && resolved.Resolution != SaveUploadOriginal) ||
		claim.Operation != request.OperationID || resolved.Saves == nil || resolved.Observe == nil {
		return saveworker.ErrUploadAdmissionUnconfirmed
	}
	if expected.Kind != "server" || claim.Namespace != request.Namespace || claim.ServerName != request.ServerName ||
		claim.ServerUID != expected.UID || claim.Generation != expected.Generation {
		return ErrSaveTargetChanged
	}

	var err error
	if resolved.Resolution == SaveUploadFresh {
		var archive saveworker.UploadArchiveIdentity
		archive, err = resolved.Recorder.AdmitClaimedUploadWithLength(ctx, resolved.Saves, claim,
			request.SaveName, request.Body, request.ContentLength, resolved.Observe)
		if err == nil {
			err = resolved.Recorder.CompleteAdmittedClaimedUpload(ctx, resolved.Saves, claim, archive, resolved.Observe)
		}
	} else {
		err = resolved.Recorder.RetryAdmittedClaimedUpload(ctx, resolved.Saves, claim,
			request.SaveName, request.Body, request.ContentLength, resolved.Observe)
	}

	switch {
	case errors.Is(err, saveworker.ErrUploadAdmissionUnconfirmed), errors.Is(err, saveworker.ErrCompletionUnconfirmed),
		errors.Is(err, saveworker.ErrCompletedStageCleanup), errors.Is(err, saveworker.ErrSaveClaimChanged):
		return errors.Join(saveworker.ErrUnconfirmed, err)
	case errors.Is(err, saveworker.ErrUploadAdmissionConflict), errors.Is(err, saveworker.ErrUploadCompletionConflict):
		return errors.Join(ErrSaveUploadConflict, err)
	default:
		return err
	}
}
