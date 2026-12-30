// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

// Package savehandoffruntime adapts controller-owned save work to the private listener.
package savehandoffruntime

import (
	"context"
	"errors"
	"time"

	"github.com/gobha-me/arcadectl/internal/apiserver"
	"github.com/gobha-me/arcadectl/internal/controller"
	"github.com/gobha-me/arcadectl/internal/saveworker"
)

// SaveHandoffResolver finds the original operation and exact backing volume,
// verifies retry intent, and obtains the exclusive start/attachment fence. It
// must return work for cleanup if acquisition partially succeeded. Only
// controller-owned observations and durable records may establish authority.
type SaveHandoffResolver func(context.Context, apiserver.Action, apiserver.SaveMutationRequest) (*SaveHandoffWork, error)

// SaveHandoffWork transfers the lifetime of a single fenced controller grant.
// ObserveStopped must confirm the exact grant, stopped runtime and original
// attachment path before starting a worker. The action must use only that
// grant, recheck it at storage boundaries, honor cancellation, and use durable
// admissions for fresh and retried operations (e.g. ResolvedSaveUpload.Upload).
// Cleanup stops or reconciles the worker and reads back ownership and detach
// for the original backing volume. Release must compare the same grant at
// release time. The fence persists when cleanup or release is inconclusive.
type SaveHandoffWork struct {
	Grant          controller.StoppedSaveGrant
	ObserveStopped func(context.Context) (controller.StoppedSaveGrant, error)
	Upload         apiserver.SaveUploadAdmission
	Remove         apiserver.SaveRemovalAdmission
	Cleanup        func(context.Context) (SaveHandoffCleanup, error)
	Release        func(context.Context, controller.StoppedSaveGrant) error
}

type SaveHandoffCleanup struct {
	Grant          controller.StoppedSaveGrant
	WorkerGone     bool
	VolumeDetached bool
}

// NewSaveHandoffBackend binds controller-owned immutable reads and fenced
// mutations to the private transport. It is independent of installed wiring.
func NewSaveHandoffBackend(read apiserver.SaveReadSource, resolve SaveHandoffResolver, cleanupTimeout time.Duration) (apiserver.SaveHandoffBackend, error) {
	if read.Reader == nil || read.Pin == nil || resolve == nil || cleanupTimeout <= 0 || cleanupTimeout > 5*time.Second {
		return apiserver.SaveHandoffBackend{}, errors.New("invalid controller save handoff configuration")
	}
	return apiserver.SaveHandoffBackend{
		List: read.List, Download: read.Download,
		Upload: func(ctx context.Context, request apiserver.SaveUploadRequest) error {
			return executeSaveHandoff(ctx, resolve, cleanupTimeout, apiserver.ActionSaveUpload, request)
		},
		Remove: func(ctx context.Context, request apiserver.SaveMutationRequest) error {
			return executeSaveHandoff(ctx, resolve, cleanupTimeout, apiserver.ActionSaveRemove, apiserver.SaveUploadRequest{SaveMutationRequest: request})
		},
	}, nil
}

func executeSaveHandoff(ctx context.Context, resolve SaveHandoffResolver, cleanupTimeout time.Duration,
	action apiserver.Action, request apiserver.SaveUploadRequest,
) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	work, err := resolve(ctx, action, request.SaveMutationRequest)
	if work != nil {
		resolved := *work
		work = &resolved
		defer func() {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
			defer cancel()
			if cleanupErr := finishSaveHandoff(cleanupCtx, work, request.SaveMutationRequest); cleanupErr != nil {
				err = errors.Join(saveworker.ErrCleanup, err, cleanupErr)
			}
		}()
	}
	if err != nil {
		return err
	}
	if work == nil || work.ObserveStopped == nil || work.Cleanup == nil || work.Release == nil ||
		!completeSaveHandoffGrant(work.Grant) {
		return saveworker.ErrUnconfirmed
	}
	intent, claim := request.SaveMutationRequest, work.Grant.Claim
	if claim.Namespace != intent.Namespace || claim.ServerName != intent.ServerName || claim.Operation != intent.OperationID {
		return saveworker.ErrUnconfirmed
	}
	if intent.ExpectedServer.Kind != "server" || claim.ServerUID != intent.ExpectedServer.UID || claim.Generation != intent.ExpectedServer.Generation {
		return apiserver.ErrSaveTargetChanged
	}
	grant, err := work.ObserveStopped(ctx)
	if err != nil {
		return err
	}
	if grant != work.Grant {
		return saveworker.ErrUnconfirmed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	switch {
	case action == apiserver.ActionSaveUpload && work.Upload != nil:
		return work.Upload(ctx, request)
	case action == apiserver.ActionSaveRemove && work.Remove != nil:
		return work.Remove(ctx, intent)
	default:
		return saveworker.ErrUnconfirmed
	}
}

func completeSaveHandoffGrant(grant controller.StoppedSaveGrant) bool {
	claim := grant.Claim
	return claim.Namespace != "" && claim.ServerName != "" && claim.ServerUID != "" && claim.Generation > 0 &&
		claim.Operation != "" && claim.ClaimName != "" && claim.ClaimUID != "" && claim.LeaseUID != "" && claim.Fence != "" &&
		grant.DataIdentity != "" && grant.LeaseHolder != "" && grant.PVName != "" && grant.PVUID != "" &&
		grant.CSIDriver != "" && grant.CSIVolumeHandle != ""
}

func finishSaveHandoff(ctx context.Context, work *SaveHandoffWork, intent apiserver.SaveMutationRequest) error {
	if work.Cleanup == nil {
		return saveworker.ErrUnconfirmed
	}
	evidence, err := work.Cleanup(ctx)
	if err != nil {
		return err
	}
	claim := work.Grant.Claim
	if !completeSaveHandoffGrant(work.Grant) || claim.Operation != intent.OperationID ||
		claim.Namespace != intent.Namespace || claim.ServerName != intent.ServerName || evidence.Grant != work.Grant ||
		!evidence.WorkerGone || !evidence.VolumeDetached || work.Release == nil {
		return saveworker.ErrUnconfirmed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return work.Release(ctx, work.Grant)
}
