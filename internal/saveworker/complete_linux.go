// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package saveworker

import (
	"context"
	"errors"
	"io/fs"
	"os"
)

var (
	ErrCompletionUnconfirmed = errors.New("durable save completion receipt is unconfirmed")
	ErrCompletedStageCleanup = errors.New("completed save staging cleanup is unconfirmed")
)

// CompleteUpload publishes a staged save and records completion before cleanup.
// The callback must write the exact receipt durably and be idempotent for the
// same operation. A callback failure retains the stage even when the receipt
// may have been stored. The caller must continue to hold the exclusive claim.
func CompleteUpload(
	ctx context.Context, root *os.Root, operation string, staged StagedUpload,
	recordCompletion func(context.Context, string, StagedUpload) error,
) error {
	return completeUpload(ctx, root, operation, staged, func(context.Context) error { return nil }, recordCompletion)
}

// StoppedSaveClaim identifies one controller-owned stopped generation, exact
// storage claim, and exclusive worker grant. Fence is the immutable token for
// that grant; renewing the same grant must not rotate it.
type StoppedSaveClaim struct {
	Operation  string
	Namespace  string
	ServerName string
	ServerUID  string
	Generation int64
	ClaimName  string
	ClaimUID   string
	LeaseUID   string
	Fence      string
}

var ErrSaveClaimChanged = errors.New("stopped save claim is no longer confirmed")

// CompleteClaimedUpload rechecks the controller's exclusive stopped-world
// claim before publication, receipt recording, and stage cleanup. The claim
// reader must verify live stopped-runtime and attachment evidence. These
// observations do not replace the controller fence against concurrent starts.
// The callback must durably confirm the exact grant and staging receipt.
func CompleteClaimedUpload(
	ctx context.Context, root *os.Root, expected StoppedSaveClaim, staged StagedUpload,
	observe func(context.Context) (StoppedSaveClaim, error),
	recordCompletion func(context.Context, StoppedSaveClaim, StagedUpload) error,
) error {
	if observe == nil || recordCompletion == nil || !validPublication(ctx, root, expected.Operation, staged) ||
		!expected.valid() {
		return ErrInput
	}
	return completeUpload(ctx, root, expected.Operation, staged,
		func(ctx context.Context) error { return expected.verify(ctx, observe) },
		func(ctx context.Context, _ string, receipt StagedUpload) error {
			return recordCompletion(ctx, expected, receipt)
		})
}

func (claim StoppedSaveClaim) valid() bool {
	return claim.Namespace != "" && claim.ServerName != "" && claim.ServerUID != "" &&
		claim.Generation > 0 && claim.ClaimName != "" && claim.ClaimUID != "" &&
		claim.LeaseUID != "" && claim.Fence != ""
}

func (claim StoppedSaveClaim) verify(ctx context.Context, observe func(context.Context) (StoppedSaveClaim, error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	observed, err := observe(ctx)
	if err != nil {
		return errors.Join(ErrSaveClaimChanged, err)
	}
	if observed != claim {
		return ErrSaveClaimChanged
	}
	return ctx.Err()
}

func completeUpload(
	ctx context.Context, root *os.Root, operation string, staged StagedUpload,
	verify func(context.Context) error,
	recordCompletion func(context.Context, string, StagedUpload) error,
) error {
	if recordCompletion == nil {
		return ErrInput
	}
	if err := verify(ctx); err != nil {
		return err
	}
	if err := PublishUpload(ctx, root, operation, staged); err != nil {
		return err
	}
	if err := verify(ctx); err != nil {
		return errors.Join(ErrCompletionUnconfirmed, err)
	}
	if err := recordCompletion(ctx, operation, staged); err != nil {
		return errors.Join(ErrCompletionUnconfirmed, err)
	}
	return finishUploadCleanup(ctx, root, operation, staged, verify)
}

// CleanupClaimedUpload retries staging-link retirement after the caller has
// verified an exact durable upload receipt. The caller retains the controller
// fence. This path observes that claim and never publishes the save again.
func CleanupClaimedUpload(
	ctx context.Context, root *os.Root, expected StoppedSaveClaim, staged StagedUpload,
	observe func(context.Context) (StoppedSaveClaim, error),
) error {
	if observe == nil || !validPublication(ctx, root, expected.Operation, staged) || !expected.valid() {
		return ErrInput
	}
	return finishUploadCleanup(ctx, root, expected.Operation, staged,
		func(ctx context.Context) error { return expected.verify(ctx, observe) })
}

func finishUploadCleanup(
	ctx context.Context, root *os.Root, operation string, staged StagedUpload,
	verify func(context.Context) error,
) error {
	if err := verify(ctx); err != nil {
		return errors.Join(ErrCompletedStageCleanup, err)
	}
	return CleanupCompletedUpload(ctx, root, operation, staged)
}

// CleanupCompletedUpload handles a durable completion receipt on a retry.
// The caller must verify that receipt and hold the exclusive claim. Only the
// exact staged alias is removed. A replacement at the final name is preserved.
func CleanupCompletedUpload(ctx context.Context, root *os.Root, operation string, staged StagedUpload) error {
	return cleanupCompletedUpload(ctx, root, operation, staged, (*os.File).Sync)
}

func cleanupCompletedUpload(
	ctx context.Context, root *os.Root, operation string, staged StagedUpload, syncDirectory func(*os.File) error,
) error {
	if !validPublication(ctx, root, operation, staged) {
		return ErrInput
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(ErrCompletedStageCleanup, err)
	}
	dir, err := openPublicationDirectory(root, staged.Directory)
	if err != nil {
		return errors.Join(ErrCompletedStageCleanup, err)
	}
	defer dir.Close()

	switch _, err := verifyStagingEntry(ctx, root, staged); {
	case err == nil:
		if err := ctx.Err(); err != nil {
			return errors.Join(ErrCompletedStageCleanup, err)
		}
		if err := root.Remove(staged.StageName); err != nil {
			return errors.Join(ErrCompletedStageCleanup, err)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return errors.Join(ErrCompletedStageCleanup, err)
	}
	// An earlier unlink may have been visible without a successful sync.
	if err := syncDirectory(dir); err != nil {
		return errors.Join(ErrCompletedStageCleanup, err)
	}
	return nil
}
