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
	ErrRemovalHoldUnconfirmed    = errors.New("durable save removal hold is unconfirmed")
	ErrRemovalReceiptUnconfirmed = errors.New("durable save removal receipt is unconfirmed")
	ErrRemovalCleanupUnconfirmed = errors.New("completed save removal cleanup is unconfirmed")
)

// PrepareClaimedRemoval establishes and records a holding link for a verified
// completed upload. The caller must hold the controller fence and have recorded
// the exact removal intent already. An uncertain holding receipt leaves both
// links in place. recordHolding must confirm this exact hold durably and
// idempotently before the removal is eligible to complete.
func PrepareClaimedRemoval(
	ctx context.Context, root *os.Root, upload string, expected StoppedSaveClaim, staged StagedUpload,
	observe func(context.Context) (StoppedSaveClaim, error),
	recordHolding func(context.Context, string, StoppedSaveClaim, StagedUpload) error,
) error {
	if observe == nil || recordHolding == nil || !validRemoval(ctx, root, upload, expected.Operation, staged) ||
		!expected.valid() {
		return ErrInput
	}
	if err := expected.verify(ctx, observe); err != nil {
		return err
	}
	if err := HoldCompletedSave(ctx, root, upload, expected.Operation, staged); err != nil {
		return err
	}
	if err := expected.verify(ctx, observe); err != nil {
		return errors.Join(ErrRemovalHoldUnconfirmed, err)
	}
	if err := recordHolding(ctx, upload, expected, staged); err != nil {
		return errors.Join(ErrRemovalHoldUnconfirmed, err)
	}
	return nil
}

// CompleteHeldRemoval removes a save with a verified durable holding receipt.
// The exclusive claim stays held throughout. recordCompletion confirms the exact
// upload and removal receipt durably and idempotently before cleanup. A failed
// callback leaves the holding link for replay, even if the write committed.
func CompleteHeldRemoval(
	ctx context.Context, root *os.Root, upload, removal string, staged StagedUpload,
	recordCompletion func(context.Context, string, string, StagedUpload) error,
) error {
	return completeHeldRemoval(ctx, root, upload, removal, staged, func(context.Context) error { return nil }, recordCompletion)
}

// CompleteClaimedRemoval verifies the same stopped-world claim before unlink,
// before recording completion, and before retiring the holding link. The
// caller must already hold the controller fence and verify the holding receipt.
// recordCompletion must durably confirm the exact upload, removal and claim.
func CompleteClaimedRemoval(
	ctx context.Context, root *os.Root, upload string, expected StoppedSaveClaim, staged StagedUpload,
	observe func(context.Context) (StoppedSaveClaim, error),
	recordCompletion func(context.Context, string, StoppedSaveClaim, StagedUpload) error,
) error {
	if observe == nil || recordCompletion == nil || !validRemoval(ctx, root, upload, expected.Operation, staged) ||
		!expected.valid() {
		return ErrInput
	}
	return completeHeldRemoval(ctx, root, upload, expected.Operation, staged,
		func(ctx context.Context) error { return expected.verify(ctx, observe) },
		func(ctx context.Context, origin, _ string, receipt StagedUpload) error {
			return recordCompletion(ctx, origin, expected, receipt)
		})
}

func completeHeldRemoval(
	ctx context.Context, root *os.Root, upload, removal string, staged StagedUpload,
	verify func(context.Context) error,
	recordCompletion func(context.Context, string, string, StagedUpload) error,
) error {
	if recordCompletion == nil {
		return ErrInput
	}
	if err := verify(ctx); err != nil {
		return err
	}
	if err := RemoveHeldSave(ctx, root, upload, removal, staged); err != nil {
		return err
	}
	if err := verify(ctx); err != nil {
		return errors.Join(ErrRemovalReceiptUnconfirmed, err)
	}
	if err := recordCompletion(ctx, upload, removal, staged); err != nil {
		return errors.Join(ErrRemovalReceiptUnconfirmed, err)
	}
	return finishRemovalCleanup(ctx, root, upload, removal, staged, verify)
}

// CleanupClaimedRemoval retries holding-link retirement after the caller has
// verified an exact durable removal receipt. The caller retains the controller
// fence. This path observes that claim and never removes the public save name.
func CleanupClaimedRemoval(
	ctx context.Context, root *os.Root, upload string, expected StoppedSaveClaim, staged StagedUpload,
	observe func(context.Context) (StoppedSaveClaim, error),
) error {
	if observe == nil || !validRemoval(ctx, root, upload, expected.Operation, staged) || !expected.valid() {
		return ErrInput
	}
	return finishRemovalCleanup(ctx, root, upload, expected.Operation, staged,
		func(ctx context.Context) error { return expected.verify(ctx, observe) })
}

func finishRemovalCleanup(
	ctx context.Context, root *os.Root, upload, removal string, staged StagedUpload,
	verify func(context.Context) error,
) error {
	if err := verify(ctx); err != nil {
		return errors.Join(ErrRemovalCleanupUnconfirmed, err)
	}
	err := CleanupCompletedRemoval(ctx, root, upload, removal, staged)
	if err != nil && !errors.Is(err, ErrRemovalCleanupUnconfirmed) {
		return errors.Join(ErrRemovalCleanupUnconfirmed, err)
	}
	return err
}

// CleanupCompletedRemoval reclaims the holding link after the caller verifies a
// durable completion receipt. The exclusive claim still protects the directory.
// A retry after a visible unlink still synchronizes the directory.
func CleanupCompletedRemoval(ctx context.Context, root *os.Root, upload, removal string, staged StagedUpload) error {
	return cleanupCompletedRemoval(ctx, root, upload, removal, staged, (*os.File).Sync)
}

func cleanupCompletedRemoval(ctx context.Context, root *os.Root, upload, removal string, staged StagedUpload, syncDirectory func(*os.File) error) error {
	dir, err := openRemovalDirectory(ctx, root, upload, removal, staged)
	if err != nil {
		return err
	}
	defer dir.Close()

	holdingName := "." + removal + ".remove"
	file, _, err := openVerifiedSaveEntry(ctx, root, holdingName, staged)
	switch {
	case err == nil:
		_ = file.Close()
		if err := ctx.Err(); err != nil {
			return errors.Join(ErrRemovalCleanupUnconfirmed, err)
		}
		if err := root.Remove(holdingName); err != nil {
			return errors.Join(ErrRemovalCleanupUnconfirmed, err)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return errors.Join(ErrRemovalCleanupUnconfirmed, err)
	}
	if err := syncDirectory(dir); err != nil {
		return errors.Join(ErrRemovalCleanupUnconfirmed, err)
	}
	return nil
}
