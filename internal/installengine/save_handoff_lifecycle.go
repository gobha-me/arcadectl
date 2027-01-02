// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package installengine

import (
	"context"
	"time"

	"github.com/gobha-me/arcadectl/internal/installpackage"
	"github.com/gobha-me/arcadectl/internal/installrender"
	"github.com/gobha-me/arcadectl/internal/installstate"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// beginSaveHandoffCreate records one role's intent and its acknowledged UID.
// Settlement can resume from the durable journal, candidate and receipt.
func (e *Engine) beginSaveHandoffCreate(ctx context.Context, access PrivateSecretAccess, s *installstate.Snapshot, c *saveHandoffCandidate, name string, now time.Time) (*installstate.Snapshot, error) {
	d := s.Document()
	if e == nil || ctx == nil || access == nil || d.Version != installpackage.JournalVersionV2 ||
		saveHandoffPhase(name) == "" || d.Pending != nil || saveHandoffRoleRecorded(d, name) {
		return s, ErrInvalid
	}
	if err := e.recheckSaveHandoffCandidate(ctx, s, c, now); err != nil {
		return s, err
	}
	if err := e.checkSaveHandoffSettledRoles(ctx, access, d, c); err != nil {
		return s, err
	}
	secret, err := c.projection(name)
	if err != nil {
		return s, err
	}
	if _, err := access.Get(ctx, secret.Namespace, name); !apierrors.IsNotFound(err) {
		return s, ErrOwnership
	}
	admitted, err := access.Create(ctx, secret.DeepCopy(), true)
	if err != nil || !matchesPrivateSecret(admitted, secret, "", false) {
		return s, ErrRead
	}
	if err := e.checkSaveHandoffSettledRoles(ctx, access, d, c); err != nil {
		return s, err
	}
	if err := e.recheckSaveHandoffCandidate(ctx, s, c, now); err != nil {
		return s, err
	}
	d.Revision++
	d.Pending = &installstate.Pending{
		Action: installstate.Create, Key: secretKey(d.Namespace, name),
		CreateNonce: secret.Annotations[installstate.MutationAnnotation],
	}
	intent, err := e.journal.Commit(ctx, s, d)
	if err != nil {
		return s, err
	}
	d = intent.Document()
	if e.prepareCreateReceipt(d) != nil || e.checkSaveHandoffSettledRoles(ctx, access, d, c) != nil ||
		e.recheckSaveHandoffCandidate(ctx, intent, c, now) != nil {
		return intent, ErrOutcomeUnknown
	}
	ack, err := access.Create(ctx, secret.DeepCopy(), false)
	if err != nil || ack == nil || !matchesPrivateSecret(ack, secret, ack.UID, true) || e.saveCreateUID(d, ack.UID) != nil {
		return intent, ErrOutcomeUnknown
	}
	return intent, nil
}

// settleSaveHandoffCreate uses the receipt's original UID to settle exactly the
// requested role. Each retry reopens the proofs and performs only observations
// and the final journal commit.
func (e *Engine) settleSaveHandoffCreate(ctx context.Context, access PrivateSecretAccess, s *installstate.Snapshot, name string, now time.Time) (*installstate.Snapshot, error) {
	d := s.Document()
	pending, phase := d.Pending, saveHandoffPhase(name)
	if e == nil || ctx == nil || access == nil || d.Version != installpackage.JournalVersionV2 ||
		phase == "" || pending == nil || pending.Action != installstate.Create || pending.Key != secretKey(d.Namespace, name) {
		return s, ErrInvalid
	}
	c, err := e.loadSaveHandoffCandidate(ctx, s, now)
	if err != nil {
		return s, ErrOutcomeUnknown
	}
	secret, err := c.projection(name)
	if err != nil {
		return s, ErrOutcomeUnknown
	}
	original, err := e.loadCreateUID(d)
	if err != nil {
		return s, ErrOutcomeUnknown
	}
	live, err := access.Get(ctx, secret.Namespace, name)
	if err != nil || !matchesPrivateSecret(live, secret, original, true) ||
		e.checkSaveHandoffSettledRoles(ctx, access, d, c) != nil || e.recheckSaveHandoffCandidate(ctx, s, c, now) != nil {
		return s, ErrOutcomeUnknown
	}
	if uid, err := e.loadCreateUID(d); err != nil || uid != original {
		return s, ErrOutcomeUnknown
	}
	d.Resources = append(d.Resources, installstate.Resource{Key: pending.Key, UID: original, Phase: phase})
	installstate.SortResources(d.Resources)
	d.Revision++
	d.Pending = nil
	settled, err := e.journal.Commit(ctx, s, d)
	if err != nil {
		return s, ErrOutcomeUnknown
	}
	return settled, nil
}

func (e *Engine) checkSaveHandoffSettledRoles(ctx context.Context, access PrivateSecretAccess, d installstate.Document, c *saveHandoffCandidate) error {
	for _, name := range []string{installrender.SaveHandoffAPISecret, installrender.SaveHandoffControllerSecret} {
		row, _ := e.inventory(d, secretKey(d.Namespace, name))
		if row == nil {
			continue
		}
		want, err := c.projection(name)
		if err != nil {
			return err
		}
		live, err := access.Get(ctx, row.Key.Namespace, row.Key.Name)
		if err != nil || !matchesPrivateSecret(live, want, row.UID, true) {
			return ErrOwnership
		}
	}
	return nil
}
