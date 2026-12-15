// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package installengine

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"reflect"
	"time"

	"github.com/gobha-me/arcadectl/internal/adminauth"
	"github.com/gobha-me/arcadectl/internal/installstate"
	"github.com/gobha-me/arcadectl/internal/privatefs"
	authv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
)

// RecoverRetainedAdmin is a separate offline operation. It never starts an
// Install, changes the journal or authorizes a general private Secret update.
func (l *Lifecycle) RecoverRetainedAdmin(ctx context.Context, s *installstate.Snapshot, opts LifecycleOptions) (string, error) {
	if l == nil || l.engine == nil || s == nil || ctx == nil || opts.Now.IsZero() || !l.engine.baselineRetiredObservable(s.Document()) {
		return "", ErrInvalid
	}
	e := l.engine
	provider := e.baseline.prerequisites
	if provider == nil || provider.engine != e || e.baseline.runtimeGuard != provider {
		return "", ErrSecurityBaseline
	}
	d := s.Document()
	prerequisites, err := NewClusterPrerequisites(e, provider.access)
	permission := proofPermission{kind: "Secret", spec: authv1.SelfSubjectAccessReviewSpec{ResourceAttributes: &authv1.ResourceAttributes{
		Version: "v1", Resource: "secrets", Name: adminauth.CredentialSecretName, Namespace: d.Namespace, Verb: "update",
	}}}
	if err != nil || prerequisites.verifyAccess(ctx, e.plans[d.TargetPackage], []proofPermission{permission}) != nil {
		return "", ErrPrerequisites
	}
	receipt, err := e.openRetirementEvidence(d)
	if err != nil {
		return "", ErrSecurityBaseline
	}
	defer receipt.release()
	caFile := opts.Activation.CAFile
	_, caID, pin, err := privatefs.PinAbsolute(caFile, 65536, privatefs.TrustedPublic)
	if err != nil {
		return "", ErrCredentials
	}
	defer pin.Close()

	// Reprove retired admission, cold worlds, absent software and the exact
	// original journal on both sides of dry-run and after the real CAS.
	var originalWorld *[32]byte
	observe := func(expired bool) (map[string]*corev1.Secret, error) {
		var world [32]byte
		if provider.verifyWithRetiredWorld(ctx, s, &world) != nil || l.inventory(ctx, s, true, true) != nil {
			return nil, ErrSecurityBaseline
		}
		if originalWorld == nil {
			originalWorld = &world
		} else if world != *originalWorld {
			return nil, ErrSecurityBaseline
		}
		pair, id, err := l.secrets.readRetainedPair(ctx, s, caFile, opts.Now, expired)
		if err != nil || id != caID {
			return nil, ErrCredentials
		}
		if _, err := l.original(ctx, s); err != nil || pin.Confirm() != nil || e.closeRetirementEvidence(receipt) != nil || ctx.Err() != nil {
			return nil, ErrSecurityBaseline
		}
		return pair, nil
	}
	before, err := observe(true)
	if err != nil {
		return "", err
	}
	old := before[adminauth.CredentialSecretName]
	next, client, err := expiredAdminCandidate(old, opts.Now)
	if err != nil {
		return "", err
	}
	update := func(dry bool) (*corev1.Secret, error) {
		key := secretKey(d.Namespace, adminauth.CredentialSecretName)
		return decodePrivateSecret(provider.access.requestBound(ctx, http.MethodPut, key, next, dry, true))
	}
	matches := func(reply *corev1.Secret) bool {
		if !safePrivateMetadata(reply, old.UID, true) {
			return false
		}
		copy := reply.DeepCopy()
		copy.ResourceVersion, copy.ManagedFields = next.ResourceVersion, next.ManagedFields
		return reflect.DeepEqual(copy, next)
	}
	admitted, err := update(true)
	if err != nil || !matches(admitted) {
		return "", ErrCredentials
	}
	// One exclusive candidate per completed journal. A lost reply, conflict
	// or interrupted process cannot generate a replacement and replay the PUT.
	name := fmt.Sprintf("recovered-admin-%s-%d.json", d.InstallationID, d.Revision)
	id, err := e.files.AtomicWrite(name, client, nil)
	if err != nil {
		return "", ErrRecovery
	}
	checked, err := observe(true)
	if err != nil || !reflect.DeepEqual(checked, before) || e.files.ConfirmDurableComparing(name, id, client) != nil {
		return "", ErrRecovery
	}
	ack, err := update(false)
	if err != nil || !matches(ack) || ack.ResourceVersion == old.ResourceVersion {
		return "", ErrOutcomeUnknown
	}
	after, err := observe(false)
	if err != nil || !reflect.DeepEqual(after[adminauth.CredentialSecretName], ack) || !reflect.DeepEqual(after["arcadectl-api-tls"], before["arcadectl-api-tls"]) || e.files.ConfirmDurableComparing(name, id, client) != nil {
		return "", ErrOutcomeUnknown
	}
	return name, nil
}

// The input is the original managed Secret from the closed retained reader.
// Preserve its metadata, including the mutation annotation and CAS version.
func expiredAdminCandidate(old *corev1.Secret, now time.Time) (*corev1.Secret, []byte, error) {
	prior, err := adminauth.ParseVerifierBundle(old.Data[adminauth.VerifierSecretKey])
	if err != nil || prior.ExpiresAt.After(now) || prior.Serial == math.MaxUint64 {
		return nil, nil, ErrCredentials
	}
	generated, err := adminauth.GenerateCredential(now, 24*time.Hour)
	if err != nil {
		return nil, nil, ErrCredentials
	}
	generated.Bundle.Serial = prior.Serial + 1
	bundle := generated.Bundle
	client, err := adminauth.MarshalClientCredential(adminauth.ClientCredential{
		Version: adminauth.ClientCredentialVersion, CredentialID: bundle.CredentialID, Serial: bundle.Serial, ExpiresAt: bundle.ExpiresAt, Token: generated.Token,
		PriorSecretUID: string(old.UID), PriorResourceVersion: old.ResourceVersion,
	})
	if err != nil {
		return nil, nil, ErrCredentials
	}
	next := old.DeepCopy()
	next.Data[adminauth.TokenSecretKey] = []byte(generated.Token)
	next.Data[adminauth.VerifierSecretKey], err = adminauth.MarshalVerifierBundle(bundle)
	if err != nil {
		return nil, nil, ErrCredentials
	}
	return next, client, nil
}
