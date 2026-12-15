// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package installengine

import (
	"math"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/gobha-me/arcadectl/internal/adminauth"
	"github.com/gobha-me/arcadectl/internal/installstate"
	"github.com/gobha-me/arcadectl/internal/privatefs"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestExpiredAdminCandidateChangesOnlyCredentialData(t *testing.T) {
	now := time.Date(2026, 10, 5, 21, 0, 0, 0, time.UTC)
	initial, err := adminauth.GenerateCredential(now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := adminauth.MarshalVerifierBundle(initial.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	old := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: adminauth.CredentialSecretName, Namespace: "isolated-install", UID: "original-secret", ResourceVersion: "203", Labels: adminauth.ManagedSecretLabels()}, Type: adminauth.CredentialSecretType, Data: map[string][]byte{adminauth.VerifierSecretKey: verifier, adminauth.TokenSecretKey: []byte(initial.Token)}}
	original := old.DeepCopy()
	if _, _, err := expiredAdminCandidate(old, now); err == nil {
		t.Fatal("live credential renewed")
	}
	now = initial.Bundle.ExpiresAt
	next, body, err := expiredAdminCandidate(old, now)
	if err != nil || !reflect.DeepEqual(original, old) {
		t.Fatal("failed to preserve original")
	}
	client, err := adminauth.ParseClientCredential(body)
	if err != nil || client.Serial != 2 || client.CredentialID == initial.Bundle.CredentialID || client.Token == initial.Token || client.Token != string(next.Data[adminauth.TokenSecretKey]) {
		t.Fatal("invalid renewal")
	}
	checkRecoveredServingIdentity(t, now, old.Namespace, client, next, old)
	next.Data = original.Data
	if !reflect.DeepEqual(next, original) {
		t.Fatal("changed metadata or type")
	}
	initial.Bundle.Serial = math.MaxUint64
	old.Data[adminauth.VerifierSecretKey], err = adminauth.MarshalVerifierBundle(initial.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := expiredAdminCandidate(old, now); err == nil {
		t.Fatal("serial wrapped")
	}
}

// The HTTPS test exercises the closed recovery and signed Begin proofs.
// This complementary coordinator test models the acknowledged Secret in the
// lifecycle fake and runs every reinstall effect through authenticated completion.
func TestRecoveredAdminReinstallThroughActivation(t *testing.T) {
	v, s := retirementFixture(t)
	source := v.finish(t, s)
	old := v.private.objects[adminauth.CredentialSecretName]
	v.opts.Now = v.opts.Now.Add(2 * v.opts.Credentials.AdminLifetime)
	renewed, body, err := expiredAdminCandidate(old, v.opts.Now)
	if err != nil {
		t.Fatal(err)
	}
	renewed.ResourceVersion = "901"
	v.private.objects[old.Name] = renewed
	name := "recovery-client.json"
	if _, err := v.f.engine.files.AtomicWrite(name, body, nil); err != nil {
		t.Fatal(err)
	}
	v.opts.Activation.CredentialFile = filepath.Join(v.f.privateDir, name)
	activated := false
	v.probe = func(check LifecycleCheck) error {
		if check.Checkpoint != TargetAuthenticated {
			return nil
		}
		saved, _, err := privatefs.ReadAbsolute(check.Options.Activation.CredentialFile, adminauth.MaxClientCredentialBytes, privatefs.Private)
		if err != nil {
			return err
		}
		client, err := adminauth.ParseClientCredential(saved)
		if err != nil {
			return err
		}
		checkRecoveredServingIdentity(t, v.opts.Now, source.Anchor().Namespace, client, v.private.objects[old.Name], old)
		activated = true
		return nil
	}
	started, err := v.l.Begin(t.Context(), source, installstate.Install, v.f.plan.Digest(), v.opts)
	if err != nil {
		t.Fatal(err)
	}
	completed := v.finish(t, started)
	if !activated || !completed.Document().Installed || completed.Anchor() != source.Anchor() || completed.Document().ActivePackage != source.Document().ActivePackage || v.private.writes != 2 {
		t.Fatal("same-package reinstall did not activate original installation")
	}
	for _, original := range source.Document().Resources {
		live, _ := v.f.engine.inventory(completed.Document(), original.Key)
		if live == nil || live.UID != original.UID {
			t.Fatal("lost retained identity", original.Key.Kind)
		}
	}
}
