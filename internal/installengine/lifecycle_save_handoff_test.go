// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package installengine

import (
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/gobha-me/arcadectl/internal/adminauth"
	"github.com/gobha-me/arcadectl/internal/installpackage"
	"github.com/gobha-me/arcadectl/internal/installrender"
	"github.com/gobha-me/arcadectl/internal/installstate"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

func stepPendingSecret(t *testing.T, f *fixture, a *fakePrivateSecrets, s *installstate.Snapshot, wantErr error) *installstate.Snapshot {
	t.Helper()
	w, err := NewSecretWorkflow(f.engine, a)
	if err != nil {
		t.Fatal(err)
	}
	checks := &lifecycleFixture{f: f}
	l, err := NewLifecycleWithChecks(f.engine, w, checks)
	if err != nil {
		t.Fatal(err)
	}
	checks.l = l
	updates, writes, dryRuns := f.nsUpdates, a.writes, a.dryRuns
	publicWrites, publicDryRuns := f.access.writes, f.access.dryRuns
	ctx := t.Context()
	next, err := l.Step(ctx, s, LifecycleOptions{Now: saveHandoffFixtureTime})
	if !errors.Is(err, wantErr) {
		t.Fatalf("pending Secret Step error = %v, want %v", err, wantErr)
	}
	if next == nil {
		t.Fatal("pending Secret Step returned no snapshot")
	}
	if a.writes != writes || a.dryRuns != dryRuns || f.access.writes != publicWrites || f.access.dryRuns != publicDryRuns || len(checks.checks) != 0 {
		t.Fatal("pending Secret Step replayed an effect or advanced into another lifecycle step")
	}
	wantUpdates := updates
	if wantErr == nil {
		wantUpdates++
	} else if next.ResourceVersion() != s.ResourceVersion() || !next.SameJournalBytes(s) {
		t.Fatal("refusal changed the returned pending journal")
	}
	live, err := f.store.Load(ctx, s.Anchor())
	if err != nil || f.nsUpdates != wantUpdates || live.ResourceVersion() != next.ResourceVersion() || !live.SameJournalBytes(next) {
		t.Fatalf("unexpected persisted journal after pending Secret Step: %v", err)
	}
	return next
}

func newHandoffWorkloadFixture(t *testing.T) (*lifecycleFixture, *installstate.Snapshot) {
	t.Helper()
	v1 := fixturePlan(t)
	v2 := fixturePlanJournal(t, v1.Namespace(), v1.Profile().ID, v1.Manifest().Images, installpackage.JournalVersionV2)
	v := newLifecycleFixturePlans(t, v2)
	s := v.f.snapshot
	for i := 0; i < len(v2.Resources())+2; i++ {
		if v.private.writes == 2 {
			selection, selected, err := v.l.nextApplySelection(s.Document())
			if err != nil || !selected || selection.rank != 4 || v.private.objects["arcadectl-api-tls"] == nil || v.private.objects[adminauth.CredentialSecretName] == nil {
				t.Fatal("fixture did not reach the first workload with just the two retained Secrets")
			}
			return v, s
		}
		s = v.step(t, s)
	}
	t.Fatal("fixture never reached the workload barrier")
	return nil, nil
}

func TestLifecycleStepInitiatesAndSettlesSaveHandoffRoleCreates(t *testing.T) {
	v, s := newHandoffWorkloadFixture(t)
	f, a := v.f, v.private
	ctx, now := t.Context(), saveHandoffFixtureTime
	publicWrites, publicDryRuns := f.access.writes, f.access.dryRuns
	checkRefusal := func(wantErr error, wantDryRuns int) {
		t.Helper()
		updates, writes, dryRuns := f.nsUpdates, a.writes, a.dryRuns
		next, err := v.l.Step(ctx, s, v.opts)
		if !errors.Is(err, wantErr) || next == nil || !next.SameJournalBytes(s) || next.ResourceVersion() != s.ResourceVersion() ||
			f.nsUpdates != updates || a.writes != writes || a.dryRuns != dryRuns+wantDryRuns || f.access.writes != publicWrites || f.access.dryRuns != publicDryRuns {
			t.Fatalf("workload barrier refusal changed state or sent a mutation: got %v, want %v", err, wantErr)
		}
	}
	checkRefusal(ErrCredentials, 0)
	c, err := f.engine.prepareSaveHandoffCandidate(ctx, s, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	a.beforeWrite = func(intent *installstate.Snapshot, secret *corev1.Secret) {
		t.Helper()
		want, err := c.projection(secret.Name)
		if err != nil || !matchesPrivateSecret(secret, want, "", false) {
			t.Fatal("role Create differed from the prepared projection")
		}
		checkHandoffReceipt(t, f.engine, intent, "", secret)
	}
	for i, role := range []struct {
		name  string
		phase installrender.Phase
	}{
		{installrender.SaveHandoffAPISecret, installrender.API},
		{installrender.SaveHandoffControllerSecret, installrender.Controllers},
	} {
		v.fail = AdmissionEffective
		checkRefusal(ErrLifecycle, 0)
		v.fail = 0
		a.dry = func(secret *corev1.Secret) *corev1.Secret {
			if secret.Name != role.name {
				t.Fatal("dry-run attempted the wrong role")
			}
			secret.Data[saveHandoffTrustKey][0] ^= 1
			return secret
		}
		checkRefusal(ErrRead, 1)
		a.dry = nil
		if i == 1 {
			peer := a.objects[installrender.SaveHandoffAPISecret]
			drift := peer.DeepCopy()
			drift.Data[saveHandoffTrustKey][0] ^= 1
			a.objects[peer.Name] = drift
			checkRefusal(ErrOwnership, 0)
			a.objects[peer.Name] = peer
			a.dry = func(secret *corev1.Secret) *corev1.Secret {
				a.objects[peer.Name] = drift
				return secret
			}
			checkRefusal(ErrOwnership, 1)
			a.dry = nil
			a.objects[peer.Name] = peer
		}

		v.checks = nil
		updates, writes, dryRuns := f.nsUpdates, a.writes, a.dryRuns
		intent, err := v.l.Step(ctx, s, v.opts)
		if err != nil {
			t.Fatal(err)
		}
		original := a.objects[role.name]
		if !slices.Equal(v.checks, []Checkpoint{Prerequisites, CRDsAvailable, AdmissionEffective}) || original == nil ||
			f.nsUpdates != updates+1 || a.writes != writes+1 || a.dryRuns != dryRuns+1 || f.access.writes != publicWrites || f.access.dryRuns != publicDryRuns {
			t.Fatalf("%s Step did not initiate exactly one admission-gated private Create", role.name)
		}
		want := s.Document()
		want.Revision++
		want.Pending = &installstate.Pending{Action: installstate.Create, Key: secretKey(want.Namespace, role.name), CreateNonce: original.Annotations[installstate.MutationAnnotation]}
		if !reflect.DeepEqual(intent.Document(), want) {
			t.Fatalf("%s Step did not record exactly one pending intent", role.name)
		}
		checkHandoffReceipt(t, f.engine, intent, original.UID, original)
		resumed := reopenHandoffFreshFixture(t, f, intent)
		want.Revision++
		want.Resources = append(want.Resources, installstate.Resource{Key: want.Pending.Key, UID: original.UID, Phase: role.phase})
		installstate.SortResources(want.Resources)
		want.Pending = nil
		s = stepPendingSecret(t, f, a, resumed, nil)
		if !reflect.DeepEqual(s.Document(), want) {
			t.Fatalf("%s Step did not settle exactly the acknowledged role", role.name)
		}
		w, err := NewSecretWorkflow(f.engine, a)
		if err != nil {
			t.Fatal(err)
		}
		v.l, err = NewLifecycleWithChecks(f.engine, w, v)
		if err != nil {
			t.Fatal(err)
		}
	}
	s = v.finish(t, s)
	if !s.Document().Installed || len(s.Document().Resources) != 44 || a.writes != 4 || f.access.writes <= publicWrites {
		t.Fatal("workloads did not complete after both role settlements")
	}
}

func TestLifecycleStepRefusesSaveHandoffWithoutOriginalReceipt(t *testing.T) {
	v, s := newHandoffWorkloadFixture(t)
	f, a := v.f, v.private
	ctx, now := t.Context(), saveHandoffFixtureTime
	name := installrender.SaveHandoffAPISecret
	if _, err := f.engine.prepareSaveHandoffCandidate(ctx, s, now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	a.write = func(o *corev1.Secret) (*corev1.Secret, error) {
		o.UID, o.ResourceVersion = "unacknowledged-api", "101"
		a.objects[o.Name] = o.DeepCopy()
		return nil, apierrors.NewTimeoutError("fake Create reply lost", 0)
	}
	intent, err := v.l.Step(ctx, s, v.opts)
	if !errors.Is(err, ErrOutcomeUnknown) || intent.Document().Pending == nil || intent.Document().Pending.Key.Name != name {
		t.Fatal("fake lost reply did not leave a pending Create")
	}
	resumed := reopenHandoffFreshFixture(t, f, intent)
	checkHandoffReceipt(t, f.engine, resumed, "", a.objects[name])
	stepPendingSecret(t, f, a, resumed, ErrOutcomeUnknown)
	checkHandoffReceipt(t, f.engine, resumed, "", a.objects[name])
	receipt := "create-" + resumed.Document().Pending.CreateNonce + ".json"
	_, id, err := f.engine.files.Read(receipt, 4096)
	if err != nil || f.engine.files.Remove(receipt, id) != nil {
		t.Fatal("could not remove the synthetic receipt")
	}
	stepPendingSecret(t, f, a, resumed, ErrOutcomeUnknown)
}

func TestLifecycleStepRefusesSaveHandoffWithChangedProof(t *testing.T) {
	f, a, c := newHandoffFreshFixture(t)
	ctx, now := t.Context(), saveHandoffFixtureTime
	api, controller := installrender.SaveHandoffAPISecret, installrender.SaveHandoffControllerSecret
	intent, err := f.engine.beginSaveHandoffCreate(ctx, a, f.snapshot, c, api, now)
	if err != nil {
		t.Fatal(err)
	}
	settled, err := f.engine.settleSaveHandoffCreate(ctx, a, intent, api, now)
	if err != nil {
		t.Fatal(err)
	}
	intent, err = f.engine.beginSaveHandoffCreate(ctx, a, settled, c, controller, now)
	if err != nil {
		t.Fatal(err)
	}
	resumed := reopenHandoffFreshFixture(t, f, intent)

	t.Run("copied projection with replacement UID", func(t *testing.T) {
		original := a.objects[controller]
		replacement := original.DeepCopy()
		replacement.UID = "replacement-controller"
		a.objects[controller] = replacement
		t.Cleanup(func() { a.objects[controller] = original })
		stepPendingSecret(t, f, a, resumed, ErrOutcomeUnknown)
	})
	t.Run("settled peer trust drift", func(t *testing.T) {
		original := a.objects[api]
		drift := original.DeepCopy()
		drift.Data[saveHandoffTrustKey][0] ^= 1
		a.objects[api] = drift
		t.Cleanup(func() { a.objects[api] = original })
		stepPendingSecret(t, f, a, resumed, ErrOutcomeUnknown)
	})
	t.Run("missing protected candidate", func(t *testing.T) {
		file := saveHandoffCandidateName(resumed.Anchor())
		_, id, err := f.engine.files.Read(file, saveHandoffCandidateMaxBytes)
		if err != nil || f.engine.files.Remove(file, id) != nil {
			t.Fatal("could not remove the synthetic candidate")
		}
		stepPendingSecret(t, f, a, resumed, ErrOutcomeUnknown)
	})
}

func TestLifecycleStepKeepsV2RetainedSecretRecovery(t *testing.T) {
	f, a, _ := newHandoffFreshFixture(t)
	ctx, now := t.Context(), saveHandoffFixtureTime
	c, err := f.engine.PrepareCredentials(ctx, f.snapshot, fixtureTLS(t, f.plan.Namespace(), now))
	if err != nil {
		t.Fatal(err)
	}
	w, err := NewSecretWorkflow(f.engine, a)
	if err != nil {
		t.Fatal(err)
	}
	a.beforeWrite = nil
	a.get = func(string) error {
		if a.writes != 0 {
			return ErrRead
		}
		return nil
	}
	const name = "arcadectl-api-tls"
	intent, err := w.Create(ctx, f.snapshot, c, name, now)
	if !errors.Is(err, ErrOutcomeUnknown) || intent.Document().Pending == nil {
		t.Fatal("fake read failure did not leave a retained Secret intent")
	}
	a.get = nil
	resumed := reopenHandoffFreshFixture(t, f, intent)
	next := stepPendingSecret(t, f, a, resumed, nil)
	d := next.Document()
	row, _ := f.engine.inventory(d, secretKey(d.Namespace, name))
	if d.Pending != nil || row == nil || !row.Retained || row.UID != a.objects[name].UID {
		t.Fatal("retained Secret did not settle through its existing recovery path")
	}
}
