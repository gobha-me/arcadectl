// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package installengine

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/gobha-me/arcadectl/internal/installpackage"
	"github.com/gobha-me/arcadectl/internal/installrender"
	"github.com/gobha-me/arcadectl/internal/installstate"
	"github.com/gobha-me/arcadectl/internal/privatefs"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func newHandoffFreshFixture(t *testing.T) (*fixture, *fakePrivateSecrets, *saveHandoffCandidate) {
	t.Helper()
	v1 := fixturePlan(t)
	v2 := fixturePlanJournal(t, v1.Namespace(), v1.Profile().ID, v1.Manifest().Images, installpackage.JournalVersionV2)
	f := newFixtureWithPlans(t, false, v2)
	now := saveHandoffFixtureTime
	c, err := f.engine.prepareSaveHandoffCandidate(t.Context(), f.snapshot, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	a := &fakePrivateSecrets{f: f, objects: map[string]*corev1.Secret{}}
	a.beforeWrite = func(s *installstate.Snapshot, secret *corev1.Secret) {
		t.Helper()
		if s.Document().Version != installpackage.JournalVersionV2 {
			t.Fatal("role Create reached a non-v2 journal")
		}
		want, err := c.projection(secret.Name)
		if err != nil || !matchesPrivateSecret(secret, want, "", false) {
			t.Fatal("role Create used a different projection")
		}
		checkHandoffReceipt(t, f.engine, s, "", secret)
	}
	return f, a, c
}

func reopenHandoffFreshFixture(t *testing.T, f *fixture, intent *installstate.Snapshot) *installstate.Snapshot {
	t.Helper()
	store, err := installstate.NewWithHandoffPlan(f.access.client.CoreV1().Namespaces(), f.plan, f.plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.engine.files.Close(); err != nil {
		t.Fatal(err)
	}
	files, err := privatefs.Open(f.privateDir, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = files.Close() })
	engine, err := NewWithAccess(f.access, store, files, f.plan)
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Load(t.Context(), intent.Anchor())
	if err != nil || s.Anchor() != intent.Anchor() || s.ResourceVersion() != intent.ResourceVersion() || !s.SameJournalBytes(intent) {
		t.Fatalf("restart did not recover the exact journal: %v", err)
	}
	f.store, f.engine = store, engine
	return s
}

func checkHandoffReceipt(t *testing.T, e *Engine, s *installstate.Snapshot, uid types.UID, secret *corev1.Secret) {
	t.Helper()
	d := s.Document()
	if d.Pending == nil {
		t.Fatal("receipt has no pending Create")
	}
	name := "create-" + d.Pending.CreateNonce + ".json"
	got, _, err := e.files.Read(name, 4096)
	want, encodeErr := receiptBody(d, uid)
	if err != nil || encodeErr != nil || !bytes.Equal(got, want) {
		t.Fatal("missing exact public-only Create receipt")
	}
	for _, private := range secret.Data {
		encoded := []byte(base64.StdEncoding.EncodeToString(private))
		if bytes.Contains(got, encoded) || bytes.Contains(s.Bytes(), encoded) {
			t.Fatal("role material reached a public receipt or journal")
		}
	}
}

func TestSaveHandoffFreshInstallRequiresV2AndRoleScope(t *testing.T) {
	ctx, now := t.Context(), saveHandoffFixtureTime
	api := installrender.SaveHandoffAPISecret

	v1 := newFixture(t, false)
	c, err := v1.engine.prepareSaveHandoffCandidate(ctx, v1.snapshot, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	updates := v1.nsUpdates
	if next, err := v1.engine.beginSaveHandoffCreate(ctx, &fakePrivateSecrets{f: v1}, v1.snapshot, c, api, now); next != v1.snapshot || !errors.Is(err, ErrInvalid) || v1.nsUpdates != updates {
		t.Fatal("v1 journal authorized a role Create")
	}

	f, a, c := newHandoffFreshFixture(t)
	const otherSecret = "arcadectl-api-tls"
	if next, err := f.engine.beginSaveHandoffCreate(ctx, a, f.snapshot, c, otherSecret, now); next != f.snapshot || !errors.Is(err, ErrInvalid) {
		t.Fatal("role Create accepted a non-role Secret")
	}
	d := f.snapshot.Document()
	d.Revision++
	d.Pending = &installstate.Pending{Action: installstate.Create, Key: secretKey(d.Namespace, otherSecret), CreateNonce: c.document.API.Nonce}
	intent, err := f.store.Commit(ctx, f.snapshot, d)
	if err != nil {
		t.Fatal(err)
	}
	updates = f.nsUpdates
	if next, err := f.engine.settleSaveHandoffCreate(ctx, a, intent, api, now); next != intent || !errors.Is(err, ErrInvalid) ||
		f.nsUpdates != updates || a.writes != 0 || a.dryRuns != 0 {
		t.Fatal("role settlement accepted intent for a non-role Secret with the same nonce")
	}
}

func TestSaveHandoffFreshInstallRestartsEachRoleCreate(t *testing.T) {
	f, a, candidate := newHandoffFreshFixture(t)
	ctx, now := t.Context(), saveHandoffFixtureTime
	s := f.snapshot
	defaultStore, err := installstate.New(f.access.client.CoreV1().Namespaces(), f.plan)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := defaultStore.Load(ctx, s.Anchor()); !errors.Is(err, installstate.ErrOwnership) {
		t.Fatal("default Store loaded the opt-in fresh-install journal")
	}
	roles := []string{installrender.SaveHandoffAPISecret, installrender.SaveHandoffControllerSecret}
	for i, name := range roles {
		c, err := f.engine.loadSaveHandoffCandidate(ctx, s, now)
		if err != nil {
			t.Fatal(err)
		}
		intent, err := f.engine.beginSaveHandoffCreate(ctx, a, s, c, name, now)
		if err != nil {
			t.Fatal(err)
		}
		original := a.objects[name].DeepCopy()
		checkHandoffReceipt(t, f.engine, intent, original.UID, original)
		if next, err := f.engine.beginSaveHandoffCreate(ctx, a, s, c, name, now); next != s || !errors.Is(err, ErrConcurrent) {
			t.Fatal("stale journal authorized another role Create")
		}
		resumed := reopenHandoffFreshFixture(t, f, intent)
		updates := f.nsUpdates
		if next, err := f.engine.settleSaveHandoffCreate(ctx, a, resumed, roles[1-i], now); next != resumed || !errors.Is(err, ErrInvalid) || f.nsUpdates != updates {
			t.Fatal("settlement accepted the other role's intent")
		}
		if err := f.engine.recheckSaveHandoffCandidate(ctx, resumed, c, now); !errors.Is(err, ErrCredentials) {
			t.Fatal("restart reused an in-memory candidate from a different engine")
		}
		reloaded, err := f.engine.loadSaveHandoffCandidate(ctx, resumed, now)
		if err != nil {
			t.Fatal(err)
		}
		foreign := reloaded.document
		foreign.API.Nonce, foreign.Controller.Nonce = foreign.Controller.Nonce, foreign.API.Nonce
		body, err := encodeSaveHandoffCandidate(foreign, now)
		if err != nil {
			t.Fatal(err)
		}
		file := saveHandoffCandidateName(resumed.Anchor())
		id, err := f.engine.files.AtomicWrite(file, body, &reloaded.fileIdentity)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.engine.settleSaveHandoffCreate(ctx, a, resumed, name, now); !errors.Is(err, ErrOutcomeUnknown) || f.nsUpdates != updates {
			t.Fatal("candidate with swapped role nonces settled")
		}
		if _, err := f.engine.files.AtomicWrite(file, reloaded.body, &id); err != nil {
			t.Fatal(err)
		}
		a.objects[name].UID = "replacement-" + original.UID
		if _, err := f.engine.settleSaveHandoffCreate(ctx, a, resumed, name, now); !errors.Is(err, ErrOutcomeUnknown) || f.nsUpdates != updates {
			t.Fatal("byte-identical replacement without the original UID settled")
		}
		a.objects[name] = original.DeepCopy()
		a.objects[name].Data[corev1.TLSCertKey][0] ^= 1
		if _, err := f.engine.settleSaveHandoffCreate(ctx, a, resumed, name, now); !errors.Is(err, ErrOutcomeUnknown) || f.nsUpdates != updates {
			t.Fatal("changed role data on the original UID settled")
		}
		a.objects[name] = original
		receipt := "create-" + resumed.Document().Pending.CreateNonce + ".json"
		receiptBytes, receiptID, err := f.engine.files.Read(receipt, 4096)
		if err != nil {
			t.Fatal(err)
		}
		a.get = func(readName string) error {
			if readName == name {
				if err := f.engine.files.Remove(receipt, receiptID); err != nil {
					t.Fatal(err)
				}
			}
			return nil
		}
		if next, err := f.engine.settleSaveHandoffCreate(ctx, a, resumed, name, now); next != resumed || !errors.Is(err, ErrOutcomeUnknown) || f.nsUpdates != updates {
			t.Fatal("role settled after losing the original UID receipt during observation")
		}
		a.get = nil
		if _, err := f.engine.files.CreateExclusive(receipt, receiptBytes); err != nil {
			t.Fatal(err)
		}
		s, err = f.engine.settleSaveHandoffCreate(ctx, a, resumed, name, now)
		if err != nil {
			t.Fatal(err)
		}
		d := s.Document()
		row, _ := f.engine.inventory(d, secretKey(d.Namespace, name))
		if d.Pending != nil || d.Revision != resumed.Document().Revision+1 || row == nil || row.UID != original.UID ||
			row.TemplateSHA256 != "" || row.Retained || row.Phase != saveHandoffPhase(name) || a.writes != i+1 || a.dryRuns != i+1 {
			t.Fatal("restart did not settle exactly one original role Create")
		}
		t.Logf("receipt role=%s phase=%s originalUID=%s intentRevision=%d settledRevision=%d", name, row.Phase, row.UID, resumed.Document().Revision, d.Revision)
		if _, err := f.engine.prepareSaveHandoffCandidate(ctx, s, now, now.Add(time.Hour)); !errors.Is(err, ErrInvalid) {
			t.Fatal("staged new material after a role was recorded")
		}
	}
	api, controller := a.objects[installrender.SaveHandoffAPISecret], a.objects[installrender.SaveHandoffControllerSecret]
	if api.UID == controller.UID || api.Annotations[installstate.MutationAnnotation] == controller.Annotations[installstate.MutationAnnotation] ||
		!bytes.Equal(api.Data[saveHandoffTrustKey], controller.Data[saveHandoffTrustKey]) ||
		bytes.Equal(api.Data[corev1.TLSPrivateKeyKey], controller.Data[corev1.TLSPrivateKeyKey]) {
		t.Fatal("role ownership or private projections were shared")
	}
	if _, err := f.engine.loadSaveHandoffCandidate(ctx, s, now); !errors.Is(err, ErrInvalid) {
		t.Fatal("completed role pair still loaded as an installer candidate")
	}
	entries, err := os.ReadDir(f.privateDir)
	if err != nil || len(entries) != 3 || f.access.writes != 0 || f.access.dryRuns != 0 {
		t.Fatal("fake role Creates escaped the private candidate and receipt boundary")
	}
	name := saveHandoffCandidateName(s.Anchor())
	body, _, err := f.engine.files.Read(name, saveHandoffCandidateMaxBytes)
	if err != nil || entries[2].Name() != name || !bytes.Equal(candidate.body, body) {
		t.Fatal("restart altered the protected candidate")
	}
}

func TestSaveHandoffFreshInstallRefusesSettledRoleDisagreement(t *testing.T) {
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
	settled = reopenHandoffFreshFixture(t, f, settled)
	c, err = f.engine.loadSaveHandoffCandidate(ctx, settled, now)
	if err != nil {
		t.Fatal(err)
	}

	assertRefusal := func(t *testing.T, before *installstate.Snapshot, wantErr error, attempt func() (*installstate.Snapshot, error)) {
		t.Helper()
		updates, writes, dryRuns := f.nsUpdates, a.writes, a.dryRuns
		next, err := attempt()
		live, loadErr := f.store.Load(ctx, before.Anchor())
		if !errors.Is(err, wantErr) || next != before || loadErr != nil || !live.SameJournalBytes(before) ||
			live.ResourceVersion() != before.ResourceVersion() || f.nsUpdates != updates || a.writes != writes || a.dryRuns != dryRuns {
			t.Fatal("role disagreement did not preserve the journal and stop private effects")
		}
	}
	checkDrift := func(t *testing.T, before *installstate.Snapshot, wantErr error, attempt func() (*installstate.Snapshot, error)) {
		t.Helper()
		original := a.objects[api]
		replacement := original.DeepCopy()
		replacement.UID = "replacement-api"
		changedNonce := original.DeepCopy()
		changedNonce.Annotations[installstate.MutationAnnotation] = c.document.Controller.Nonce
		changedTrust := original.DeepCopy()
		changedTrust.Data[saveHandoffTrustKey][0] ^= 1
		for _, tc := range []struct {
			name string
			live *corev1.Secret
		}{
			{"missing Secret", nil},
			{"replacement UID", replacement},
			{"changed nonce", changedNonce},
			{"changed trust", changedTrust},
		} {
			t.Run(tc.name, func(t *testing.T) {
				a.objects[api] = tc.live
				defer func() { a.objects[api] = original }()
				assertRefusal(t, before, wantErr, attempt)
			})
		}
	}
	t.Run("before starting controller", func(t *testing.T) {
		checkDrift(t, settled, ErrOwnership, func() (*installstate.Snapshot, error) {
			return f.engine.beginSaveHandoffCreate(ctx, a, settled, c, controller, now)
		})
	})
	intent, err = f.engine.beginSaveHandoffCreate(ctx, a, settled, c, controller, now)
	if err != nil {
		t.Fatal(err)
	}
	resumed := reopenHandoffFreshFixture(t, f, intent)
	settle := func() (*installstate.Snapshot, error) {
		return f.engine.settleSaveHandoffCreate(ctx, a, resumed, controller, now)
	}
	t.Run("before settling controller", func(t *testing.T) {
		checkDrift(t, resumed, ErrOutcomeUnknown, settle)
	})
	t.Run("restored candidate with a different settled role", func(t *testing.T) {
		loaded, err := f.engine.loadSaveHandoffCandidate(ctx, resumed, now)
		if err != nil {
			t.Fatal(err)
		}
		restored := loaded.document
		restored.API.Nonce, err = installstate.NewID()
		if err != nil {
			t.Fatal(err)
		}
		body, err := encodeSaveHandoffCandidate(restored, now)
		if err != nil {
			t.Fatal(err)
		}
		file := saveHandoffCandidateName(resumed.Anchor())
		id, err := f.engine.files.AtomicWrite(file, body, &loaded.fileIdentity)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.engine.loadSaveHandoffCandidate(ctx, resumed, now); err != nil {
			t.Fatal("restored candidate should still match the pending role's journal identity")
		}
		assertRefusal(t, resumed, ErrOutcomeUnknown, settle)
		if _, err := f.engine.files.AtomicWrite(file, loaded.body, &id); err != nil {
			t.Fatal(err)
		}
	})
	if completed, err := settle(); err != nil || completed.Document().Pending != nil {
		t.Fatal("controller could not settle after restoring agreement with the original API role")
	}
}

type occupiedHandoffSecrets struct {
	*fakePrivateSecrets
	t *testing.T
}

func (a occupiedHandoffSecrets) Create(ctx context.Context, secret *corev1.Secret, dry bool) (*corev1.Secret, error) {
	a.t.Helper()
	result, err := a.fakePrivateSecrets.Create(ctx, secret, dry)
	if !dry && (!apierrors.IsAlreadyExists(err) || result != nil) {
		a.t.Fatal("non-dry-run fake Create did not return AlreadyExists with a nil Secret")
	}
	return result, err
}

func TestSaveHandoffFreshInstallPreservesOccupiedSecret(t *testing.T) {
	for _, name := range []string{installrender.SaveHandoffAPISecret, installrender.SaveHandoffControllerSecret} {
		for _, tc := range []struct {
			name              string
			matchesProjection bool
		}{
			{name: "opaque occupant"},
			{name: "matching projection with different UID", matchesProjection: true},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				f, a, c := newHandoffFreshFixture(t)
				ctx, now := t.Context(), saveHandoffFixtureTime
				desired, err := c.projection(name)
				if err != nil {
					t.Fatal(err)
				}
				occupied := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{Namespace: desired.Namespace, Name: name},
					Type:       corev1.SecretTypeOpaque,
				}
				if tc.matchesProjection {
					occupied = desired.DeepCopy()
				}
				occupied.UID, occupied.ResourceVersion = "occupied-original", "101"
				a.objects[name] = occupied.DeepCopy()
				if result, err := a.Create(ctx, desired, true); !apierrors.IsAlreadyExists(err) || result != nil || !reflect.DeepEqual(a.objects[name], occupied) {
					t.Fatal("dry-run Create failed to preserve the occupied Secret")
				}
				delete(a.objects, name)
				beforeWrite := a.beforeWrite
				a.beforeWrite = func(s *installstate.Snapshot, secret *corev1.Secret) {
					beforeWrite(s, secret)
					a.objects[name] = occupied.DeepCopy()
				}
				intent, err := f.engine.beginSaveHandoffCreate(ctx, occupiedHandoffSecrets{fakePrivateSecrets: a, t: t}, f.snapshot, c, name, now)
				if !errors.Is(err, ErrOutcomeUnknown) || intent.Document().Pending == nil || !reflect.DeepEqual(a.objects[name], occupied) {
					t.Fatal("Create at a name occupied after dry-run did not preserve the original object and pending intent")
				}
				resumed := reopenHandoffFreshFixture(t, f, intent)
				checkHandoffReceipt(t, f.engine, resumed, "", desired)
				updates := f.nsUpdates
				if _, err := f.engine.settleSaveHandoffCreate(ctx, a, resumed, name, now); !errors.Is(err, ErrOutcomeUnknown) {
					t.Fatal("restart adopted the occupied Secret")
				}
				live, err := f.store.Load(ctx, resumed.Anchor())
				if err != nil || !live.SameJournalBytes(resumed) || live.ResourceVersion() != resumed.ResourceVersion() ||
					f.nsUpdates != updates || a.writes != 1 || a.dryRuns != 2 || !reflect.DeepEqual(a.objects[name], occupied) {
					t.Fatal("restart changed the occupied Secret or its pending journal")
				}
			})
		}
	}
}

func TestSaveHandoffFreshInstallRefusesLostRoleCreateReply(t *testing.T) {
	for _, name := range []string{installrender.SaveHandoffAPISecret, installrender.SaveHandoffControllerSecret} {
		t.Run(name, func(t *testing.T) {
			f, a, c := newHandoffFreshFixture(t)
			ctx, now := t.Context(), saveHandoffFixtureTime
			a.write = func(o *corev1.Secret) (*corev1.Secret, error) {
				o.UID, o.ResourceVersion = types.UID("unacknowledged-"+o.Name), "101"
				a.objects[o.Name] = o.DeepCopy()
				return nil, apierrors.NewTimeoutError("fake Create reply lost", 0)
			}
			intent, err := f.engine.beginSaveHandoffCreate(ctx, a, f.snapshot, c, name, now)
			if !errors.Is(err, ErrOutcomeUnknown) || intent.Document().Pending == nil {
				t.Fatal("lost Create reply did not leave a pending intent")
			}
			resumed := reopenHandoffFreshFixture(t, f, intent)
			checkHandoffReceipt(t, f.engine, resumed, "", a.objects[name])
			updates := f.nsUpdates
			if _, err := f.engine.settleSaveHandoffCreate(ctx, a, resumed, name, now); !errors.Is(err, ErrOutcomeUnknown) {
				t.Fatal("restart inferred original UID from the matching live Secret")
			}
			c, err = f.engine.loadSaveHandoffCandidate(ctx, resumed, now)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.engine.beginSaveHandoffCreate(ctx, a, resumed, c, name, now); !errors.Is(err, ErrInvalid) {
				t.Fatal("pending Create could be replayed")
			}
			live, err := f.store.Load(ctx, resumed.Anchor())
			if err != nil || !live.SameJournalBytes(resumed) || f.nsUpdates != updates || a.writes != 1 || a.dryRuns != 1 {
				t.Fatal("ambiguous Create changed the original intent or reached another effect")
			}
			t.Logf("receipt role=%s originalUID=empty intentRevision=%d realCreates=%d", name, resumed.Document().Revision, a.writes)
		})
	}
}
