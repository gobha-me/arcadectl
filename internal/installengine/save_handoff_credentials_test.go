// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package installengine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gobha-me/arcadectl/internal/installrender"
	"github.com/gobha-me/arcadectl/internal/installstate"
	"github.com/gobha-me/arcadectl/internal/savehandoff"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

var saveHandoffFixtureTime = time.Date(2026, 10, 5, 21, 0, 0, 0, time.UTC)

func TestSaveHandoffCandidateStagesBothPrivateProjections(t *testing.T) {
	f := newFixture(t, false)
	ctx := context.Background()
	now := saveHandoffFixtureTime
	if _, err := f.engine.loadSaveHandoffCandidate(ctx, f.snapshot, now); !errors.Is(err, ErrCredentials) {
		t.Fatal("resume must report missing private material")
	}
	issued, err := f.engine.prepareSaveHandoffCandidate(ctx, f.snapshot, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(f.privateDir)
	if err != nil || len(entries) != 1 || entries[0].Name() != saveHandoffCandidateName(f.snapshot.Anchor()) {
		t.Fatal("expected a single protected handoff candidate file")
	}
	info, err := entries[0].Info()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatal("handoff candidate protection is incorrect")
	}
	if _, err := f.engine.prepareSaveHandoffCandidate(ctx, f.snapshot, now, now.Add(2*time.Hour)); !errors.Is(err, ErrCredentials) {
		t.Fatal("preparing again replaced the original handoff material")
	}
	loaded, err := f.engine.loadSaveHandoffCandidate(ctx, f.snapshot, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"%s", "%v", "%+v", "%#v"} {
		if fmt.Sprintf(format, loaded) != "private save handoff credentials" {
			t.Fatal("candidate diagnostic exposed private state")
		}
	}
	if body, err := json.Marshal(loaded); err != nil || string(body) != "{}" {
		t.Fatal("candidate exposed fields through ordinary JSON formatting")
	}
	for _, name := range []string{installrender.SaveHandoffAPISecret, installrender.SaveHandoffControllerSecret} {
		before, err := issued.projection(name)
		after, loadErr := loaded.projection(name)
		if err != nil || loadErr != nil || after.Name != name || after.Namespace != f.plan.Namespace() ||
			after.Type != corev1.SecretTypeTLS || len(after.Data) != 3 || len(after.Annotations) != 1 ||
			!matchesPrivateSecret(after, before, "", false) {
			t.Fatal("resume changed the exact role projection")
		}
		for _, key := range []string{corev1.TLSCertKey, corev1.TLSPrivateKeyKey, saveHandoffTrustKey} {
			if len(after.Data[key]) == 0 {
				t.Fatal("role projection omitted a mounted file")
			}
			after.Data[key][0] ^= 1
		}
		unchanged, err := loaded.projection(name)
		if err != nil || !matchesPrivateSecret(unchanged, before, "", false) {
			t.Fatal("a projection shares mutable bytes with its source")
		}
	}
	api, _ := loaded.projection(installrender.SaveHandoffAPISecret)
	controller, _ := loaded.projection(installrender.SaveHandoffControllerSecret)
	if !bytes.Equal(api.Data[saveHandoffTrustKey], controller.Data[saveHandoffTrustKey]) ||
		bytes.Equal(api.Data[corev1.TLSPrivateKeyKey], controller.Data[corev1.TLSPrivateKeyKey]) ||
		bytes.Equal(api.Data[corev1.TLSCertKey], controller.Data[corev1.TLSCertKey]) ||
		api.Annotations[installstate.MutationAnnotation] == controller.Annotations[installstate.MutationAnnotation] {
		t.Fatal("role projections do not have separate leaves and nonces under one root")
	}
	if _, err := loaded.projection("arcadectl-api-tls"); !errors.Is(err, ErrInvalid) {
		t.Fatal("handoff material escaped the two role addresses")
	}
	live, err := f.store.Load(ctx, f.snapshot.Anchor())
	if err != nil || live.ResourceVersion() != f.snapshot.ResourceVersion() || !bytes.Equal(live.Bytes(), f.snapshot.Bytes()) ||
		f.nsUpdates != 0 || f.access.dryRuns != 0 || f.access.writes != 0 {
		t.Fatal("private staging made a public journal or resource mutation")
	}
	if _, err := f.engine.loadSaveHandoffCandidate(ctx, f.snapshot, now.Add(time.Hour)); !errors.Is(err, ErrCredentials) {
		t.Fatal("expired candidate resumed")
	}
}

func TestSaveHandoffCandidateRejectsMixedOrMalformedMaterial(t *testing.T) {
	f := newFixture(t, false)
	ctx := context.Background()
	now := saveHandoffFixtureTime
	candidate, err := f.engine.prepareSaveHandoffCandidate(ctx, f.snapshot, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	newAPI, newController, err := savehandoff.IssueIdentities(f.plan.Namespace(), now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	rotated := candidate.document
	rotated.Trust = newAPI.TrustPEM
	rotated.API.Certificate, rotated.API.Key = newAPI.CertificatePEM, newAPI.PrivateKeyPEM
	rotated.Controller.Certificate, rotated.Controller.Key = newController.CertificatePEM, newController.PrivateKeyPEM
	if bytes.Equal(candidate.document.Trust, rotated.Trust) || bytes.Equal(candidate.document.API.Key, rotated.API.Key) ||
		bytes.Equal(candidate.document.Controller.Key, rotated.Controller.Key) || validateSaveHandoffPair(rotated, now) != nil {
		t.Fatal("a complete newly issued pair did not move both leaves and its root")
	}
	for _, tc := range []struct {
		name   string
		change func(*saveHandoffCandidateDocument)
	}{
		{"old API leaf", func(d *saveHandoffCandidateDocument) { d.API = candidate.document.API }},
		{"old controller leaf", func(d *saveHandoffCandidateDocument) { d.Controller = candidate.document.Controller }},
		{"old root", func(d *saveHandoffCandidateDocument) { d.Trust = candidate.document.Trust }},
		{"absent role", func(d *saveHandoffCandidateDocument) { d.Controller = saveHandoffLeaf{} }},
		{"wrong role key", func(d *saveHandoffCandidateDocument) { d.API.Key = d.Controller.Key }},
		{"swapped roles", func(d *saveHandoffCandidateDocument) { d.API, d.Controller = d.Controller, d.API }},
		{"extra key", func(d *saveHandoffCandidateDocument) {
			d.API.Key = bytes.Join([][]byte{d.API.Key, d.Controller.Key}, nil)
		}},
		{"extra root", func(d *saveHandoffCandidateDocument) {
			d.Trust = bytes.Join([][]byte{d.Trust, candidate.document.Trust}, nil)
		}},
		{"different namespace", func(d *saveHandoffCandidateDocument) { d.Anchor.Namespace = "foreign-namespace" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			broken := rotated
			tc.change(&broken)
			if !errors.Is(validateSaveHandoffPair(broken, now), ErrCredentials) {
				t.Fatal("accepted invalid handoff pair")
			}
		})
	}
}

func TestSaveHandoffCandidateRefusesStaleJournalAndForeignPrivateFile(t *testing.T) {
	f := newFixture(t, false)
	ctx := context.Background()
	now := saveHandoffFixtureTime
	candidate, err := f.engine.prepareSaveHandoffCandidate(ctx, f.snapshot, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	ns, err := f.access.client.CoreV1().Namespaces().Get(ctx, f.plan.Namespace(), metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.access.client.CoreV1().Namespaces().Update(ctx, ns, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.engine.loadSaveHandoffCandidate(ctx, f.snapshot, now); !errors.Is(err, ErrConcurrent) {
		t.Fatal("load accepted a stale Namespace resource version")
	}
	fresh, err := f.store.Load(ctx, f.snapshot.Anchor())
	if err != nil {
		t.Fatal(err)
	}
	name := saveHandoffCandidateName(fresh.Anchor())
	_, identity, err := f.engine.files.Read(name, saveHandoffCandidateMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	foreign := candidate.document
	foreign.Anchor.UID = "foreign-namespace-uid"
	body, err := encodeSaveHandoffCandidate(foreign, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.engine.files.AtomicWrite(name, body, &identity); err != nil {
		t.Fatal(err)
	}
	if _, err := f.engine.loadSaveHandoffCandidate(ctx, fresh, now); !errors.Is(err, ErrCredentials) {
		t.Fatal("load accepted private material bound to a different Namespace UID")
	}
	if err := os.WriteFile(filepath.Join(f.privateDir, name), []byte("invalid fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(f.privateDir, name), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := f.engine.prepareSaveHandoffCandidate(ctx, fresh, now, now.Add(time.Hour)); !errors.Is(err, ErrCredentials) {
		t.Fatal("prepare treated an unsafe existing candidate as absence")
	}
}

func TestSaveHandoffCandidateRefusesFrozenPredecessorAndUninstall(t *testing.T) {
	legacy, _ := lifecycleTransitionPlans(t)
	for _, f := range []*fixture{newFixtureWithPlans(t, false, legacy), newFixture(t, true)} {
		now := saveHandoffFixtureTime
		if _, err := f.engine.prepareSaveHandoffCandidate(context.Background(), f.snapshot, now, now.Add(time.Hour)); !errors.Is(err, ErrInvalid) {
			t.Fatal("issued material outside a fresh installation with handoff mounts")
		}
		entries, err := os.ReadDir(f.privateDir)
		if err != nil || len(entries) != 0 {
			t.Fatal("ineligible journal left private candidate output")
		}
	}
}

func TestSaveHandoffCandidateRecheckRejectsSameAnchorReplacement(t *testing.T) {
	f := newFixture(t, false)
	ctx := context.Background()
	now := saveHandoffFixtureTime
	issued, err := f.engine.prepareSaveHandoffCandidate(ctx, f.snapshot, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := f.engine.loadSaveHandoffCandidate(ctx, f.snapshot, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []*saveHandoffCandidate{issued, loaded} {
		if err := f.engine.recheckSaveHandoffCandidate(ctx, f.snapshot, c, now); err != nil {
			t.Fatal(err)
		}
		if fmt.Sprintf("%#v", c) != "private save handoff credentials" {
			t.Fatal("sealed candidate formatting exposed private state")
		}
	}

	api, controller, err := savehandoff.IssueIdentities(f.plan.Namespace(), now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	replacement := loaded.document
	replacement.Trust = api.TrustPEM
	replacement.API.Certificate, replacement.API.Key = api.CertificatePEM, api.PrivateKeyPEM
	replacement.Controller.Certificate, replacement.Controller.Key = controller.CertificatePEM, controller.PrivateKeyPEM
	body, err := encodeSaveHandoffCandidate(replacement, now)
	if err != nil || bytes.Equal(body, loaded.body) {
		t.Fatal("expected a valid different pair at the same anchor and nonces")
	}
	name := saveHandoffCandidateName(f.snapshot.Anchor())
	identity := loaded.fileIdentity
	for _, tc := range []struct {
		name string
		body []byte
	}{
		{"identical canonical bytes", loaded.body},
		{"distinct canonical pair", body},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next, err := f.engine.files.AtomicWrite(name, tc.body, &identity)
			if err != nil {
				t.Fatal(err)
			}
			identity = next
			for _, c := range []*saveHandoffCandidate{issued, loaded} {
				if err := f.engine.recheckSaveHandoffCandidate(ctx, f.snapshot, c, now); !errors.Is(err, ErrCredentials) {
					t.Fatal("recheck accepted a same-anchor replacement")
				}
			}
		})
	}
}

func TestSaveHandoffCandidateRejectsPendingCreateForOtherSecret(t *testing.T) {
	f := newFixture(t, false)
	ctx := context.Background()
	now := saveHandoffFixtureTime
	c, err := f.engine.prepareSaveHandoffCandidate(ctx, f.snapshot, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	d := f.snapshot.Document()
	d.Revision++
	d.Pending = &installstate.Pending{
		Action:      installstate.Create,
		Key:         secretKey(d.Namespace, "arcadectl-api-tls"),
		CreateNonce: c.document.API.Nonce,
	}
	intent, err := f.store.Commit(ctx, f.snapshot, d)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.engine.recheckSaveHandoffCandidate(ctx, intent, c, now); !errors.Is(err, ErrInvalid) {
		t.Fatal("recheck accepted a pending create with a matching nonce for another Secret")
	}
	if _, err := f.engine.loadSaveHandoffCandidate(ctx, intent, now); !errors.Is(err, ErrInvalid) {
		t.Fatal("load accepted a pending create for another Secret")
	}
	if _, err := f.engine.prepareSaveHandoffCandidate(ctx, intent, now, now.Add(time.Hour)); !errors.Is(err, ErrInvalid) {
		t.Fatal("preparation accepted a pending create for another Secret")
	}
}
