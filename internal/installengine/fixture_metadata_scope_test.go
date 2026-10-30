// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package installengine

import (
	"bytes"
	"strconv"
	"testing"
	"time"

	"github.com/gobha-me/arcadectl/internal/installobserve"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Exercise the actual correlation loop with sealed HTTPS observations. The
// outer phase rejects changed fixture identities before reaching this loop, so
// vary only its ledger input after collecting; no observer or predicate is mocked.
func TestFixtureMetadataScopeHTTPSCorrelation(t *testing.T) {
	newPhase := fixturePhaseFactory(t)
	for _, test := range []struct {
		name  string
		scope int
	}{
		{"original-uid-mismatch", -2},
		{"not-original-same-uid", -2},
		{"not-original-planned", -2},
		{"unknown-key", -1},
		{"matching-original", fixturePlainPod},
		{"uid-matches-different-entry", -2},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := newPhase(t)
			f, ledger := h.f, h.f.wire.ledger
			acknowledgeAllRecipeFixtures(t, ledger)
			created := time.Now().UTC().Truncate(time.Second).Add(-20 * time.Second)
			for slot := range fixtureCatalog {
				f.objects[slot] = fixtureResultExample(t, ledger, slot, fixtureStableResult, created)
			}
			pod := f.objects[fixturePlainPod]
			if test.name == "unknown-key" {
				pod.SetName("untracked-scope-control")
			}
			changed := false
			h.gcRows = func(source installobserve.GCResource, rows []metav1.PartialObjectMetadata) []metav1.PartialObjectMetadata {
				if source.Kind == "Pod" {
					for i := range rows {
						if rows[i].UID == pod.GetUID() {
							rows[i].ResourceVersion = "999"
							changed = true
						}
					}
				}
				return rows
			}
			body, identity := bytes.Clone(ledger.body), ledger.identity
			o, err := f.wire.actors.admission.prerequisites.observe(t.Context(), f.wire.actors.request)
			if err != nil || o == nil {
				t.Fatalf("HTTPS typed observation unavailable: %v", err)
			}
			gc, err := f.wire.gcMetadata(t.Context())
			if err != nil || gc == nil || !changed {
				t.Fatalf("HTTPS GC observation/mismatch unavailable: %v, changed=%v", err, changed)
			}
			// Keep the durable WAL and its live ledger untouched. The pure loop
			// needs only this independent document, never a copied mutex or lock.
			document := ledger.document
			document.Entries = append([]fixtureEntry(nil), document.Entries...)
			switch test.name {
			case "original-uid-mismatch":
				document.Entries[fixturePlainPod].OriginalUID = "b0000000-0000-4000-8000-000000000001"
			case "not-original-same-uid":
				document.Entries[fixturePlainPod].State = fixtureDeleteAttempted
				document.Entries[fixturePlainPod].DeleteResourceVersion = pod.GetResourceVersion()
			case "not-original-planned":
				document.Entries[fixturePlainPod].State = fixturePlanned
				document.Entries[fixturePlainPod].OriginalUID = ""
			case "uid-matches-different-entry":
				other := document.Entries[fixturePlainPVC].OriginalUID
				document.Entries[fixturePlainPVC].OriginalUID = pod.GetUID()
				document.Entries[fixturePlainPod].OriginalUID = other
			}
			candidate := &fixtureLedger{document: document}
			ctx, diagnostic := WithLifecycleDiagnostic(t.Context())
			var objects [fixtureMaxSlots]*unstructured.Unstructured
			if err := candidate.phaseGCRowsWithAccountsTrace(ctx, o, objects, gc, nil, nil); err != ErrFixtures {
				t.Fatalf("metadata mismatch returned %v, want ErrFixtures", err)
			}
			if got := diagnostic.TypedMetadataSnapshot(); got != "kind=Pod field=resource-version" {
				t.Fatalf("metadata refusal = %q, want Pod resource-version", got)
			}
			want := ""
			if test.scope >= -1 {
				label := "fixture"
				if test.scope == -1 {
					label = "nonfixture"
				}
				want = "scope=" + label + " slot=" + strconv.Itoa(test.scope) + " gc-rv-order=greater metadata=rv-only"
			}
			// -2 intentionally suppresses optional detail; the nonempty mismatch
			// and owner-typed-metadata stage prove this was the classifier's refusal.
			if got := diagnostic.TypedMetadataDetailSnapshot(); got != want {
				t.Fatalf("scope %d detail = %q, want %q", test.scope, got, want)
			}
			if stage, slot := diagnostic.admission.phaseSnapshot(); stage != "owner-typed-metadata" || slot != -1 {
				t.Fatalf("refusal stage/slot = (%q, %d), want (owner-typed-metadata, -1)", stage, slot)
			}
			if test.name == "matching-original" {
				// Also pin the enclosing HTTPS refusal path used by the original test.
				fullCtx, fullDiagnostic := WithLifecycleDiagnostic(t.Context())
				result, fullErr := f.wire.observePhase(fullCtx)
				if fullErr != ErrFixtures || result != nil || fullDiagnostic.TypedMetadataSnapshot() != "kind=Pod field=resource-version" || fullDiagnostic.TypedMetadataDetailSnapshot() != want {
					t.Fatalf("full HTTPS refusal = (%v, %v), metadata=%q, detail=%q, want detail %q", result, fullErr, fullDiagnostic.TypedMetadataSnapshot(), fullDiagnostic.TypedMetadataDetailSnapshot(), want)
				}
			}
			if !bytes.Equal(body, ledger.body) || identity != ledger.identity || ledger.phaseFloor != nil || f.creates != 0 || f.deletes != 0 || f.seeds != 0 {
				t.Fatal("scope diagnostic changed WAL, advanced a floor or performed an effect")
			}
		})
	}
}

// Malformed/ambiguous identities must fail the HTTPS inventory gates before
// they can publish a fixture label, even when empty UIDs compare equal.
func TestFixtureMetadataScopeHTTPSInventoryRefusals(t *testing.T) {
	newPhase := fixturePhaseFactory(t)
	for _, name := range []string{"empty-uid-both-sides", "same-key-different-uids", "uid-of-different-fixture"} {
		t.Run(name, func(t *testing.T) {
			h := newPhase(t)
			f, ledger := h.f, h.f.wire.ledger
			created := time.Now().UTC().Truncate(time.Second).Add(-20 * time.Second)
			if name != "empty-uid-both-sides" {
				acknowledgeAllRecipeFixtures(t, ledger)
				for slot := range fixtureCatalog {
					f.objects[slot] = fixtureResultExample(t, ledger, slot, fixtureStableResult, created)
				}
			} else {
				// A planned entry and its unacknowledged row both have empty UID.
				f.objects[fixturePlainPod] = fixtureResultExample(t, ledger, fixturePlainPod, fixtureStableResult, created)
				if ledger.document.Entries[fixturePlainPod].OriginalUID != "" || f.objects[fixturePlainPod].GetUID() != "" {
					t.Fatal("empty-equality adversary did not have two empty UIDs")
				}
			}
			switch name {
			case "same-key-different-uids":
				duplicate := f.objects[fixturePlainPod].DeepCopy()
				duplicate.SetUID("b0000000-0000-4000-8000-000000000001")
				h.extra = append(h.extra, duplicate)
			case "uid-of-different-fixture":
				f.objects[fixturePlainPod].SetUID(ledger.document.Entries[fixturePlainPVC].OriginalUID)
			}
			body, identity := bytes.Clone(ledger.body), ledger.identity
			ctx, diagnostic := WithLifecycleDiagnostic(t.Context())
			observation, err := f.wire.observePhase(ctx)
			if err != ErrFixtures || observation != nil {
				t.Fatalf("ambiguous HTTPS inventory returned (%v, %v), want (nil, ErrFixtures)", observation, err)
			}
			if got := diagnostic.TypedMetadataDetailSnapshot(); got != "" {
				t.Fatalf("early inventory refusal invented scope detail %q", got)
			}
			if got := diagnostic.TypedMetadataSnapshot(); got != "" {
				t.Fatalf("early inventory refusal invented metadata comparison %q", got)
			}
			if !bytes.Equal(body, ledger.body) || identity != ledger.identity || ledger.phaseFloor != nil || f.creates != 0 || f.deletes != 0 || f.seeds != 0 {
				t.Fatal("inventory refusal changed WAL, advanced a floor or performed an effect")
			}
		})
	}
}
