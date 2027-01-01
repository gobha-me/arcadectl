// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package installstate

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gobha-me/arcadectl/internal/installrender"
)

func handoffRows(namespace string) [2]Resource {
	return [2]Resource{
		{Key: Key{"v1", "Secret", namespace, "arcadectl-save-handoff-api"}, UID: "api-original-uid", Phase: installrender.API},
		{Key: Key{"v1", "Secret", namespace, "arcadectl-save-handoff-controller"}, UID: "controller-original-uid", Phase: installrender.Controllers},
	}
}

func TestVersionedInventoryPreservesV1BytesAndReadback(t *testing.T) {
	current := journalFixturePlan(t, 2, false, installrender.DefaultNamespace, installrender.Profile137, "")
	frozen := journalFixturePlan(t, 1, true, installrender.DefaultNamespace, installrender.Profile137, "")
	optedIn := journalFixturePlan(t, 2, false, installrender.DefaultNamespace, installrender.Profile137, handoffVersion)
	plans := []*installrender.Plan{current, frozen, optedIn}
	for _, test := range []struct {
		name string
		plan *installrender.Plan
		rows int
	}{
		{"current", current, 42},
		{"frozen", frozen, 40},
	} {
		t.Run(test.name, func(t *testing.T) {
			d := initialDocument(test.plan)
			d.Stage, d.ActivePackage, d.Installed = Complete, d.TargetPackage, true
			d.Resources = lifecycleResources(t, test.plan, false)
			want := historicalJournalEncoding(t, d)
			body, err := Encode(d, plans...)
			if err != nil || len(d.Resources) != test.rows || !bytes.Equal(body, want) {
				t.Fatal("v1 inventory count or canonical bytes changed")
			}
			decoded, err := decodeJournal(want, nil, plans, optedIn)
			if err != nil || !reflect.DeepEqual(decoded, d) {
				t.Fatal("explicit v2 context changed v1 decoding")
			}
			ctx := context.Background()
			namespace := testNamespace(test.plan, d)
			namespace.Annotations[Annotation] = string(want)
			server := &namespaceServer{live: namespace}
			namespaces := server.client().CoreV1().Namespaces()
			defaultStore, err := New(namespaces, plans...)
			if err != nil {
				t.Fatal(err)
			}
			selectedStore, err := newStore(namespaces, nil, optedIn, plans...)
			if err != nil {
				t.Fatal(err)
			}
			anchor := Anchor{d.Namespace, d.NamespaceUID, d.InstallationID}
			for _, store := range []*Store{defaultStore, selectedStore} {
				snapshot, err := store.Load(ctx, anchor)
				if err != nil || !snapshot.MatchesJournalBytes(want) || !reflect.DeepEqual(snapshot.Document(), d) {
					t.Fatalf("v1 readback changed bytes or inventory: %v", err)
				}
				upgrade := snapshot.Document()
				upgrade.Mode, upgrade.Stage, upgrade.TargetPackage, upgrade.Revision = Upgrade, Preparing, optedIn.Digest(), d.Revision+1
				if _, err := store.Commit(ctx, snapshot, upgrade); !errors.Is(err, ErrInvalid) {
					t.Fatalf("v1 journal accepted an upgrade to a v2 package: %v", err)
				}
				upgrade.Version = handoffVersion
				if _, err := store.Commit(ctx, snapshot, upgrade); !errors.Is(err, ErrInvalid) {
					t.Fatalf("v1 journal accepted a version transition: %v", err)
				}
			}
			if server.updates != 0 || server.live.Annotations[Annotation] != string(want) {
				t.Fatal("v1 readback or transition refusal changed the namespace")
			}
			for _, row := range handoffRows(d.Namespace) {
				old := initialDocument(test.plan)
				old.Stage = Applying
				old.Pending = &Pending{Action: Create, Key: row.Key, CreateNonce: strings.Repeat("d", 32)}
				_, pendingErr := decodeJournal(historicalJournalEncoding(t, old), nil, plans, optedIn)
				old.Pending = nil
				old.Resources = append(old.Resources, row)
				SortResources(old.Resources)
				_, settledErr := decodeJournal(historicalJournalEncoding(t, old), nil, plans, optedIn)
				if !errors.Is(pendingErr, ErrInvalid) || !errors.Is(settledErr, ErrInvalid) {
					t.Fatalf("v1 accepted handoff role %s", row.Key.Name)
				}
			}
		})
	}
}

func TestVersionedInventoryHandoffCompatibility(t *testing.T) {
	plan := journalFixturePlan(t, 2, false, installrender.DefaultNamespace, installrender.Profile137, handoffVersion)
	unclaimed := journalFixturePlan(t, 2, false, installrender.DefaultNamespace, installrender.Profile137, "")
	frozen := journalFixturePlan(t, 1, true, installrender.DefaultNamespace, installrender.Profile137, "")
	plans := []*installrender.Plan{plan, unclaimed, frozen}
	rows := handoffRows(plan.Namespace())
	d := initialDocument(plan)
	d.Version = handoffVersion
	checkRoundTrip := func(d Document) []byte {
		t.Helper()
		body, err := encodeJournal(d, nil, plans, plan)
		if err != nil || !bytes.Equal(body, historicalJournalEncoding(t, d)) {
			t.Fatalf("v2 stage %s has invalid canonical bytes: %v", d.Stage, err)
		}
		got, err := decodeJournal(body, nil, plans, plan)
		if err != nil || !reflect.DeepEqual(got, d) {
			t.Fatalf("v2 stage %s changed during readback: %v", d.Stage, err)
		}
		return body
	}
	checkRoundTrip(d)
	old := d
	old.Version = Version
	if _, err := Decode(historicalJournalEncoding(t, old), plans...); !errors.Is(err, ErrInvalid) {
		t.Fatal("v1 accepted an opted-in target package")
	}
	unclaimedV2 := initialDocument(unclaimed)
	unclaimedV2.Version = handoffVersion
	if _, err := decodeJournal(historicalJournalEncoding(t, unclaimedV2), nil, plans, unclaimed); !errors.Is(err, ErrInvalid) {
		t.Fatal("v2 accepted a trusted package without the signed claim")
	}
	d.Stage, d.Revision = Applying, d.Revision+1
	if validTransition(old, d) {
		t.Fatal("a journal CAS can promote an existing v1 installation")
	}
	for _, row := range rows {
		pending := cloneDocument(d)
		pending.Revision++
		pending.Pending = &Pending{Action: Create, Key: row.Key, CreateNonce: strings.Repeat("d", 32)}
		checkRoundTrip(pending)
		if !validTransition(d, pending) {
			t.Fatal("exact role Create intent failed journal transition")
		}
		d = cloneDocument(pending)
		d.Revision++
		d.Pending = nil
		d.Resources = append(d.Resources, row)
		SortResources(d.Resources)
		if !validTransition(pending, d) {
			t.Fatal("exact role UID could not settle the journal intent")
		}
		checkRoundTrip(d)
		for _, action := range []Action{Update, Delete} {
			bad := cloneDocument(d)
			bad.Pending = &Pending{Action: action, Key: row.Key, CreateNonce: strings.Repeat("d", 32), BeforeUID: row.UID, BeforeResourceVersion: "2"}
			if _, err := encodeJournal(bad, nil, plans, plan); !errors.Is(err, ErrInvalid) {
				t.Fatalf("fresh role journal accepted a pending %s", action)
			}
		}
	}
	d.Stage, d.ActivePackage, d.Installed = Complete, d.TargetPackage, true
	d.Resources = append(lifecycleResources(t, plan, false), rows[:]...)
	SortResources(d.Resources)
	if len(d.Resources) != 44 {
		t.Fatal("v2 did not add exactly two role rows")
	}
	body := checkRoundTrip(d)
	_, encodeErr := Encode(d, plans...)
	_, decodeErr := Decode(body, plans...)
	if !errors.Is(encodeErr, ErrInvalid) || !errors.Is(decodeErr, ErrInvalid) {
		t.Fatal("default journal codec activated v2")
	}
	namespace := testNamespace(plan, d)
	namespace.Annotations[Annotation] = string(body)
	server := &namespaceServer{live: namespace}
	store, err := New(server.client().CoreV1().Namespaces(), plans...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(context.Background(), Anchor{d.Namespace, d.NamespaceUID, d.InstallationID}); !errors.Is(err, ErrOwnership) || server.updates != 0 {
		t.Fatal("live-path reader accepted or rewrote the synthetic v2 journal")
	}
	controller := slices.IndexFunc(d.Resources, func(r Resource) bool { return r.Key == rows[1].Key })
	for _, test := range []struct {
		name string
		edit func(*Document)
	}{
		{"missing-role", func(d *Document) { d.Resources = slicesWithout(d.Resources, rows[0].Key) }},
		{"extra-row", func(d *Document) { d.Resources = append(d.Resources, rows[0]) }},
		{"duplicate-uid", func(d *Document) { d.Resources[controller].UID = rows[0].UID }},
		{"secret-hash", func(d *Document) { d.Resources[controller].TemplateSHA256 = strings.Repeat("e", 64) }},
		{"wrong-role-name", func(d *Document) { d.Resources[controller].Key.Name = "arcadectl-save-handoff-other" }},
		{"wrong-role-phase", func(d *Document) { d.Resources[controller].Phase = installrender.API }},
		{"wrong-retention", func(d *Document) { d.Resources[controller].Retained = true }},
		{"upgrade", func(d *Document) { d.Mode = Upgrade }},
		{"existing-active", func(d *Document) { d.Stage = Applying }},
		{"historical-predecessor", func(d *Document) { d.PreviousPackage = frozen.Digest() }},
		{"wrong-namespace", func(d *Document) { d.Namespace = "other-install" }},
		{"wrong-profile", func(d *Document) { d.ProfileID = installrender.Profile135 }},
		{"unknown-version", func(d *Document) { d.Version = "v3" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := cloneDocument(d)
			test.edit(&bad)
			if _, err := decodeJournal(historicalJournalEncoding(t, bad), nil, plans, plan); !errors.Is(err, ErrInvalid) {
				t.Fatal("invalid v2 journal accepted")
			}
		})
	}
	other := journalFixturePlan(t, 3, false, installrender.DefaultNamespace, installrender.Profile137, handoffVersion)
	if _, err := decodeJournal(body, nil, []*installrender.Plan{plan, other}, other); !errors.Is(err, ErrInvalid) {
		t.Fatal("v2 accepted an opted-in selection for another manifest digest")
	}
	for _, selection := range []*installrender.Plan{nil, {}, frozen} {
		if _, err := decodeJournal(body, nil, plans, selection); !errors.Is(err, ErrInvalid) {
			t.Fatal("v2 accepted without its exact trusted plan selection")
		}
	}
	samePackage := journalFixturePlan(t, 2, false, installrender.DefaultNamespace, installrender.Profile137, handoffVersion)
	if _, err := decodeJournal(body, nil, plans, samePackage); !errors.Is(err, ErrInvalid) {
		t.Fatal("unregistered selected plan accepted")
	}
	d = initialDocument(frozen)
	d.Version = handoffVersion
	if _, err := encodeJournal(d, nil, plans, frozen); !errors.Is(err, ErrInvalid) {
		t.Fatal("frozen package accepted a v2 selection")
	}
	for _, bad := range [][]byte{
		bytes.Replace(body, []byte(`"phase":"controllers","retained":false,"templateSha256":"","uid":"controller-original-uid"`),
			[]byte(`"phase":"controllers","privateFile":"synthetic-private-metadata","retained":false,"templateSha256":"","uid":"controller-original-uid"`), 1),
		append(bytes.Clone(body), '\n'),
		append(bytes.Clone(body), bytes.Repeat([]byte{' '}, MaxBytes)...),
	} {
		if bytes.Equal(bad, body) {
			t.Fatal("invalid encoding fixture did not change bytes")
		}
		if _, err := decodeJournal(bad, nil, plans, plan); !errors.Is(err, ErrInvalid) {
			t.Fatal("v2 accepted private metadata, a noncanonical encoding or an oversized record")
		}
	}
}
