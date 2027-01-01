// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package installstate

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/gobha-me/arcadectl/internal/installbaseline"
	"github.com/gobha-me/arcadectl/internal/installrender"
)

func TestVersionedStore(t *testing.T) {
	v1 := journalFixturePlan(t, 1, false, installrender.DefaultNamespace, installrender.Profile137, "")
	selected := journalFixturePlan(t, 2, false, installrender.DefaultNamespace, installrender.Profile137, handoffVersion)
	other := journalFixturePlan(t, 3, false, installrender.DefaultNamespace, installrender.Profile137, handoffVersion)
	plans := []*installrender.Plan{v1, selected, other}
	samePackage := *selected
	initial := initialDocument(selected)
	initial.Version = handoffVersion
	anchor := Anchor{initial.Namespace, initial.NamespaceUID, initial.InstallationID}
	ctx := context.Background()

	t.Run("fresh-bind-resume-and-commit", func(t *testing.T) {
		server := &namespaceServer{live: testNamespace(selected, initial)}
		client := server.client()
		open := func() *Store {
			t.Helper()
			store, err := newStore(client.CoreV1().Namespaces(), nil, selected, plans...)
			if err != nil {
				t.Fatal(err)
			}
			return store
		}
		check := func(snapshot *Snapshot, err error, want Document) {
			t.Helper()
			body := historicalJournalEncoding(t, want)
			if err != nil || snapshot.Anchor() != anchor || snapshot.ResourceVersion() != server.live.ResourceVersion ||
				!reflect.DeepEqual(snapshot.Document(), want) || !snapshot.MatchesJournalBytes(body) || server.live.Annotations[Annotation] != string(body) {
				t.Fatalf("revision %d did not preserve the journal or identity: %v", want.Revision, err)
			}
		}
		store := open()
		bound, err := store.Bind(ctx, anchor, initial)
		check(bound, err, initial)
		if _, err := store.Bind(ctx, anchor, initial); !errors.Is(err, ErrOwnership) || server.updates != 1 {
			t.Fatalf("rebinding an initialized Namespace returned %v with %d updates", err, server.updates)
		}
		applying := bound.Document()
		applying.Stage, applying.Revision = Applying, applying.Revision+1
		switched := applying
		switched.TargetPackage = other.Digest()
		client.ClearActions()
		if _, err := store.Commit(ctx, bound, switched); !errors.Is(err, ErrInvalid) || len(client.Actions()) != 0 {
			t.Fatalf("commit accepted a different registered v2 package: %v", err)
		}
		snapshot, err := store.Commit(ctx, bound, applying)
		check(snapshot, err, applying)

		row := handoffRows(anchor.Namespace)[0]
		pending := snapshot.Document()
		pending.Revision++
		pending.Pending = &Pending{Action: Create, Key: row.Key, CreateNonce: strings.Repeat("d", 32)}
		server.failUpdate, server.commitOnFailure = true, true
		client.ClearActions()
		written, err := store.Commit(ctx, snapshot, pending)
		check(written, err, pending)
		if actions := client.Actions(); len(actions) != 2 || actions[0].GetVerb() != "update" || actions[1].GetVerb() != "get" {
			t.Fatal("lost response required one update and one readback")
		}
		server.failUpdate = false

		resumedStore := open()
		client.ClearActions()
		for range 2 {
			snapshot, err = resumedStore.Load(ctx, anchor)
			check(snapshot, err, pending)
		}
		if actions := client.Actions(); len(actions) != 2 || actions[0].GetVerb() != "get" || actions[1].GetVerb() != "get" {
			t.Fatal("cold and warm loads both require a fresh Namespace read")
		}
		settled := snapshot.Document()
		settled.Revision++
		settled.Pending = nil
		settled.Resources = append(settled.Resources, row)
		SortResources(settled.Resources)
		if _, err := resumedStore.Commit(ctx, written, settled); !errors.Is(err, ErrInvalid) {
			t.Fatalf("resumed Store accepted a snapshot sealed by another Store: %v", err)
		}
		result, err := resumedStore.Commit(ctx, snapshot, settled)
		check(result, err, settled)
		if server.creates != 0 || server.updates != 4 {
			t.Fatalf("fake Namespace created %d times and updated %d times", server.creates, server.updates)
		}
	})

	t.Run("default-stores-refuse-v2", func(t *testing.T) {
		baseline := baselinePlan(t, v1, 1)
		for _, pin := range []*installbaseline.Plan{nil, baseline} {
			server := &namespaceServer{live: testNamespace(selected, initial)}
			client := server.client()
			namespaces := client.CoreV1().Namespaces()
			d := cloneDocument(initial)
			var store *Store
			var err error
			if pin == nil {
				store, err = New(namespaces, plans...)
			} else {
				d.SecurityBaseline, err = PinnedSecurityBaseline(pin)
				if err != nil {
					t.Fatal(err)
				}
				store, err = NewWithBaseline(namespaces, pin, plans...)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.Bind(ctx, anchor, d); !errors.Is(err, ErrInvalid) || len(client.Actions()) != 0 {
				t.Fatalf("implicit v2 bind reached the Namespace or returned the wrong error: %v", err)
			}
			body, err := encodeJournal(d, pin, plans, selected)
			if err != nil {
				t.Fatal(err)
			}
			server.live.Annotations[Annotation] = string(body)
			if _, err := store.Load(ctx, anchor); !errors.Is(err, ErrOwnership) || server.updates != 0 || store.decoded.body != nil {
				t.Fatalf("implicit v2 load accepted, wrote or cached the journal: %v", err)
			}
		}
	})

	t.Run("mixed-plan-identity", func(t *testing.T) {
		server := &namespaceServer{live: testNamespace(selected, initial)}
		client := server.client()
		namespaces := client.CoreV1().Namespaces()
		for _, invalid := range []*installrender.Plan{{}, v1, &samePackage} {
			if _, err := newStore(namespaces, nil, invalid, plans...); !errors.Is(err, ErrInvalid) {
				t.Fatalf("accepted an untrusted, unclaimed or unregistered selection: %v", err)
			}
		}
		store, err := newStore(namespaces, nil, other, plans...)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Bind(ctx, anchor, initial); !errors.Is(err, ErrInvalid) || len(client.Actions()) != 0 {
			t.Fatalf("bind accepted a different registered v2 package: %v", err)
		}
		server.live.Annotations[Annotation] = string(historicalJournalEncoding(t, initial))
		if _, err := store.Load(ctx, anchor); !errors.Is(err, ErrOwnership) || server.updates != 0 {
			t.Fatalf("load accepted a different registered v2 package: %v", err)
		}
	})

	t.Run("memo-requires-exact-selection", func(t *testing.T) {
		body := historicalJournalEncoding(t, initial)
		store, err := newStore((&namespaceServer{}).client().CoreV1().Namespaces(), nil, selected, plans...)
		if err != nil {
			t.Fatal(err)
		}
		ownedSelection := store.handoffPlan
		if ownedSelection == selected || ownedSelection != store.plans[1] {
			t.Fatal("selection must point to its Store-owned registry entry")
		}
		for _, changed := range []*installrender.Plan{nil, store.plans[2], &samePackage} {
			store.handoffPlan = ownedSelection
			if _, err := store.decodeJournal(body, anchor); err != nil || store.decoded.body == nil {
				t.Fatalf("exact selection failed to fill the memo: %v", err)
			}
			store.handoffPlan = changed
			if _, err := store.decodeJournal(body, anchor); !errors.Is(err, ErrInvalid) || store.decoded.body != nil {
				t.Fatalf("changed selection reused or retained the memo: %v", err)
			}
		}
	})
}

func TestVersionedStoreOwnsRegisteredPlans(t *testing.T) {
	v1 := journalFixturePlan(t, 1, false, installrender.DefaultNamespace, installrender.Profile137, "")
	v2 := journalFixturePlan(t, 2, false, installrender.DefaultNamespace, installrender.Profile137, handoffVersion)
	for _, test := range []struct {
		name    string
		version string
		replace bool
	}{
		{"unchanged-v2", handoffVersion, false},
		{"registered-v1-replaced", Version, true},
		{"selected-v2-replaced", handoffVersion, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			current, selected := *v1, *v2
			plan := &current
			if test.version == handoffVersion {
				plan = &selected
			}
			initial := initialDocument(plan)
			initial.Version = test.version
			body := historicalJournalEncoding(t, initial)
			anchor := Anchor{initial.Namespace, initial.NamespaceUID, initial.InstallationID}
			server := &namespaceServer{live: testNamespace(plan, initial)}
			server.live.Annotations[Annotation] = string(body)
			client := server.client()
			open := func() *Store {
				t.Helper()
				store, err := newStore(client.CoreV1().Namespaces(), nil, &selected, &current, &selected)
				if err != nil {
					t.Fatal(err)
				}
				return store
			}
			load := func(store *Store) *Snapshot {
				t.Helper()
				snapshot, err := store.Load(t.Context(), anchor)
				if err != nil || !snapshot.MatchesJournalBytes(body) || !reflect.DeepEqual(snapshot.Document(), initial) {
					t.Fatalf("Load changed the owned journal contract: %v", err)
				}
				return snapshot
			}
			warm, cold := open(), open()
			load(warm)
			if test.replace {
				*plan = *journalFixturePlan(t, 3, false, plan.Namespace(), plan.Profile().ID, plan.JournalVersion())
			}
			client.ClearActions()
			snapshot := load(warm)
			load(cold)
			if actions := client.Actions(); len(actions) != 2 || actions[0].GetVerb() != "get" || actions[1].GetVerb() != "get" {
				t.Fatal("warm and cold loads must each issue one GET")
			}
			next := snapshot.Document()
			next.Stage, next.Revision = Applying, next.Revision+1
			committed, err := warm.Commit(t.Context(), snapshot, next)
			if err != nil || !committed.MatchesJournalBytes(historicalJournalEncoding(t, next)) {
				t.Fatalf("Commit changed the owned journal contract: %v", err)
			}
		})
	}
}
