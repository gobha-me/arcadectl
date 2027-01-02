// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package installstate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/gobha-me/arcadectl/internal/installbaseline"
	"github.com/gobha-me/arcadectl/internal/installrender"
	"github.com/gobha-me/arcadectl/internal/privatefs"
)

func TestBootstrapJournalVersionGuard(t *testing.T) {
	v1 := journalFixturePlan(t, 2, false, installrender.DefaultNamespace, installrender.Profile137, "")
	v2 := journalFixturePlan(t, 2, false, installrender.DefaultNamespace, installrender.Profile137, handoffVersion)
	for _, variant := range []struct {
		name     string
		baseline *installbaseline.Plan
	}{
		{"default", nil},
		{"baseline", baselinePlan(t, v1, 1)},
	} {
		t.Run(variant.name, func(t *testing.T) {
			ctx := context.Background()
			dir := filepath.Join(t.TempDir(), "state")
			storage, err := privatefs.Open(dir, true)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = storage.Close() })
			prepare := func(name string, plan *installrender.Plan) (*BootstrapReceipt, error) {
				if variant.baseline != nil {
					return PrepareBootstrapWithBaseline(storage, name, plan, variant.baseline)
				}
				return PrepareBootstrap(storage, name, plan)
			}
			load := func(name string, plan *installrender.Plan) (*BootstrapReceipt, error) {
				if variant.baseline != nil {
					return LoadBootstrapWithBaseline(storage, name, plan, variant.baseline)
				}
				return LoadBootstrap(storage, name, plan)
			}

			if receipt, err := prepare("rejected.json", v2); receipt != nil || !errors.Is(err, ErrInvalid) {
				t.Errorf("preparing a signed v2 plan returned receipt=%t, err=%v", receipt != nil, err)
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
				t.Errorf("refused prepare left %d private entries, err=%v", len(entries), err)
			}
			if loaded, err := load("missing.json", v2); loaded != nil || !errors.Is(err, ErrInvalid) {
				t.Errorf("loading a signed v2 plan with no receipt returned receipt=%t, err=%v", loaded != nil, err)
			}

			const v1Name, priorName = "v1.json", "prior.json"
			receipt, err := prepare(v1Name, v1)
			if err != nil {
				t.Fatal(err)
			}
			body, _, err := storage.Read(v1Name, MaxBytes)
			if err != nil {
				t.Fatal(err)
			}
			// Recreate the canonical receipt that the old path could issue for v2.
			priorBody := bytes.Replace(body, []byte(v1.Digest()), []byte(v2.Digest()), 1)
			identity, err := storage.CreateExclusive(priorName, priorBody)
			if err != nil {
				t.Fatal(err)
			}
			prior := *receipt
			prior.name, prior.plan, prior.identity = priorName, v2, identity
			prior.document.PackageSHA256 = v2.Digest()
			if loaded, err := load(priorName, v2); loaded != nil || !errors.Is(err, ErrInvalid) {
				t.Errorf("loading a signed v2 plan returned receipt=%t, err=%v", loaded != nil, err)
			}
			if anchor, err := prior.PinnedAnchor(ctx); anchor != (Anchor{}) || !errors.Is(err, ErrInvalid) {
				t.Errorf("reading the v2 anchor returned %v, err=%v", anchor, err)
			}

			server := &namespaceServer{}
			client := server.client()
			namespaces := client.CoreV1().Namespaces()
			if snapshot, err := prior.EnsureNamespace(ctx, namespaces); snapshot != nil || !errors.Is(err, ErrInvalid) {
				t.Errorf("ensuring a Namespace for v2 returned snapshot=%t, err=%v", snapshot != nil, err)
			}
			if after, observed, err := storage.Read(priorName, MaxBytes); err != nil || observed != identity || !bytes.Equal(after, priorBody) {
				t.Error("refused bootstrap changed the existing private receipt")
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 2 {
				t.Errorf("refused bootstrap changed the private directory, entries=%d, err=%v", len(entries), err)
			}
			if actions := client.Actions(); len(actions) != 0 {
				t.Fatalf("refused bootstrap made %d Namespace calls", len(actions))
			}

			snapshot, err := receipt.EnsureNamespace(ctx, namespaces)
			if err != nil || snapshot.Document().Version != Version || server.creates != 1 || server.updates != 1 {
				t.Fatalf("v1 bootstrap failed to create and bind the Namespace, err=%v", err)
			}
			loaded, err := load(v1Name, v1)
			if err != nil {
				t.Fatal(err)
			}
			resumed, err := loaded.EnsureNamespace(ctx, namespaces)
			if err != nil || resumed.Anchor() != snapshot.Anchor() || !resumed.SameJournalBytes(snapshot) || server.creates != 1 || server.updates != 1 {
				t.Fatalf("v1 bootstrap failed to resume its original Namespace, err=%v", err)
			}
		})
	}
}
