// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package games_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	arcadev1alpha1 "github.com/gobha-me/arcadectl/api/v1alpha1"
	"github.com/gobha-me/arcadectl/internal/catalog"
	"github.com/gobha-me/arcadectl/internal/games/factorio"
	"github.com/gobha-me/arcadectl/internal/games/sevendaystodie"
	"github.com/gobha-me/arcadectl/internal/games/synthetic"
	"github.com/gobha-me/arcadectl/internal/platform/game"
	platformkube "github.com/gobha-me/arcadectl/internal/platform/kube"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

func TestIncompatibleAdaptersFailBeforePlanningOrRendering(t *testing.T) {
	t.Parallel()
	for _, original := range []game.Definition{factorio.Definition(), synthetic.Definition(), sevendaystodie.Definition()} {
		for _, version := range []game.ContractVersion{{}, {Major: 2}, {Major: 1, Minor: 1}} {
			definition := original.Clone()
			definition.Contract.Version = version
			called := false
			definition.RenderSettings = func(json.RawMessage) (map[string][]byte, error) {
				called = true
				return nil, nil
			}
			if installed, err := catalog.New(definition); err == nil || installed != nil || !strings.Contains(err.Error(), "unsupported adapter contract version") {
				t.Fatalf("catalog accepted incompatible contract %+v for %s", version, definition.ID)
			}
			server := &arcadev1alpha1.GameServer{
				ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: "games", UID: "exact-server-uid"},
				Spec: arcadev1alpha1.GameServerSpec{
					Game: definition.ID, ImageDigest: "sha256:" + strings.Repeat("a", 64),
					DesiredState: arcadev1alpha1.DesiredStateRunning,
					Compute: arcadev1alpha1.ComputeSpec{
						CPURequest: resource.MustParse("100m"), CPULimit: resource.MustParse("1"),
						MemoryRequest: resource.MustParse("128Mi"), MemoryLimit: resource.MustParse("1Gi"),
					},
					Storage:  arcadev1alpha1.StorageSpec{Size: resource.MustParse("1Gi")},
					Settings: runtime.RawExtension{Raw: json.RawMessage(`{"name":"test","visibility":"private"}`)},
				},
			}
			plan, err := platformkube.Build(server, definition)
			if err == nil || !strings.Contains(err.Error(), "unsupported adapter contract version") || !reflect.DeepEqual(plan, platformkube.Plan{}) {
				t.Fatalf("planner returned resources for incompatible adapter: plan=%+v err=%v", plan, err)
			}
			if called {
				t.Fatal("incompatible renderer executed before rejection")
			}
		}
	}
}
