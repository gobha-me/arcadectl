//go:build kindinstall

// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package installengine

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/gobha-me/arcadectl/internal/installpackage"
	"github.com/gobha-me/arcadectl/internal/installrender"
	"github.com/gobha-me/arcadectl/internal/installstate"
	"k8s.io/apimachinery/pkg/util/wait"
)

// Actual full production driver, not the earlier component helpers. Each run
// owns an empty disposable cluster; no live world, credential publication or
// user namespace is involved. This is still NOT signed-binary lifecycle CI.
func TestKindAdmissionEffectiveFullMatrix(t *testing.T) {
	proveKindAdmissionMatrix(t, fixtureRecipeV2)
}

// Standalone baseline + v3 production wire/matrix certification. The fixture
// package is signed and policies are genuinely typechecked, but this test does
// NOT claim baseline ownership enrollment or the still-unfinished runtime guard.
func TestKindAdmissionEffectiveV3WithBaseline(t *testing.T) {
	proveKindAdmissionMatrix(t, fixtureRecipeV3)
}

// The actual native producer and its hermetic controls share this formatter.
// Every value comes from the same trace; no provider body or error is formatted.
func kindAdmissionMatrixFailureSummary(trace *admissionTrace) string {
	stage, index := trace.snapshot()
	phase, slot := trace.phaseSnapshot()
	return fmt.Sprintf("diagnostic stage=%s index=%d phase=%s slot=%d typed-metadata=%q phase-floor=%q phase-floor-pod=%q", stage, index, phase, slot, trace.typedMetadataSnapshot(), trace.phaseFloorSnapshot(), trace.phaseFloorPodSnapshot())
}

func proveKindAdmissionMatrix(t *testing.T, recipe string) {
	t.Helper()
	if recipe != fixtureRecipeV2 && recipe != fixtureRecipeV3 {
		t.Fatal("unknown fixed native matrix recipe")
	}
	testKindAdmissionMatrixFailureSummary(t)
	for _, profile := range []struct{ id, node string }{{installrender.Profile135, targetKind135}, {installrender.Profile137, targetKind137}} {
		t.Run(profile.id, func(t *testing.T) {
			for _, mode := range []string{"cold", "warm"} {
				t.Run(mode, func(t *testing.T) {
					warm := mode == "warm"
					ctx, config, apiImage, controllerImage := targetKindFixtureImagesV2(t, profile.node, warm)
					if !warm {
						controllerImage = "registry.example/controller@sha256:" + string(bytes.Repeat([]byte("a"), 64))
					}
					plan := fixturePlanImages(t, "isolated-install", profile.id, installpackage.Images{Controller: controllerImage, API: apiImage})
					access, engine, store, snapshot, _ := targetKindInstallation(t, ctx, config, plan, warm)
					var security *kindFixtureBaseline
					if recipe == fixtureRecipeV3 {
						security = installKindFixtureBaseline(t, ctx, access, plan.Namespace(), profile.id)
					}
					p, err := NewClusterPrerequisites(engine, access)
					if err != nil {
						t.Fatal("original prerequisites unavailable")
					}
					request := LifecycleCheck{Checkpoint: AdmissionEffective, Snapshot: snapshot, Mode: installstate.Install, Target: plan, Options: LifecycleOptions{Now: time.Now().UTC()}}
					if warm {
						controllers, err := NewClusterControllers(p)
						ready := request
						ready.Checkpoint = ControllersAvailable
						if err != nil || wait.PollUntilContextTimeout(ctx, time.Second, 3*time.Minute, true, func(ctx context.Context) (bool, error) {
							return controllers.Verify(ctx, ready) == nil, nil
						}) != nil {
							t.Fatal("original warm controllers did not converge")
						}
					}
					// Production must settle original serving before its initial
					// WAL, just like the executable. Do not hide that prerequisite
					// behind a harness-only readiness wait.
					admission, err := NewClusterAdmission(engine, access)
					if err != nil {
						t.Fatal("original admission unavailable")
					}
					t.Log("running all 55 production cases, persistent setups, original-only cleanup and retirement")
					trace := &admissionTrace{}
					var diagnostic *d1HostedWarm
					if recipe == fixtureRecipeV2 && profile.id == installrender.Profile137 && warm {
						diagnostic = d1ObserveWarm(access, trace, plan.Namespace())
					}
					traced := context.WithValue(ctx, admissionTraceKey{}, trace)
					var matrixErr error
					if recipe == fixtureRecipeV3 {
						driver := newKindV3AdmissionDriver(t, traced, admission, request)
						matrixErr = driver.complete(traced)
					} else {
						matrixErr = admission.VerifyEffective(traced, request)
					}
					if matrixErr != nil {
						if diagnostic != nil {
							t.Log(diagnostic.projection())
						}
						t.Fatalf("full matrix driver refused: %s", kindAdmissionMatrixFailureSummary(trace))
					}
					retirement, err := engine.readFixtureRetirement(snapshot.Anchor())
					if err != nil || retirement.record.State != fixtureRetired {
						t.Fatal("full matrix driver did not retire its original run")
					}
					archive, err := engine.decodeFixtureLedger(retirement.archive)
					if err != nil || archive.Recipe != recipe || archive.Behavior == nil || archive.Behavior.Version != fixtureBehaviorRecipeVersion(archive) || !validFixtureBehaviorDocument(archive) || archive.DestroySeed == nil || archive.RetainedMarker == nil {
						t.Fatal("full matrix driver omitted matrix or setup completion")
					}
					for _, entry := range archive.Entries {
						if entry.State != fixtureAbsent || !nativeFixtureUID(string(entry.OriginalUID)) {
							t.Fatal("full matrix driver left an original fixture unresolved")
						}
					}
					fresh, err := store.Load(ctx, snapshot.Anchor())
					if err != nil || !bytes.Equal(fresh.Bytes(), snapshot.Bytes()) || fresh.ResourceVersion() != snapshot.ResourceVersion() || engine.fixtureFence(snapshot) != nil {
						t.Fatal("full admission changed original journal or left unresolved originals")
					}
					if security != nil && security.current(ctx, access) != nil {
						t.Fatal("standalone security baseline changed or became unhealthy")
					}
				})
			}
		})
	}
}
