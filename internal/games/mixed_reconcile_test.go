// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package games_test

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	arcadev1alpha1 "github.com/gobha-me/arcadectl/api/v1alpha1"
	"github.com/gobha-me/arcadectl/internal/catalog"
	"github.com/gobha-me/arcadectl/internal/controller"
	"github.com/gobha-me/arcadectl/internal/platform/game"
	"github.com/gobha-me/arcadectl/internal/platform/kube"
	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

type mixedFixture struct {
	server  *arcadev1alpha1.GameServer
	plan    kube.Plan
	objects []client.Object
}

func mixedWorld(t *testing.T, f neutralFixture, namespace string) mixedFixture {
	t.Helper()
	server := neutralityServer(f)
	server.Namespace = namespace
	server.UID = types.UID("owner-" + namespace)
	// Display-name canaries must never be reflected into lifecycle status.
	var settings map[string]any
	if err := json.Unmarshal(server.Spec.Settings.Raw, &settings); err != nil {
		t.Fatal(err)
	}
	settings["name"] = "fixture-canary-" + namespace
	raw, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	server.Spec.Settings.Raw = raw
	plan, err := kube.Build(server, f.definition)
	if err != nil {
		t.Fatal(err)
	}
	plan.Workload.UID = types.UID("deployment-" + namespace)
	plan.PlayerService.UID = types.UID("service-" + namespace)
	plan.Configuration.UID = types.UID("configuration-" + namespace)
	claim := plan.DataClaims[0].Desired
	claim.UID = types.UID("claim-" + namespace)
	claim.Spec.VolumeName = "pv-" + namespace
	claim.Status.Phase = corev1.ClaimBound
	claim.Status.Capacity = corev1.ResourceList{corev1.ResourceStorage: server.Spec.Storage.Size.DeepCopy()}
	server.Spec.DesiredState = arcadev1alpha1.DesiredStateStopped
	return mixedFixture{server: server, plan: plan, objects: []client.Object{server, claim, plan.Workload, plan.PlayerService, plan.Configuration}}
}

// The real reconciler is the unit under test. Only the Kubernetes API store is
// in memory; no controller method, planner, catalog or adapter is replaced.
// Stop/refusal paths need no server-side-apply emulation or interceptor.
func mixedReconciler(t *testing.T, objects ...client.Object) (*controller.GameServerReconciler, client.Client) {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, register := range []func(*runtime.Scheme) error{corev1.AddToScheme, appsv1.AddToScheme, coordinationv1.AddToScheme, arcadev1alpha1.AddToScheme} {
		if err := register(scheme); err != nil {
			t.Fatal(err)
		}
	}
	definitions := []game.Definition{}
	for _, f := range neutralityFixtures() {
		definitions = append(definitions, f.definition)
	}
	adapters, err := catalog.New(definitions...)
	if err != nil {
		t.Fatal(err)
	}
	store := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&arcadev1alpha1.GameServer{}, &corev1.PersistentVolumeClaim{}, &appsv1.Deployment{}, &corev1.Service{}).WithObjects(objects...).Build()
	reconciler := &controller.GameServerReconciler{Client: store, APIReader: store, Scheme: scheme, Catalog: adapters, Now: func() metav1.Time { return metav1.NewTime(time.Unix(1700000000, 0)) }}
	return reconciler, store
}

func objectSnapshots(t *testing.T, store client.Client, objects []client.Object) []client.Object {
	t.Helper()
	result := []client.Object{}
	for _, object := range objects {
		snapshot := object.DeepCopyObject().(client.Object)
		if err := store.Get(context.Background(), client.ObjectKeyFromObject(object), snapshot); err != nil {
			t.Fatal(err)
		}
		result = append(result, snapshot)
	}
	return result
}
func assertSnapshotsUnchanged(t *testing.T, store client.Client, snapshots []client.Object) {
	t.Helper()
	after := objectSnapshots(t, store, snapshots)
	if !reflect.DeepEqual(after, snapshots) {
		t.Fatal("reconciliation changed foreign namespace or refused sibling resources")
	}
}
func assertNoRuntime(t *testing.T, store client.Client, server *arcadev1alpha1.GameServer) {
	t.Helper()
	for _, object := range []client.Object{&appsv1.Deployment{}, &corev1.Service{}} {
		if err := store.Get(context.Background(), client.ObjectKeyFromObject(server), object); !apierrors.IsNotFound(err) {
			t.Fatal("unexpected runtime resource after stop/refusal")
		}
	}
	if err := store.Get(context.Background(), types.NamespacedName{Namespace: server.Namespace, Name: server.Name + "-configuration"}, &corev1.ConfigMap{}); !apierrors.IsNotFound(err) {
		t.Fatal("unexpected configuration after stop/refusal")
	}
}
func readMixedServer(t *testing.T, store client.Client, server *arcadev1alpha1.GameServer) *arcadev1alpha1.GameServer {
	t.Helper()
	result := &arcadev1alpha1.GameServer{}
	if err := store.Get(context.Background(), client.ObjectKeyFromObject(server), result); err != nil {
		t.Fatal(err)
	}
	contents, err := json.Marshal(result.Status)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(contents, []byte("fixture-canary")) {
		t.Fatal("settings reflected into status")
	}
	return result
}

func TestRealReconcilerStopsMixedGamesWithoutCrossNamespaceMutation(t *testing.T) {
	t.Parallel()
	fixtures := neutralityFixtures()
	first := mixedWorld(t, fixtures[0], "first-game")
	second := mixedWorld(t, fixtures[2], "second-game")
	if first.plan.DataIdentity == second.plan.DataIdentity {
		t.Fatal("distinct server UIDs share world identity")
	}
	objects := append(append([]client.Object(nil), first.objects...), second.objects...)
	reconciler, store := mixedReconciler(t, objects...)
	untouchedSecond := objectSnapshots(t, store, second.objects)
	for _, world := range []mixedFixture{first, second} {
		claimBefore := objectSnapshots(t, store, []client.Object{world.plan.DataClaims[0].Desired})
		for round := 0; round < 3; round++ {
			if _, err := reconciler.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(world.server)}); err != nil {
				t.Fatal(err)
			}
		}
		stopped := readMixedServer(t, store, world.server)
		if stopped.Status.Phase != arcadev1alpha1.PhaseStopped {
			t.Fatalf("%s did not reach stopped", world.server.Spec.Game)
		}
		assertNoRuntime(t, store, world.server)
		assertSnapshotsUnchanged(t, store, claimBefore)
		if world.server.Namespace == first.server.Namespace {
			assertSnapshotsUnchanged(t, store, untouchedSecond)
		}
	}
	// Same local server names and different adapters must still retain both PVCs.
	claims := &corev1.PersistentVolumeClaimList{}
	if err := store.List(context.Background(), claims); err != nil {
		t.Fatal(err)
	}
	if len(claims.Items) != 2 {
		t.Fatal("mixed stop lost retained data")
	}
	for _, claim := range claims.Items {
		if len(claim.OwnerReferences) != 0 {
			t.Fatal("mixed stop introduced cascading data ownership")
		}
	}
}

func TestRealReconcilerRefusesForeignRuntimeBeforeAnySiblingMutation(t *testing.T) {
	t.Parallel()
	fixtures := neutralityFixtures()
	for _, f := range []neutralFixture{fixtures[0], fixtures[2]} {
		t.Run(f.definition.ID, func(t *testing.T) {
			target := mixedWorld(t, f, "target-game")
			other := mixedWorld(t, fixtures[2], "other-game")
			target.plan.PlayerService.OwnerReferences = nil
			objects := append(append([]client.Object(nil), target.objects...), other.objects...)
			reconciler, store := mixedReconciler(t, objects...)
			protected := objectSnapshots(t, store, append(append([]client.Object(nil), target.objects[1:]...), other.objects...))
			if _, err := reconciler.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(target.server)}); err == nil {
				t.Fatal("foreign Service was not refused")
			}
			assertSnapshotsUnchanged(t, store, protected)
			failed := readMixedServer(t, store, target.server)
			found := false
			for _, condition := range failed.Status.Conditions {
				if condition.Reason == arcadev1alpha1.ReasonResourceCollision {
					found = true
				}
			}
			if failed.Status.Phase != arcadev1alpha1.PhaseFailed || !found {
				t.Fatal("foreign runtime refusal lost finite collision status")
			}
		})
	}
}

func TestRealReconcilerRejectsMixedGameAndCrossNamespaceReattachment(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"other-namespace", "foreign-game", "wrong-uid", "explicit-namespace"} {
		t.Run(scenario, func(t *testing.T) {
			fixtures := neutralityFixtures()
			source := mixedWorld(t, fixtures[0], "source-game")
			target := mixedWorld(t, fixtures[2], "target-game")
			sourceClaim := source.plan.DataClaims[0].Desired
			reference := arcadev1alpha1.ExactLocalReference{Name: sourceClaim.Name, UID: string(sourceClaim.UID)}
			objects := []client.Object{source.server, sourceClaim, target.server}
			wantReason := arcadev1alpha1.ReasonRetainedDataMissing
			if scenario == "foreign-game" || scenario == "wrong-uid" {
				local := sourceClaim.DeepCopy()
				local.Namespace = target.server.Namespace
				local.UID = "local-foreign-uid"
				local.Labels[kube.LabelDataPath] = fixtures[2].definition.PersistentPaths[0].Name
				reference.UID = string(local.UID)
				if scenario == "wrong-uid" {
					local.Labels[kube.LabelGame] = target.server.Spec.Game
					reference.UID = "different-uid"
				}
				objects = append(objects, local)
				wantReason = arcadev1alpha1.ReasonRetainedDataConflict
			}
			if scenario == "explicit-namespace" {
				reference.Namespace = ptr.To(source.server.Namespace)
				wantReason = arcadev1alpha1.ReasonInvalidSpec
			}
			target.server.Spec.Storage.Reattach = &arcadev1alpha1.RetainedDataReference{Identity: source.plan.DataIdentity, Claims: []arcadev1alpha1.RetainedDataClaimReference{{Path: fixtures[2].definition.PersistentPaths[0].Name, ClaimRef: reference}}}
			reconciler, store := mixedReconciler(t, objects...)
			protected := objectSnapshots(t, store, []client.Object{source.server, sourceClaim})
			claimsBefore := &corev1.PersistentVolumeClaimList{}
			if err := store.List(context.Background(), claimsBefore); err != nil {
				t.Fatal(err)
			}
			_, reconcileErr := reconciler.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(target.server)})
			if scenario == "explicit-namespace" && reconcileErr != nil {
				t.Fatal("invalid spec unexpectedly requested an error retry")
			}
			if scenario != "explicit-namespace" && reconcileErr == nil {
				t.Fatal("foreign retained data was not refused")
			}
			assertSnapshotsUnchanged(t, store, protected)
			assertNoRuntime(t, store, target.server)
			claimsAfter := &corev1.PersistentVolumeClaimList{}
			if err := store.List(context.Background(), claimsAfter); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(claimsBefore, claimsAfter) {
				t.Fatal("refused reattachment mutated claims")
			}
			failed := readMixedServer(t, store, target.server)
			found := false
			for _, condition := range failed.Status.Conditions {
				if condition.Reason == wantReason {
					found = true
				}
			}
			if failed.Status.Phase != arcadev1alpha1.PhaseFailed || !found {
				t.Fatalf("refusal reason missing for %s", scenario)
			}
		})
	}
}
