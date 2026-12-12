// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package controller

import (
	"context"
	"testing"

	arcade "github.com/gobha-me/arcadectl/api/v1alpha1"
	platformkube "github.com/gobha-me/arcadectl/internal/platform/kube"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestArcadeOperationStopWithTerminatingWorld(t *testing.T) {
	for _, scenario := range []string{"protected claim", "claim disappears during drain", "claim starts terminating after journal", "competing stop", "replacement server", "start requires live claim", "unobserved claim"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			action := arcade.OperationServerStop
			if scenario == "start requires live claim" {
				action = arcade.OperationServerStart
			}
			r, receipt, server := newOperationTest(t, action)
			game := &GameServerReconciler{Client: r.Client, APIReader: r.APIReader, Scheme: r.Scheme, Catalog: r.Catalog}
			definition, err := r.Catalog.Get(server.Spec.Game)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := platformkube.Build(server, definition)
			if err != nil {
				t.Fatal(err)
			}
			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: server.Name + "-old", Namespace: server.Namespace}, Spec: *plan.Workload.Spec.Template.Spec.DeepCopy()}
			for _, object := range []client.Object{plan.Workload, plan.PlayerService, plan.Configuration, pod} {
				if err := r.Create(ctx, object); err != nil {
					t.Fatal(err)
				}
			}
			claim := &corev1.PersistentVolumeClaim{}
			claimKey := client.ObjectKeyFromObject(plan.DataClaims[0].Desired)
			if err := r.Get(ctx, claimKey, claim); err != nil {
				t.Fatal(err)
			}
			claim.Finalizers = []string{"kubernetes.io/pvc-protection"}
			if err := r.Update(ctx, claim); err != nil {
				t.Fatal(err)
			}
			terminateClaim := func() {
				t.Helper()
				if err := r.Delete(ctx, claim); err != nil {
					t.Fatal(err)
				}
				if err := r.Get(ctx, claimKey, claim); err != nil || claim.DeletionTimestamp.IsZero() {
					t.Fatalf("expected a terminating PVC, got %v", err)
				}
			}
			if scenario != "claim starts terminating after journal" {
				terminateClaim()
			}
			if scenario == "unobserved claim" {
				server = operationTestGetServer(t, r, server)
				server.Status.ObservedData = nil
				if err := r.Status().Update(ctx, server); err != nil {
					t.Fatal(err)
				}
			}
			if action == arcade.OperationServerStart || scenario == "unobserved claim" {
				for i := 0; i < 5 && !operationTerminal(receipt.Status.Phase); i++ {
					receipt = operationTestStep(t, r, receipt)
				}
				if receipt.Status.Phase != arcade.OperationPhaseFailed || receipt.Status.Failure.Code != "invalid_reference" {
					t.Fatalf("expected claim rejection, got %#v", receipt.Status)
				}
				return
			}
			receipt = operationTestPlanned(t, r, receipt)
			receipt = operationTestStep(t, r, receipt) // Acquire the lease and journal intent.
			if scenario == "claim starts terminating after journal" {
				terminateClaim()
			}
			if scenario == "competing stop" {
				other := &arcade.ArcadeOperation{ObjectMeta: metav1.ObjectMeta{Name: "competing-stop", Namespace: receipt.Namespace}, Spec: *receipt.Spec.DeepCopy()}
				if err := r.Create(ctx, other); err != nil {
					t.Fatal(err)
				}
				other = operationTestPlanned(t, r, other)
				other = operationTestStep(t, r, other)
				if other.Status.Phase != arcade.OperationPhaseFailed || other.Status.Failure.Code != "operation_conflict" {
					t.Fatalf("competing stop acquired the world: %#v", other.Status)
				}
			}
			if scenario == "replacement server" {
				current := operationTestGetServer(t, r, server)
				if err := r.Delete(ctx, current); err != nil {
					t.Fatal(err)
				}
				replacement := &arcade.GameServer{ObjectMeta: metav1.ObjectMeta{Name: server.Name, Namespace: server.Namespace, UID: "replacement"}, Spec: *server.Spec.DeepCopy()}
				replacement.Spec.Storage.Reattach = receipt.Status.Plan.Data.DeepCopy()
				if err := r.Create(ctx, replacement); err != nil {
					t.Fatal(err)
				}
				replacementPlan, err := platformkube.Build(replacement, definition)
				if err != nil {
					t.Fatal(err)
				}
				for _, object := range []client.Object{replacementPlan.Workload, replacementPlan.PlayerService, replacementPlan.Configuration} {
					if err := r.Get(ctx, client.ObjectKeyFromObject(object), object); err != nil {
						t.Fatal(err)
					}
					owners := object.GetOwnerReferences()
					owners[0].UID = replacement.UID
					object.SetOwnerReferences(owners)
					if err := r.Update(ctx, object); err != nil {
						t.Fatal(err)
					}
				}
				req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(replacement)}
				_, _ = game.Reconcile(ctx, req)
				for _, object := range []client.Object{replacementPlan.Workload, replacementPlan.PlayerService} {
					assertObjectExists(t, r.Client, client.ObjectKeyFromObject(object), object)
				}
				receipt = operationTestStep(t, r, receipt)
				if receipt.Status.Phase != arcade.OperationPhaseFailed || receipt.Status.Failure.Code != "target_changed" ||
					operationTestGetServer(t, r, server).Spec.DesiredState != arcade.DesiredStateRunning {
					t.Fatalf("replacement inherited the stop: %#v", receipt.Status)
				}
				return
			}

			receipt = operationTestStep(t, r, receipt)
			if stopped := operationTestGetServer(t, r, server); stopped.Spec.DesiredState != arcade.DesiredStateStopped {
				t.Fatalf("stop intent was not applied: %#v", receipt.Status)
			}
			req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(server)}
			for i := 0; i < 2; i++ {
				if _, err := game.Reconcile(ctx, req); err != nil {
					t.Fatal(err)
				}
				receipt = operationTestStep(t, r, receipt)
				if operationTerminal(receipt.Status.Phase) {
					t.Fatalf("stop finished while the original pod still existed: %#v", receipt.Status)
				}
			}
			assertNoRuntime(t, r.Client, req.NamespacedName)
			if err := r.Delete(ctx, pod); err != nil {
				t.Fatal(err)
			}
			if scenario == "claim disappears during drain" {
				claim.Finalizers = nil
				if err := r.Update(ctx, claim); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := game.Reconcile(ctx, req); err == nil {
				t.Fatal("expected a separate native storage fault after drain")
			}
			receipt = operationTestStep(t, r, receipt)
			if receipt.Status.Phase != arcade.OperationPhaseFailed || receipt.Status.Failure.Code != "invalid_reference" ||
				receipt.Status.Child == nil || receipt.Status.Child.UID != string(server.UID) {
				t.Fatalf("expected an exact offline target with a storage fault: %#v", receipt.Status)
			}
			receipt = operationTestStep(t, r, receipt)
			if _, err := game.Reconcile(ctx, req); err == nil {
				t.Fatal("native storage fault cleared without recovery")
			}
			assertNoRuntime(t, r.Client, req.NamespacedName)
			current := &corev1.PersistentVolumeClaim{}
			err = r.Get(ctx, claimKey, current)
			if scenario == "claim disappears during drain" {
				if !apierrors.IsNotFound(err) {
					t.Fatalf("stop recreated the removed claim: %v", err)
				}
			} else if err != nil || current.UID != claim.UID || current.ResourceVersion != claim.ResourceVersion {
				t.Fatalf("stop mutated the terminating claim: %v", err)
			}
		})
	}
}
