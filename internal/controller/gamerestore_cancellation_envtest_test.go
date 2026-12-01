//go:build envtest

// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package controller

import (
	"context"
	"slices"
	"testing"

	arcadev1alpha1 "github.com/gobha-me/arcadectl/api/v1alpha1"
	"github.com/gobha-me/arcadectl/internal/games/factorio"
	platformkube "github.com/gobha-me/arcadectl/internal/platform/kube"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func testNativeRestoreInitialStatus(t *testing.T, ctx context.Context, api client.Client) {
	t.Helper()
	for _, tc := range []struct {
		name              string
		cancelAtCreation  bool
		patchBeforeStatus bool
		patchDuringStatus bool
	}{
		{name: "ordinary-initialization"},
		{name: "cancel-requested-at-creation", cancelAtCreation: true},
		{name: "cancel-requested-after-finalizer", patchBeforeStatus: true},
		{name: "cancellation-conflicts-with-first-status", patchDuringStatus: true},
	} {
		t.Run("native-restore-initial-status/"+tc.name, func(t *testing.T) {
			server, claim, deployment := seedNativeRunningRestoreTarget(t, ctx, api, "restore-"+tc.name)
			restore := operationTestRestore("restore", "backup-uid")
			restore.Namespace = server.Namespace
			restore.Spec.Target.Name = server.Name
			restore.Spec.Target.UID = string(server.UID)
			restore.Spec.Target.Generation = server.Generation
			restore.Spec.TargetData = server.Status.ActiveData.DeepCopy()
			restore.Spec.CancelRequested = tc.cancelAtCreation
			if err := api.Create(ctx, restore); err != nil {
				t.Fatalf("create GameRestore: %v", err)
			}
			request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(restore)}
			getRestore := func() *arcadev1alpha1.GameRestore {
				t.Helper()
				got := &arcadev1alpha1.GameRestore{}
				if err := api.Get(ctx, request.NamespacedName, got); err != nil {
					t.Fatalf("read GameRestore: %v", err)
				}
				return got
			}
			generation := restore.Generation
			requestCancellation := func() {
				t.Helper()
				before := getRestore()
				if before.Spec.CancelRequested || before.Status.Phase != "" || before.Status.ObservedGeneration != 0 {
					t.Fatalf("cancellation patch must precede the first status write, got cancelRequested=%v, status=%+v", before.Spec.CancelRequested, before.Status)
				}
				updated := before.DeepCopy()
				updated.Spec.CancelRequested = true
				if err := api.Patch(ctx, updated, client.MergeFrom(before)); err != nil {
					t.Fatalf("patch cancellation through the GameRestore API: %v", err)
				}
				if !updated.Spec.CancelRequested || updated.Generation != before.Generation+1 || updated.Status.Phase != "" {
					t.Fatalf("patch result cancelRequested=%v, generation=%d (previously %d), phase=%q", updated.Spec.CancelRequested, updated.Generation, before.Generation, updated.Status.Phase)
				}
				generation = updated.Generation
			}

			probe := &nativeRestoreInitialStatusClient{Client: api, t: t}
			reconciler := &GameRestoreReconciler{Client: probe, APIReader: api, Scheme: api.Scheme()}
			reconcile := func() {
				t.Helper()
				if _, err := reconciler.Reconcile(ctx, request); err != nil {
					t.Fatalf("reconcile GameRestore: %v", err)
				}
			}
			reconcile()
			if got := getRestore(); !slices.Contains(got.Finalizers, platformkube.RestoreFinalizer) || got.Status.Phase != "" || got.Status.ObservedGeneration != 0 {
				t.Fatalf("expected finalizer before the first status write, got finalizers=%v, status=%+v", got.Finalizers, got.Status)
			}
			if tc.patchBeforeStatus {
				requestCancellation()
			}
			if tc.patchDuringStatus {
				probe.race = requestCancellation
				if _, err := reconciler.Reconcile(ctx, request); err == nil || !probe.conflicted {
					t.Fatalf("expected a native conflict on the stale first status write, got conflict=%v, reconcile error=%v", probe.conflicted, err)
				}
				if got := getRestore(); got.Status.Phase != "" || got.Status.ObservedGeneration != 0 {
					t.Fatalf("stale status write changed the restore: %+v", got.Status)
				}
			}

			assertPhase := func(phase arcadev1alpha1.DataOperationPhase, conditionType string, conditionStatus metav1.ConditionStatus, reason string) *arcadev1alpha1.GameRestore {
				t.Helper()
				got := getRestore()
				if got.Generation != generation || got.Status.ObservedGeneration != generation || got.Status.Phase != phase {
					t.Fatalf("got phase %q at generation %d (observed %d), want %q at generation %d", got.Status.Phase, got.Generation, got.Status.ObservedGeneration, phase, generation)
				}
				condition := meta.FindStatusCondition(got.Status.Conditions, conditionType)
				if condition == nil || condition.Status != conditionStatus || condition.Reason != reason || condition.ObservedGeneration != generation {
					t.Fatalf("phase %q has wrong condition %q at generation %d: %+v", phase, conditionType, generation, condition)
				}
				return got
			}
			reconcile()
			if tc.cancelAtCreation || tc.patchBeforeStatus || tc.patchDuringStatus {
				cancelling := assertPhase(arcadev1alpha1.DataPhaseCancelling, arcadev1alpha1.ConditionOperationComplete, metav1.ConditionFalse, arcadev1alpha1.ReasonOperationCancelled)
				if cancelling.Status.CompletedAt != nil {
					t.Fatal("Cancelling already recorded completion")
				}
				reconcile()
				cancelled := assertPhase(arcadev1alpha1.DataPhaseCancelled, arcadev1alpha1.ConditionOperationComplete, metav1.ConditionFalse, arcadev1alpha1.ReasonOperationCancelled)
				status := cancelled.Status
				if !cancelled.Spec.CancelRequested || status.CompletedAt == nil || status.Source != nil || status.Fence != nil || status.Runtime != nil || status.ActivationStartedAt != nil || len(status.CandidateData) != 0 {
					t.Fatalf("unexpected early cancellation status: %+v", status)
				}
				reconcile()
				if got := getRestore(); got.ResourceVersion != cancelled.ResourceVersion {
					t.Fatalf("terminal reconcile modified the cancelled restore: %+v", got.Status)
				}
			} else {
				assertPhase(arcadev1alpha1.DataPhasePending, arcadev1alpha1.ConditionOperationAccepted, metav1.ConditionTrue, arcadev1alpha1.ReasonOperationAccepted)
			}

			// An unchanged resource version pins the original runtime intent and data selection.
			for _, before := range []client.Object{server, claim, deployment} {
				after := before.DeepCopyObject().(client.Object)
				if err := api.Get(ctx, client.ObjectKeyFromObject(before), after); err != nil {
					t.Fatalf("read original %T: %v", before, err)
				}
				if after.GetUID() != before.GetUID() || after.GetResourceVersion() != before.GetResourceVersion() {
					t.Errorf("reconcile changed original %T %s", before, before.GetName())
				}
			}
		})
	}
}

func seedNativeRunningRestoreTarget(t *testing.T, ctx context.Context, api client.Client, namespace string) (*arcadev1alpha1.GameServer, *corev1.PersistentVolumeClaim, *appsv1.Deployment) {
	t.Helper()
	if err := api.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}}); err != nil {
		t.Fatalf("create restore test namespace: %v", err)
	}
	server := controllerTestServer(arcadev1alpha1.DesiredStateRunning)
	server.Namespace, server.UID, server.Generation = namespace, "", 0
	if err := api.Create(ctx, server); err != nil {
		t.Fatalf("create restore target: %v", err)
	}
	plan, err := platformkube.Build(server, factorio.Definition())
	if err != nil {
		t.Fatalf("plan running restore target: %v", err)
	}
	claim := plan.DataClaims[0].Desired
	claim.Spec.VolumeName = "previous-volume"
	if err := api.Create(ctx, claim); err != nil {
		t.Fatalf("create original claim: %v", err)
	}
	claim.Status.Phase = corev1.ClaimBound
	if err := api.Status().Update(ctx, claim); err != nil {
		t.Fatalf("mark original claim bound: %v", err)
	}
	if err := api.Create(ctx, plan.Workload); err != nil {
		t.Fatalf("create original Deployment: %v", err)
	}
	server.Status.ActiveData = exactReattach(claim)
	server.Status.ObservedData = server.Status.ActiveData.DeepCopy()
	server.Status.Phase = arcadev1alpha1.PhaseReady
	server.Status.ObservedGeneration = server.Generation
	if err := api.Status().Update(ctx, server); err != nil {
		t.Fatalf("record the original ready world: %v", err)
	}
	return server, claim, plan.Workload
}

type nativeRestoreInitialStatusClient struct {
	client.Client
	t          *testing.T
	race       func()
	conflicted bool
}

func (c *nativeRestoreInitialStatusClient) Create(ctx context.Context, object client.Object, opts ...client.CreateOption) error {
	// Catch workers, candidate claims and leases even if they are removed before settlement.
	c.t.Errorf("initial restore reconcile attempted to create %T %s", object, object.GetName())
	return c.Client.Create(ctx, object, opts...)
}

func (c *nativeRestoreInitialStatusClient) Status() client.SubResourceWriter {
	return &nativeRestoreInitialStatusWriter{SubResourceWriter: c.Client.Status(), probe: c}
}

type nativeRestoreInitialStatusWriter struct {
	client.SubResourceWriter
	probe *nativeRestoreInitialStatusClient
}

func (w *nativeRestoreInitialStatusWriter) Update(ctx context.Context, object client.Object, opts ...client.SubResourceUpdateOption) error {
	if w.probe.race != nil {
		patch := w.probe.race
		w.probe.race = nil
		patch()
		err := w.SubResourceWriter.Update(ctx, object, opts...)
		w.probe.conflicted = apierrors.IsConflict(err)
		return err
	}
	return w.SubResourceWriter.Update(ctx, object, opts...)
}
