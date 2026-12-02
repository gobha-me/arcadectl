// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package controller

import (
	"context"
	"errors"
	"slices"
	"testing"

	arcadev1alpha1 "github.com/gobha-me/arcadectl/api/v1alpha1"
	platformkube "github.com/gobha-me/arcadectl/internal/platform/kube"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// Reliability case #36: a compute update wins the race between the backup
// acquiring the retained-world Lease and writing its cold stop (#250).
func TestGameBackupReleasesLeaseWhenRunningSourceChangesBeforeStop(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		wantPhase  arcadev1alpha1.DataOperationPhase
		wantReason string
	}{
		{name: "failure", wantPhase: arcadev1alpha1.DataPhaseFailed, wantReason: arcadev1alpha1.ReasonIdentityMismatch},
		{name: "cancellation", wantPhase: arcadev1alpha1.DataPhaseCancelled, wantReason: arcadev1alpha1.ReasonOperationCancelled},
		{name: "foreground deletion"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			backupController, kubeClient, backupRequest := newBackupTestReconcilerWithInterceptor(t,
				arcadev1alpha1.DesiredStateRunning, arcadev1alpha1.RestartLeaveStopped, interceptor.Funcs{
					Create: func(ctx context.Context, underlying client.WithWatch, object client.Object, opts ...client.CreateOption) error {
						switch object.(type) {
						case *batchv1.Job, *corev1.Pod:
							t.Fatalf("pre-stop backup attempted to create a worker: %T %s", object, client.ObjectKeyFromObject(object))
						}
						return createWithDeploymentMetadata(ctx, underlying, object, opts...)
					},
					Patch: applyPatchAsUpdate,
				})
			backup := getBackup(t, kubeClient, backupRequest.NamespacedName)
			serverKey := types.NamespacedName{Namespace: backup.Namespace, Name: backup.Spec.Source.Name}
			serverRequest := ctrl.Request{NamespacedName: serverKey}
			serverController := &GameServerReconciler{
				Client: kubeClient, APIReader: kubeClient, Scheme: backupController.Scheme, Catalog: backupController.Catalog,
			}
			if _, err := serverController.Reconcile(ctx, serverRequest); err != nil {
				t.Fatalf("start source runtime: %v", err)
			}
			assertObjectExists(t, kubeClient, serverKey, &appsv1.Deployment{})

			claims := &corev1.PersistentVolumeClaimList{}
			if err := kubeClient.List(ctx, claims, client.InNamespace(backup.Namespace)); err != nil || len(claims.Items) != 1 {
				t.Fatalf("source claims before compute update = %d, error = %v", len(claims.Items), err)
			}
			claim := &claims.Items[0]
			pinned := backup.DeepCopy()
			pinned.Name = "backup-pinned"
			pinned.UID = "backup-pinned-uid"
			pinned.ResourceVersion = ""
			pinned.Spec.SourceData = exactReattach(claim)
			if err := kubeClient.Create(ctx, pinned); err != nil {
				t.Fatalf("create backup pinned to exact retained data: %v", err)
			}
			backupRequest.NamespacedName = client.ObjectKeyFromObject(pinned)
			backup, server, lease := pauseRunningBackupBeforeStop(t, backupController, kubeClient, backupRequest)
			wantClaim := pinned.Spec.SourceData.Claims[0]
			paths := backup.Status.Source.Paths
			if len(paths) != 1 || paths[0].Name != wantClaim.Path || paths[0].ClaimRef != wantClaim.ClaimRef {
				t.Fatalf("backup source paths = %#v, want the exact retained claim %#v", paths, wantClaim)
			}

			advanceBackupSourceCompute(t, kubeClient, server)
			if _, err := serverController.Reconcile(ctx, serverRequest); err != nil {
				t.Fatalf("reconcile newer intent while Lease exists: %v", err)
			}
			assertNoRuntime(t, kubeClient, serverKey)
			assertCondition(t, kubeClient, serverKey, arcadev1alpha1.ConditionReady, metav1.ConditionFalse, arcadev1alpha1.ReasonDataOperationActive)

			switch tc.wantPhase {
			case arcadev1alpha1.DataPhaseCancelled:
				backup.Spec.CancelRequested = true
				backup.Generation++
				if err := kubeClient.Update(ctx, backup); err != nil {
					t.Fatalf("request cancellation: %v", err)
				}
			case "":
				if err := kubeClient.Delete(ctx, backup, client.PropagationPolicy(metav1.DeletePropagationForeground)); err != nil {
					t.Fatalf("request foreground deletion: %v", err)
				}
			}
			if tc.wantPhase != "" {
				reconcileUntilPhase(t, backupController, kubeClient, backupRequest, tc.wantPhase)
				completed := getBackup(t, kubeClient, backupRequest.NamespacedName)
				condition := meta.FindStatusCondition(completed.Status.Conditions, arcadev1alpha1.ConditionOperationComplete)
				if completed.Status.ObservedGeneration != completed.Generation || completed.Status.CompletedAt == nil ||
					condition == nil || condition.ObservedGeneration != completed.Generation || condition.Status != metav1.ConditionFalse || condition.Reason != tc.wantReason {
					t.Fatalf("backup did not settle generation %d with reason %s: %#v", completed.Generation, tc.wantReason, completed.Status)
				}
				if completed.Status.Artifact != nil || completed.Status.Fence != nil || completed.Status.Attempts != 0 || completed.Status.Runtime != nil {
					t.Fatalf("backup reported work it never performed: %#v", completed.Status)
				}
			}
			if _, err := backupController.Reconcile(ctx, backupRequest); err != nil {
				t.Fatalf("release the operation Lease and finish reconciliation: %v", err)
			}
			if tc.wantPhase == "" {
				assertNotFound(t, kubeClient, backupRequest.NamespacedName, &arcadev1alpha1.GameBackup{})
			}
			assertNotFound(t, kubeClient, client.ObjectKeyFromObject(lease), &coordinationv1.Lease{})

			if _, err := serverController.Reconcile(ctx, serverRequest); err != nil {
				t.Fatalf("reconcile newer runtime after Lease release: %v", err)
			}
			deployment := &appsv1.Deployment{}
			assertObjectExists(t, kubeClient, serverKey, deployment)
			assertControlledBy(t, deployment, server.UID)
			podSpec := deployment.Spec.Template.Spec
			if len(podSpec.Containers) != 1 {
				t.Fatalf("recreated runtime has %d game containers, want 1", len(podSpec.Containers))
			}
			if got := podSpec.Containers[0].Resources.Requests[corev1.ResourceCPU]; got.Cmp(server.Spec.Compute.CPURequest) != 0 {
				t.Fatalf("recreated runtime CPU request = %s, want %s", got.String(), server.Spec.Compute.CPURequest.String())
			}
			if !slices.ContainsFunc(podSpec.Volumes, func(volume corev1.Volume) bool {
				return volume.PersistentVolumeClaim != nil && volume.PersistentVolumeClaim.ClaimName == claim.Name
			}) {
				t.Fatalf("recreated runtime does not reference retained claim %s", claim.Name)
			}
			live := &arcadev1alpha1.GameServer{}
			assertObjectExists(t, kubeClient, serverKey, live)
			if live.UID != server.UID || live.Generation != server.Generation || live.Status.ObservedGeneration != server.Generation ||
				!apiequality.Semantic.DeepEqual(live.Spec, server.Spec) {
				t.Fatalf("runtime did not reconcile the newer spec: generation = %d, spec = %#v, status = %#v", live.Generation, live.Spec, live.Status)
			}
			retained := &corev1.PersistentVolumeClaim{}
			assertObjectExists(t, kubeClient, client.ObjectKeyFromObject(claim), retained)
			if !apiequality.Semantic.DeepEqual(exactReattach(retained), pinned.Spec.SourceData) ||
				retained.Spec.VolumeName != claim.Spec.VolumeName || retained.Status.Phase != corev1.ClaimBound {
				t.Fatalf("runtime changed the exact retained claim: UID = %s, volume = %s, phase = %s", retained.UID, retained.Spec.VolumeName, retained.Status.Phase)
			}
			assertListLength(t, kubeClient, &corev1.PersistentVolumeClaimList{}, 1)
		})
	}
}

func TestGameBackupInterruptedSourceSnapshotRequiresExactLease(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		foreign   bool
		wantPhase arcadev1alpha1.DataOperationPhase
	}{
		{name: "owned Lease", wantPhase: arcadev1alpha1.DataPhaseFailed},
		{name: "matching label on foreign Lease", foreign: true, wantPhase: arcadev1alpha1.DataPhaseBlocked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			snapshotRejected := false
			reconciler, kubeClient, request := newBackupTestReconcilerWithInterceptor(t,
				arcadev1alpha1.DesiredStateRunning, arcadev1alpha1.RestartLeaveStopped, interceptor.Funcs{
					Create: func(ctx context.Context, c client.WithWatch, object client.Object, opts ...client.CreateOption) error {
						switch object.(type) {
						case *batchv1.Job, *corev1.Pod:
							t.Fatalf("interrupted backup attempted to create a worker: %T %s", object, client.ObjectKeyFromObject(object))
						}
						return c.Create(ctx, object, opts...)
					},
					SubResourceUpdate: func(ctx context.Context, c client.Client, subresource string, object client.Object, opts ...client.SubResourceUpdateOption) error {
						if backup, ok := object.(*arcadev1alpha1.GameBackup); ok && subresource == "status" && backup.Status.Source != nil {
							snapshotRejected = true
							return errors.New("source snapshot write interrupted")
						}
						return c.SubResource(subresource).Update(ctx, object, opts...)
					},
				})
			reconcileUntilPhase(t, reconciler, kubeClient, request, arcadev1alpha1.DataPhasePending)
			if _, err := reconciler.Reconcile(ctx, request); err == nil || !snapshotRejected {
				t.Fatalf("expected interrupted source snapshot write after Lease acquisition, got %v", err)
			}
			backup := getBackup(t, kubeClient, request.NamespacedName)
			if backup.Status.Phase != arcadev1alpha1.DataPhasePending || backup.Status.Source != nil {
				t.Fatalf("interrupted write persisted backup progress: %#v", backup.Status)
			}
			lease := backupLease(t, kubeClient, backup.Namespace, backup.UID)
			if tc.foreign {
				// The backup UID label alone cannot establish Lease ownership.
				lease.Spec.HolderIdentity = stringPointer("other-operation")
				if err := kubeClient.Update(ctx, lease); err != nil {
					t.Fatalf("change Lease holder: %v", err)
				}
			}

			serverKey := types.NamespacedName{Namespace: backup.Namespace, Name: backup.Spec.Source.Name}
			server := &arcadev1alpha1.GameServer{}
			assertObjectExists(t, kubeClient, serverKey, server)
			if server.Generation != backup.Spec.Source.Generation || server.Spec.DesiredState != arcadev1alpha1.DesiredStateRunning {
				t.Fatalf("interrupted snapshot changed runtime intent: generation = %d, state = %s", server.Generation, server.Spec.DesiredState)
			}
			advanceBackupSourceCompute(t, kubeClient, server)
			reconcileUntilPhase(t, reconciler, kubeClient, request, tc.wantPhase)
			backup = getBackup(t, kubeClient, request.NamespacedName)
			if backup.Status.ObservedGeneration != backup.Generation || backup.Status.Source != nil || backup.Status.Fence != nil ||
				backup.Status.Artifact != nil || backup.Status.Attempts != 0 || backup.Status.Runtime != nil {
				t.Fatalf("backup reported work after the interrupted snapshot: %#v", backup.Status)
			}
			if _, err := reconciler.Reconcile(ctx, request); err != nil {
				t.Fatalf("reconcile interrupted backup again: %v", err)
			}
			if tc.foreign {
				current := &coordinationv1.Lease{}
				assertObjectExists(t, kubeClient, client.ObjectKeyFromObject(lease), current)
				if current.ResourceVersion != lease.ResourceVersion || !apiequality.Semantic.DeepEqual(current.Spec, lease.Spec) ||
					backup.Status.CompletedAt != nil {
					t.Fatalf("foreign Lease was changed or used as evidence of completion: Lease = %#v, status = %#v", current, backup.Status)
				}
			} else {
				complete := meta.FindStatusCondition(backup.Status.Conditions, arcadev1alpha1.ConditionOperationComplete)
				if backup.Status.CompletedAt == nil || complete == nil || complete.Reason != arcadev1alpha1.ReasonIdentityMismatch {
					t.Fatalf("interrupted backup did not report the changed source: %#v", backup.Status)
				}
				assertNotFound(t, kubeClient, client.ObjectKeyFromObject(lease), &coordinationv1.Lease{})
			}
			live := &arcadev1alpha1.GameServer{}
			assertObjectExists(t, kubeClient, serverKey, live)
			if live.Generation != server.Generation || !apiequality.Semantic.DeepEqual(live.Spec, server.Spec) {
				t.Fatalf("backup changed the newer runtime intent: generation = %d, spec = %#v", live.Generation, live.Spec)
			}
		})
	}
}

func TestGameBackupSupersededSourcePreservesReplacementLease(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var replacement *coordinationv1.Lease
	reconciler, kubeClient, request := newBackupTestReconcilerWithInterceptor(t,
		arcadev1alpha1.DesiredStateRunning, arcadev1alpha1.RestartLeaveStopped, interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, object client.Object, opts ...client.CreateOption) error {
				if lease, ok := object.(*coordinationv1.Lease); ok {
					lease.UID = "original-operation-lease"
				}
				return c.Create(ctx, object, opts...)
			},
			Delete: func(ctx context.Context, c client.WithWatch, object client.Object, opts ...client.DeleteOption) error {
				lease, ok := object.(*coordinationv1.Lease)
				if !ok {
					return c.Delete(ctx, object, opts...)
				}
				if replacement != nil {
					t.Fatal("backup tried to delete the replacement Lease")
				}
				options := (&client.DeleteOptions{}).ApplyOptions(opts)
				if p := options.Preconditions; p == nil || p.UID == nil || *p.UID != lease.UID ||
					p.ResourceVersion == nil || *p.ResourceVersion != lease.ResourceVersion {
					t.Fatalf("Lease deletion must guard the inspected UID and resource version: %#v", options.Preconditions)
				}
				// An API-side replacement occurs between the controller's read and delete.
				replacement = lease.DeepCopy()
				replacement.UID = "replacement-operation-lease"
				replacement.ResourceVersion = ""
				replacement.Spec.HolderIdentity = stringPointer("other-operation")
				replacement.Labels[platformkube.LabelBackupUID] = "other-operation"
				if err := c.Delete(ctx, lease); err != nil {
					t.Fatalf("remove original Lease in race: %v", err)
				}
				if err := c.Create(ctx, replacement); err != nil {
					t.Fatalf("create replacement Lease in race: %v", err)
				}
				return apierrors.NewConflict(schema.GroupResource{Group: coordinationv1.GroupName, Resource: "leases"}, lease.Name, errors.New("Lease UID changed"))
			},
		})
	_, server, lease := pauseRunningBackupBeforeStop(t, reconciler, kubeClient, request)
	advanceBackupSourceCompute(t, kubeClient, server)
	reconcileUntilPhase(t, reconciler, kubeClient, request, arcadev1alpha1.DataPhaseFailed)
	if _, err := reconciler.Reconcile(ctx, request); err == nil || replacement == nil {
		t.Fatalf("cleanup should surface the Lease replacement conflict, got %v", err)
	}
	if _, err := reconciler.Reconcile(ctx, request); err != nil {
		t.Fatalf("retry cleanup after the Lease changed owners: %v", err)
	}
	assertBackupPhase(t, kubeClient, request.NamespacedName, arcadev1alpha1.DataPhaseFailed)
	live := &coordinationv1.Lease{}
	assertObjectExists(t, kubeClient, client.ObjectKeyFromObject(lease), live)
	if live.UID != replacement.UID || live.ResourceVersion != replacement.ResourceVersion ||
		!apiequality.Semantic.DeepEqual(live.Spec, replacement.Spec) {
		t.Fatalf("cleanup changed the replacement Lease: %#v", live)
	}
}

func advanceBackupSourceCompute(t *testing.T, kubeClient client.Client, server *arcadev1alpha1.GameServer) {
	t.Helper()
	// The fake client does not advance generation on spec updates.
	server.Generation++
	server.Spec.Compute.CPURequest = resource.MustParse("750m")
	if err := kubeClient.Update(context.Background(), server); err != nil {
		t.Fatalf("update running source compute request: %v", err)
	}
}

func TestGameBackupKeepsLeaseWhenPreStopEvidenceIsUncertain(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name             string
		generationChange int64
		replaceSource    bool
		workerPod        bool
		wantPhase        arcadev1alpha1.DataOperationPhase
	}{
		{name: "skipped generation", generationChange: 2, wantPhase: arcadev1alpha1.DataPhaseBlocked},
		{name: "different source UID at the next generation", generationChange: 1, replaceSource: true, wantPhase: arcadev1alpha1.DataPhaseBlocked},
		{name: "worker pod without Job", generationChange: 1, workerPod: true, wantPhase: arcadev1alpha1.DataPhasePreparing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			reconciler, kubeClient, request := newBackupTestReconciler(t, arcadev1alpha1.DesiredStateRunning, arcadev1alpha1.RestartLeaveStopped)
			backup, server, lease := pauseRunningBackupBeforeStop(t, reconciler, kubeClient, request)
			server.Generation += tc.generationChange
			server.Spec.Compute.CPURequest = resource.MustParse("750m")
			if tc.replaceSource {
				if err := kubeClient.Delete(ctx, server); err != nil {
					t.Fatalf("remove original source: %v", err)
				}
				server.UID = "replacement-source-uid"
				server.ResourceVersion = ""
				if err := kubeClient.Create(ctx, server); err != nil {
					t.Fatalf("create replacement source: %v", err)
				}
			} else if err := kubeClient.Update(ctx, server); err != nil {
				t.Fatalf("advance running source generation: %v", err)
			}
			if tc.workerPod {
				jobName := platformkube.BackupResourceName(backup.UID)
				pod := backupWorkerPod("lingering-worker", "pod-uid", backup.Namespace, backup.UID, jobName, "prior-job-uid")
				if err := kubeClient.Create(ctx, pod); err != nil {
					t.Fatalf("seed lingering worker pod: %v", err)
				}
			}
			for attempt := 0; attempt < 3; attempt++ {
				if _, err := reconciler.Reconcile(ctx, request); err != nil {
					t.Fatalf("reconcile uncertain backup attempt %d: %v", attempt, err)
				}
			}
			backup = getBackup(t, kubeClient, request.NamespacedName)
			if backup.Status.Phase != tc.wantPhase || backup.Status.CompletedAt != nil || backup.Status.Fence != nil || backup.Status.Artifact != nil {
				t.Fatalf("uncertain backup must remain %s without a fence or artifact: %#v", tc.wantPhase, backup.Status)
			}
			kept := &coordinationv1.Lease{}
			assertObjectExists(t, kubeClient, client.ObjectKeyFromObject(lease), kept)
			if !apiequality.Semantic.DeepEqual(kept.Spec, lease.Spec) || !apiequality.Semantic.DeepEqual(kept.Annotations, lease.Annotations) {
				t.Fatalf("uncertain backup changed retained-world authority: %#v", kept)
			}
			live := &arcadev1alpha1.GameServer{}
			assertObjectExists(t, kubeClient, client.ObjectKeyFromObject(server), live)
			if live.UID != server.UID || live.Generation != server.Generation || !apiequality.Semantic.DeepEqual(live.Spec, server.Spec) {
				t.Fatalf("uncertain backup changed runtime intent: generation = %d, spec = %#v", live.Generation, live.Spec)
			}
		})
	}
}

func TestGameBackupRetriesUnavailableSourceBeforeReleasingLease(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	sourceUnavailable := false
	reconciler, kubeClient, request := newBackupTestReconcilerWithInterceptor(t,
		arcadev1alpha1.DesiredStateRunning, arcadev1alpha1.RestartRestorePreviousState, interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, object client.Object, opts ...client.GetOption) error {
				if _, isServer := object.(*arcadev1alpha1.GameServer); isServer && sourceUnavailable {
					return apierrors.NewServiceUnavailable("temporary source lookup failure")
				}
				return c.Get(ctx, key, object, opts...)
			},
		})
	backup, server, lease := pauseRunningBackupBeforeStop(t, reconciler, kubeClient, request)
	advanceBackupSourceCompute(t, kubeClient, server)

	sourceUnavailable = true
	if _, err := reconciler.Reconcile(ctx, request); err == nil {
		t.Fatal("temporary source lookup failure should return a retryable reconciliation error")
	}
	current := getBackup(t, kubeClient, request.NamespacedName)
	if !apiequality.Semantic.DeepEqual(current.Status, backup.Status) {
		t.Fatalf("temporary source lookup failure changed the backup status: %#v", current.Status)
	}
	kept := &coordinationv1.Lease{}
	assertObjectExists(t, kubeClient, client.ObjectKeyFromObject(lease), kept)
	if kept.ResourceVersion != lease.ResourceVersion {
		t.Fatalf("temporary source lookup failure changed the Lease: resource version = %s, want %s", kept.ResourceVersion, lease.ResourceVersion)
	}

	sourceUnavailable = false
	reconcileUntilPhase(t, reconciler, kubeClient, request, arcadev1alpha1.DataPhaseFailed)
	if _, err := reconciler.Reconcile(ctx, request); err != nil {
		t.Fatalf("release Lease after source lookup recovers: %v", err)
	}
	assertNotFound(t, kubeClient, client.ObjectKeyFromObject(lease), &coordinationv1.Lease{})
	assertNotFound(t, kubeClient, types.NamespacedName{Namespace: backup.Namespace, Name: platformkube.BackupResourceName(backup.UID)}, &batchv1.Job{})
	current = getBackup(t, kubeClient, request.NamespacedName)
	if backupConditionReason(current, arcadev1alpha1.ConditionOperationComplete) != arcadev1alpha1.ReasonIdentityMismatch || current.Status.Artifact != nil {
		t.Fatalf("expected a source identity failure without an artifact after recovery: %#v", current.Status)
	}
}

func TestGameBackupRecoversWhenComputeUpdateConflictsWithColdStop(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var newer *arcadev1alpha1.GameServer
	reconciler, kubeClient, request := newBackupTestReconcilerWithInterceptor(t,
		arcadev1alpha1.DesiredStateRunning, arcadev1alpha1.RestartLeaveStopped, interceptor.Funcs{
			Update: func(ctx context.Context, c client.WithWatch, object client.Object, opts ...client.UpdateOption) error {
				stop, isServer := object.(*arcadev1alpha1.GameServer)
				if !isServer || stop.Spec.DesiredState != arcadev1alpha1.DesiredStateStopped {
					return c.Update(ctx, object, opts...)
				}
				if newer != nil {
					t.Fatal("backup tried to stop the superseding generation")
				}
				newer = &arcadev1alpha1.GameServer{}
				assertObjectExists(t, c, client.ObjectKeyFromObject(stop), newer)
				advanceBackupSourceCompute(t, c, newer)
				// The administrator's Update committed after the controller's read.
				err := c.Update(ctx, stop, opts...)
				if !apierrors.IsConflict(err) {
					t.Fatalf("stale cold-stop update error = %v, want a resource version conflict", err)
				}
				return err
			},
		})
	backup, _, lease := pauseRunningBackupBeforeStop(t, reconciler, kubeClient, request)
	if _, err := reconciler.Reconcile(ctx, request); err == nil || newer == nil {
		t.Fatalf("expected cold-stop reconciliation to surface the write conflict, got %v", err)
	}
	assertBackupPhase(t, kubeClient, request.NamespacedName, arcadev1alpha1.DataPhasePreparing)
	assertObjectExists(t, kubeClient, client.ObjectKeyFromObject(lease), &coordinationv1.Lease{})

	reconcileUntilPhase(t, reconciler, kubeClient, request, arcadev1alpha1.DataPhaseFailed)
	if _, err := reconciler.Reconcile(ctx, request); err != nil {
		t.Fatalf("release Lease after the cold stop loses the write race: %v", err)
	}
	assertNotFound(t, kubeClient, client.ObjectKeyFromObject(lease), &coordinationv1.Lease{})
	assertNotFound(t, kubeClient, types.NamespacedName{Namespace: backup.Namespace, Name: platformkube.BackupResourceName(backup.UID)}, &batchv1.Job{})
	live := &arcadev1alpha1.GameServer{}
	assertObjectExists(t, kubeClient, client.ObjectKeyFromObject(newer), live)
	if live.UID != newer.UID || live.Generation != newer.Generation || !apiequality.Semantic.DeepEqual(live.Spec, newer.Spec) {
		t.Fatalf("backup overwrote the winning source update: UID = %s, generation = %d, spec = %#v", live.UID, live.Generation, live.Spec)
	}
	completed := getBackup(t, kubeClient, request.NamespacedName)
	if completed.Status.ObservedGeneration != completed.Generation || completed.Status.Fence != nil || completed.Status.Artifact != nil {
		t.Fatalf("backup did not settle cleanly after the write conflict: %#v", completed.Status)
	}
}

func pauseRunningBackupBeforeStop(t *testing.T, reconciler *GameBackupReconciler, kubeClient client.Client, request ctrl.Request) (*arcadev1alpha1.GameBackup, *arcadev1alpha1.GameServer, *coordinationv1.Lease) {
	t.Helper()
	reconcileUntilPhase(t, reconciler, kubeClient, request, arcadev1alpha1.DataPhasePreparing)
	backup := getBackup(t, kubeClient, request.NamespacedName)
	if backup.Status.Source == nil || backup.Status.Fence != nil || backup.Status.Attempts != 0 {
		t.Fatalf("expected source snapshot before cold stop and worker creation: %#v", backup.Status)
	}
	server := &arcadev1alpha1.GameServer{}
	assertObjectExists(t, kubeClient, types.NamespacedName{Namespace: backup.Namespace, Name: backup.Spec.Source.Name}, server)
	if string(server.UID) != backup.Spec.Source.UID || server.Generation != backup.Spec.Source.Generation || server.Spec.DesiredState != arcadev1alpha1.DesiredStateRunning {
		t.Fatalf("source was already changed at pre-stop checkpoint: UID = %s, generation = %d, desired state = %s", server.UID, server.Generation, server.Spec.DesiredState)
	}
	lease := backupLease(t, kubeClient, backup.Namespace, backup.UID)
	operation := arcadev1alpha1.ExactLocalReference{Name: backup.Name, UID: string(backup.UID)}
	if !platformkube.BackupOperationLeaseMatches(lease, operation, server.Name) {
		t.Fatalf("backup did not acquire its own retained-world Lease: %#v", lease)
	}
	assertNotFound(t, kubeClient, types.NamespacedName{Namespace: backup.Namespace, Name: platformkube.BackupResourceName(backup.UID)}, &batchv1.Job{})
	return backup, server, lease
}
