// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package controller

import (
	"context"
	"fmt"
	"testing"
	"time"

	arcadev1alpha1 "github.com/gobha-me/arcadectl/api/v1alpha1"
	"github.com/gobha-me/arcadectl/internal/catalog"
	platformdata "github.com/gobha-me/arcadectl/internal/platform/data"
	platformkube "github.com/gobha-me/arcadectl/internal/platform/kube"
	batchv1 "k8s.io/api/batch/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

type restoreProvisioningFixture struct {
	r            *GameRestoreReconciler
	client       client.WithWatch
	restore      *arcadev1alpha1.GameRestore
	previous     *corev1.PersistentVolumeClaim
	candidate    *corev1.PersistentVolumeClaim
	now          time.Time
	createClaim  func(context.Context, client.WithWatch, *corev1.PersistentVolumeClaim, ...client.CreateOption) error
	claimCreates int
	claimWrites  int
}

func newRestoreProvisioningFixture(t *testing.T, restart bool, age time.Duration, candidatePresent, bound bool) *restoreProvisioningFixture {
	t.Helper()
	scheme := restoreTestScheme(t)
	for _, add := range []func(*runtime.Scheme) error{batchv1.AddToScheme, coordinationv1.AddToScheme, storagev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	f := &restoreProvisioningFixture{now: time.Unix(1_700_000_100, 0).UTC()}
	server := controllerTestServer(arcadev1alpha1.DesiredStateStopped)
	server.Generation = 2
	previous := plannedBoundClaim(t, server, "previous-uid")
	selected := exactReattach(previous)
	server.Status.ObservedGeneration = server.Generation
	server.Status.Phase = arcadev1alpha1.PhaseStopped
	server.Status.ObservedData = selected.DeepCopy()
	gameCatalog, err := catalog.Builtins()
	if err != nil {
		t.Fatal(err)
	}
	definition, err := gameCatalog.Get(server.Spec.Game)
	if err != nil {
		t.Fatal(err)
	}
	settingsDigest, err := definition.SettingsDigest(server.Spec.Settings.Raw)
	if err != nil {
		t.Fatal(err)
	}
	path := definition.PersistentPaths[0]
	fence := metav1.NewTime(f.now.Add(-age))
	target := arcadev1alpha1.ExactGameServerReference{
		ExactLocalReference: arcadev1alpha1.ExactLocalReference{Name: server.Name, UID: string(server.UID)},
		Generation:          1, DesiredState: arcadev1alpha1.DesiredStateRunning,
	}
	f.restore = &arcadev1alpha1.GameRestore{
		ObjectMeta: metav1.ObjectMeta{Name: "restore", Namespace: server.Namespace, UID: "restore-uid", Generation: 1, Finalizers: []string{platformkube.RestoreFinalizer}},
		Spec:       arcadev1alpha1.GameRestoreSpec{Target: target, DataOperationRequest: arcadev1alpha1.DataOperationRequest{RestartPolicy: arcadev1alpha1.RestartLeaveStopped}},
	}
	if restart {
		f.restore.Spec.RestartPolicy = arcadev1alpha1.RestartRestorePreviousState
	}
	f.restore.Spec.BackupRef = arcadev1alpha1.ExactLocalReference{Name: "backup", UID: "backup-uid"}
	f.restore.Spec.RepositorySecretRef = arcadev1alpha1.ExactSecretReference{ExactLocalReference: arcadev1alpha1.ExactLocalReference{Name: "repository", UID: "repository-uid"}, ResourceVersion: "42"}
	f.restore.Status.Phase = arcadev1alpha1.DataPhasePreparing
	f.restore.Status.ObservedGeneration = f.restore.Generation
	f.restore.Status.PreflightVerifiedAt = &fence
	f.restore.Status.Fence = &arcadev1alpha1.ColdDataFence{
		GameServer:    arcadev1alpha1.ExactGameServerReference{ExactLocalReference: target.ExactLocalReference, Generation: server.Generation, DesiredState: arcadev1alpha1.DesiredStateStopped},
		EstablishedAt: fence,
	}
	f.restore.Status.PreviousDataIdentity = selected.Identity
	f.restore.Status.PreviousData = []arcadev1alpha1.DataPathIdentity{{Name: path.Name, MountPath: path.MountPath, ClaimRef: selected.Claims[0].ClaimRef}}
	f.restore.Status.Source = &arcadev1alpha1.DataSourceSnapshot{
		GameServer: target, Game: server.Spec.Game, ImageDigest: server.Spec.ImageDigest, SettingsDigest: settingsDigest,
		Paths: f.restore.Status.PreviousData,
	}
	artifactID, err := platformdata.ArtifactID(types.UID(f.restore.Spec.BackupRef.UID))
	if err != nil {
		t.Fatal(err)
	}
	f.restore.Status.Artifact = backupTestArtifact(&arcadev1alpha1.GameBackup{
		ObjectMeta: metav1.ObjectMeta{Name: f.restore.Spec.BackupRef.Name, UID: types.UID(f.restore.Spec.BackupRef.UID)},
		Spec:       arcadev1alpha1.GameBackupSpec{DataOperationRequest: f.restore.Spec.DataOperationRequest},
	}, artifactID)
	f.previous = previous
	candidateIdentity, err := platformdata.RestoreDataIdentity(f.restore.UID)
	if err != nil {
		t.Fatal(err)
	}
	candidateName, err := platformdata.RestoreCandidateID(f.restore.UID, path.Name)
	if err != nil {
		t.Fatal(err)
	}
	candidate := previous.DeepCopy()
	candidate.Name = candidateName
	candidate.UID = "candidate-uid"
	candidate.Spec.VolumeName = ""
	candidate.Status = corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimPending}
	candidate.Labels[platformkube.LabelDataIdentity] = candidateIdentity
	candidate.Labels[platformkube.LabelRestoreUID] = string(f.restore.UID)
	if bound {
		candidate.Spec.VolumeName = "candidate-pv"
		candidate.Status.Phase = corev1.ClaimBound
	}
	f.candidate = candidate
	objects := []client.Object{server, previous, f.restore}
	if candidatePresent {
		objects = append(objects, candidate)
	}
	f.client = fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&arcadev1alpha1.GameRestore{}, &arcadev1alpha1.GameServer{}, &corev1.PersistentVolumeClaim{}).
		WithObjects(objects...).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if claim, ok := obj.(*corev1.PersistentVolumeClaim); ok {
				f.claimCreates++
				if f.createClaim != nil {
					if key := client.ObjectKeyFromObject(claim); key != client.ObjectKeyFromObject(f.candidate) {
						t.Fatalf("unexpected candidate create key %s, want %s", key, client.ObjectKeyFromObject(f.candidate))
					}
					return f.createClaim(ctx, c, claim, opts...)
				}
			}
			return c.Create(ctx, obj, opts...)
		},
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if _, claim := obj.(*corev1.PersistentVolumeClaim); claim {
				f.claimWrites++
				return fmt.Errorf("test forbids any retained claim deletion")
			}
			return c.Delete(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if _, claim := obj.(*corev1.PersistentVolumeClaim); claim {
				f.claimWrites++
			}
			if server, ok := obj.(*arcadev1alpha1.GameServer); ok {
				old := &arcadev1alpha1.GameServer{}
				if err := c.Get(ctx, client.ObjectKeyFromObject(server), old); err != nil {
					return err
				}
				if old.Spec.DesiredState != server.Spec.DesiredState {
					server.Generation = old.Generation + 1 // fake client lacks API-server generation increments.
				}
			}
			return c.Update(ctx, obj, opts...)
		},
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			if _, claim := obj.(*corev1.PersistentVolumeClaim); claim {
				f.claimWrites++
			}
			return c.Patch(ctx, obj, patch, opts...)
		},
	}).Build()
	f.r = &GameRestoreReconciler{Client: f.client, APIReader: f.client, Scheme: scheme, Catalog: gameCatalog, WorkerImage: testWorkerImage,
		Now: func() metav1.Time { return metav1.NewTime(f.now) }}
	return f
}

func (f *restoreProvisioningFixture) reconcile(t *testing.T) *arcadev1alpha1.GameRestore {
	t.Helper()
	if _, err := f.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(f.restore)}); err != nil {
		t.Fatal(err)
	}
	got := &arcadev1alpha1.GameRestore{}
	if err := f.client.Get(context.Background(), client.ObjectKeyFromObject(f.restore), got); err != nil {
		t.Fatal(err)
	}
	return got
}

func (f *restoreProvisioningFixture) assertRetained(t *testing.T, candidatePresent bool) {
	t.Helper()
	for _, want := range []*corev1.PersistentVolumeClaim{f.previous, f.candidate} {
		got := &corev1.PersistentVolumeClaim{}
		err := f.client.Get(context.Background(), client.ObjectKeyFromObject(want), got)
		if want == f.candidate && !candidatePresent {
			if !apierrors.IsNotFound(err) {
				t.Fatalf("expired provisioning created new storage: %v", err)
			}
			continue
		}
		if err != nil || got.UID != want.UID || len(got.OwnerReferences) != 0 || got.Spec.VolumeName != want.Spec.VolumeName || got.Status.Phase != want.Status.Phase {
			t.Fatalf("retained exact claim %s changed: %#v, %v", want.Name, got, err)
		}
	}
	if f.claimWrites != 0 {
		t.Fatalf("restore attempted %d writes or deletes against retained claims", f.claimWrites)
	}
}

func (f *restoreProvisioningFixture) persistCandidate(t *testing.T, ctx context.Context, c client.Client, requested *corev1.PersistentVolumeClaim, opts ...client.CreateOption) *corev1.PersistentVolumeClaim {
	t.Helper()
	// Emulate API-server UID assignment and storage binding without updating the
	// create request object, as happens when the response never arrives.
	claim := requested.DeepCopy()
	claim.UID = f.candidate.UID
	if err := c.Create(ctx, claim, opts...); err != nil {
		t.Fatalf("persist candidate: %v", err)
	}
	if volume := f.candidate.Spec.VolumeName; volume != "" {
		claim.Spec.VolumeName = volume
		if err := c.Update(ctx, claim); err != nil {
			t.Fatalf("bind persisted candidate: %v", err)
		}
	}
	claim.Status = *f.candidate.Status.DeepCopy()
	if err := c.Status().Update(ctx, claim); err != nil {
		t.Fatalf("set candidate phase: %v", err)
	}
	return claim
}

func (f *restoreProvisioningFixture) assertProvisioning(t *testing.T, got *arcadev1alpha1.GameRestore, phase arcadev1alpha1.DataOperationPhase, creates int) {
	t.Helper()
	if restoreFailureRecorded(got) || got.Status.Phase != phase || got.Status.ActivationStartedAt != nil {
		t.Fatalf("restore did not remain in %s without failure or activation: %#v", phase, got.Status)
	}
	wantFence := f.restore.Status.Fence
	if fence := got.Status.Fence; fence == nil || fence.GameServer != wantFence.GameServer || !fence.EstablishedAt.Equal(&wantFence.EstablishedAt) {
		t.Fatalf("cold fence changed: got %#v, want %#v", fence, wantFence)
	}
	if f.claimCreates != creates {
		t.Fatalf("candidate create attempts = %d, want %d", f.claimCreates, creates)
	}
	if phase == arcadev1alpha1.DataPhasePreparing {
		if len(got.Status.CandidateData) != 0 {
			t.Fatalf("unbound candidate was recorded: %#v", got.Status.CandidateData)
		}
		return
	}
	want := f.restore.Status.PreviousData[0]
	want.ClaimRef = arcadev1alpha1.ExactLocalReference{Name: f.candidate.Name, UID: string(f.candidate.UID)}
	if len(got.Status.CandidateData) != 1 || got.Status.CandidateData[0] != want {
		t.Fatalf("candidate data = %#v, want the exact persisted claim %#v", got.Status.CandidateData, want)
	}
}

func (f *restoreProvisioningFixture) assertProvisioningFailed(t *testing.T, got *arcadev1alpha1.GameRestore, wantReason string, creates int) {
	t.Helper()
	reason, _ := restoreFailureReason(got)
	if !restoreFailureRecorded(got) || reason != wantReason || len(got.Status.CandidateData) != 0 || got.Status.ActivationStartedAt != nil {
		t.Fatalf("expected %s before candidate population: %#v", wantReason, got.Status)
	}
	got = f.reconcile(t)
	if got.Status.Phase != arcadev1alpha1.DataPhaseFailed || got.Status.Runtime == nil || got.Status.Runtime.Phase != arcadev1alpha1.PhaseStopped || len(got.Status.CandidateData) != 0 || got.Status.ActivationStartedAt != nil {
		t.Fatalf("restore did not settle the stopped previous world: %#v", got.Status)
	}
	ctx := context.Background()
	server := &arcadev1alpha1.GameServer{}
	key := types.NamespacedName{Namespace: f.restore.Namespace, Name: f.restore.Spec.Target.Name}
	if err := f.client.Get(ctx, key, server); err != nil {
		t.Fatal(err)
	}
	if server.Spec.DesiredState != arcadev1alpha1.DesiredStateStopped || !sameDataSelection(server.Status.ObservedData, exactReattach(f.previous)) {
		t.Fatalf("previous world selection or desired state changed: %#v", server)
	}
	jobs := &batchv1.JobList{}
	if err := f.client.List(ctx, jobs); err != nil || len(jobs.Items) != 0 {
		t.Fatalf("failed provisioning started a worker: %#v, %v", jobs.Items, err)
	}
	if f.claimCreates != creates {
		t.Fatalf("candidate create attempts = %d, want %d", f.claimCreates, creates)
	}
}

func TestRestoreProvisioningRecoversCommittedCreateAfterTimeout(t *testing.T) {
	for _, test := range []struct {
		name  string
		bound bool
	}{
		{name: "bound when the response is lost", bound: true},
		{name: "binds on the next observation"},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRestoreProvisioningFixture(t, false, restoreProvisioningTimeout-2*time.Second, false, test.bound)
			var binder client.Client
			f.createClaim = func(ctx context.Context, c client.WithWatch, claim *corev1.PersistentVolumeClaim, opts ...client.CreateOption) error {
				binder = c
				f.persistCandidate(t, ctx, c, claim, opts...)
				return apierrors.NewTimeoutError("candidate create response lost", 0)
			}
			got := f.reconcile(t)
			if !test.bound || got.Status.Phase == arcadev1alpha1.DataPhasePreparing {
				f.assertProvisioning(t, got, arcadev1alpha1.DataPhasePreparing, 1)
				f.assertRetained(t, true)
				if !test.bound {
					f.bindCandidate(t, binder)
				}
				f.now = f.now.Add(time.Second)
				got = f.reconcile(t)
			}
			f.assertProvisioning(t, got, arcadev1alpha1.DataPhaseRunning, 1)
			f.assertRetained(t, true)
		})
	}
}

func TestRestoreProvisioningHandlesReadTimeoutsAfterCommittedCreate(t *testing.T) {
	for _, test := range []struct {
		name    string
		readErr error
		expires bool
	}{
		{name: "bound candidate becomes readable at the deadline", readErr: fmt.Errorf("candidate read: %w", context.DeadlineExceeded)},
		{name: "read timeout persists through the deadline", readErr: apierrors.NewServerTimeout(corev1.Resource("persistentvolumeclaims"), "get", 0), expires: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRestoreProvisioningFixture(t, false, restoreProvisioningTimeout-2*time.Second, false, false)
			candidateKey := client.ObjectKeyFromObject(f.candidate)
			var binder client.Client
			var readErr error
			f.r.APIReader = interceptor.NewClient(f.client, interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if _, isClaim := obj.(*corev1.PersistentVolumeClaim); isClaim && key == candidateKey && readErr != nil {
						return readErr
					}
					return c.Get(ctx, key, obj, opts...)
				},
			})
			f.createClaim = func(ctx context.Context, c client.WithWatch, claim *corev1.PersistentVolumeClaim, opts ...client.CreateOption) error {
				binder = c
				f.persistCandidate(t, ctx, c, claim, opts...)
				readErr = apierrors.NewTimeoutError("candidate readback timed out", 0)
				return apierrors.NewTimeoutError("candidate create response lost", 0)
			}

			f.assertProvisioning(t, f.reconcile(t), arcadev1alpha1.DataPhasePreparing, 1)
			f.assertRetained(t, true)
			readErr = test.readErr
			f.now = f.now.Add(time.Second)
			f.assertProvisioning(t, f.reconcile(t), arcadev1alpha1.DataPhasePreparing, 1)

			f.now = f.now.Add(time.Second)
			if test.expires {
				got := f.reconcile(t)
				readErr = nil
				f.bindCandidate(t, binder)
				f.assertProvisioningFailed(t, got, arcadev1alpha1.ReasonStorageUnavailable, 1)
			} else {
				readErr = nil
				f.bindCandidate(t, binder)
				f.assertProvisioning(t, f.reconcile(t), arcadev1alpha1.DataPhaseRunning, 1)
			}
			f.assertRetained(t, true)
		})
	}
}

func TestRestoreProvisioningHandlesListTimeoutsAfterCommittedCreate(t *testing.T) {
	for _, test := range []struct {
		name        string
		deadlineErr error
		extraClaim  bool
		wantFailure string
	}{
		{name: "complete list at the deadline allows provisioning"},
		{
			name:        "list still times out at the deadline",
			deadlineErr: fmt.Errorf("list candidates: %w", context.DeadlineExceeded),
			wantFailure: arcadev1alpha1.ReasonStorageUnavailable,
		},
		{
			name:        "recovered list reveals an unexpected claim",
			extraClaim:  true,
			wantFailure: arcadev1alpha1.ReasonIdentityMismatch,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRestoreProvisioningFixture(t, false, restoreProvisioningTimeout-2*time.Second, false, false)
			var storage client.Client
			f.createClaim = func(ctx context.Context, c client.WithWatch, claim *corev1.PersistentVolumeClaim, opts ...client.CreateOption) error {
				storage = c
				f.persistCandidate(t, ctx, c, claim, opts...)
				return apierrors.NewTimeoutError("candidate create response lost", 0)
			}
			f.assertProvisioning(t, f.reconcile(t), arcadev1alpha1.DataPhasePreparing, 1)
			f.bindCandidate(t, storage)

			var listErr error = apierrors.NewServerTimeout(corev1.Resource("persistentvolumeclaims"), "list", 0)
			f.r.APIReader = interceptor.NewClient(f.client, interceptor.Funcs{
				List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
					if err := c.List(ctx, list, opts...); err != nil {
						return err
					}
					if _, isClaims := list.(*corev1.PersistentVolumeClaimList); isClaims {
						// Even a plausible result cannot establish isolation when the list reports an error.
						return listErr
					}
					return nil
				},
			})
			f.now = f.now.Add(time.Second)
			f.assertProvisioning(t, f.reconcile(t), arcadev1alpha1.DataPhasePreparing, 1)
			f.assertRetained(t, true)

			if test.extraClaim {
				extra := f.candidate.DeepCopy()
				extra.Name = "unexpected-candidate"
				extra.UID = "unexpected-uid"
				extra.ResourceVersion = ""
				extra.Spec.VolumeName = "unexpected-pv"
				if err := storage.Create(context.Background(), extra); err != nil {
					t.Fatalf("seed unexpected claim with the candidate data identity: %v", err)
				}
			}
			f.now = f.now.Add(time.Second)
			listErr = test.deadlineErr
			got := f.reconcile(t)
			listErr = nil // Restoring list access cannot revive a recorded failure.
			if test.wantFailure != "" {
				f.assertProvisioningFailed(t, got, test.wantFailure, 1)
			} else {
				f.assertProvisioning(t, got, arcadev1alpha1.DataPhaseRunning, 1)
			}
			f.assertRetained(t, true)
		})
	}
}

func TestRestoreProvisioningRetriesUncommittedCreateUntilDeadline(t *testing.T) {
	for _, test := range []struct {
		name    string
		elapsed time.Duration
		expired bool
	}{
		{name: "retry before deadline", elapsed: time.Second},
		{name: "no retry at exact deadline", elapsed: 2 * time.Second, expired: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRestoreProvisioningFixture(t, false, restoreProvisioningTimeout-2*time.Second, false, true)
			f.createClaim = func(ctx context.Context, c client.WithWatch, claim *corev1.PersistentVolumeClaim, opts ...client.CreateOption) error {
				if f.claimCreates == 1 {
					return apierrors.NewTimeoutError("candidate create timed out before persistence", 0)
				}
				*claim = *f.persistCandidate(t, ctx, c, claim, opts...)
				return nil
			}
			f.assertProvisioning(t, f.reconcile(t), arcadev1alpha1.DataPhasePreparing, 1)
			f.assertRetained(t, false)
			f.now = f.now.Add(test.elapsed)
			got := f.reconcile(t)
			if test.expired {
				f.assertProvisioningFailed(t, got, arcadev1alpha1.ReasonStorageUnavailable, 1)
				f.assertRetained(t, false)
				return
			}
			if got.Status.Phase == arcadev1alpha1.DataPhasePreparing {
				f.assertProvisioning(t, got, arcadev1alpha1.DataPhasePreparing, 2)
				got = f.reconcile(t)
			}
			f.assertProvisioning(t, got, arcadev1alpha1.DataPhaseRunning, 2)
			f.assertRetained(t, true)
		})
	}
}

func TestRestoreProvisioningRejectsConflictsAfterUncertainCreate(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*restoreProvisioningFixture, *corev1.PersistentVolumeClaim)
	}{
		{name: "foreign restore UID", change: func(_ *restoreProvisioningFixture, claim *corev1.PersistentVolumeClaim) {
			claim.Labels[platformkube.LabelRestoreUID] = "foreign-restore"
		}},
		{name: "changed claim access mode", change: func(_ *restoreProvisioningFixture, claim *corev1.PersistentVolumeClaim) {
			claim.Spec.AccessModes = []corev1.PersistentVolumeAccessMode{corev1.ReadOnlyMany}
		}},
		{name: "same PV as previous world", change: func(f *restoreProvisioningFixture, _ *corev1.PersistentVolumeClaim) {
			f.candidate.Spec.VolumeName = f.previous.Spec.VolumeName
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRestoreProvisioningFixture(t, false, 0, false, true)
			f.createClaim = func(ctx context.Context, c client.WithWatch, claim *corev1.PersistentVolumeClaim, opts ...client.CreateOption) error {
				conflict := claim.DeepCopy()
				test.change(f, conflict)
				f.persistCandidate(t, ctx, c, conflict, opts...)
				return apierrors.NewTimeoutError("candidate create response lost", 0)
			}
			got := f.reconcile(t)
			if !restoreFailureRecorded(got) {
				f.assertProvisioning(t, got, arcadev1alpha1.DataPhasePreparing, 1)
				got = f.reconcile(t)
			}
			f.assertProvisioningFailed(t, got, arcadev1alpha1.ReasonIdentityMismatch, 1)
			f.assertRetained(t, true)
		})
	}
}

func TestRestoreProvisioningDeadline(t *testing.T) {
	for _, test := range []struct {
		name    string
		age     time.Duration
		present bool
		bound   bool
		failed  bool
	}{
		{name: "just before boundary still waits", age: restoreProvisioningTimeout - time.Second, present: true},
		{name: "exact boundary fails unbound", age: restoreProvisioningTimeout, present: true, failed: true},
		{name: "controller downtime consumes bound", age: 2 * time.Hour, present: true, failed: true},
		{name: "expired absent storage not created", age: 2 * time.Hour, failed: true},
		{name: "bound at deadline proceeds", age: restoreProvisioningTimeout, present: true, bound: true},
		{name: "bound first observed after downtime proceeds", age: 2 * time.Hour, present: true, bound: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRestoreProvisioningFixture(t, false, test.age, test.present, test.bound)
			got := f.reconcile(t)
			if restoreFailureRecorded(got) != test.failed || got.Status.ActivationStartedAt != nil || got.Status.CandidateVerification != nil {
				t.Fatalf("unexpected provisioning outcome: %#v", got.Status)
			}
			if test.bound && got.Status.Phase != arcadev1alpha1.DataPhaseRunning || !test.bound && got.Status.Phase != arcadev1alpha1.DataPhasePreparing {
				t.Fatalf("unexpected provisioning phase %s", got.Status.Phase)
			}
			if test.failed {
				reason, _ := restoreFailureReason(got)
				if reason != arcadev1alpha1.ReasonStorageUnavailable {
					t.Fatalf("missing actionable storage reason: %s", reason)
				}
				leases := &coordinationv1.LeaseList{}
				if err := f.client.List(context.Background(), leases); err != nil || len(leases.Items) != 2 {
					t.Fatalf("failure released leases before runtime settlement: count=%d err=%v", len(leases.Items), err)
				}
				got = f.reconcile(t)
				if got.Status.Phase != arcadev1alpha1.DataPhaseFailed || got.Status.Runtime == nil || got.Status.Runtime.Phase != arcadev1alpha1.PhaseStopped {
					t.Fatalf("storage failure did not settle previous stopped world: %#v", got.Status)
				}
				f.reconcile(t) // Terminal cleanup releases only owned operation leases.
				if err := f.client.List(context.Background(), leases); err != nil || len(leases.Items) != 0 {
					t.Fatalf("settled failure retained operation leases: %#v, %v", leases.Items, err)
				}
			}
			jobs := &batchv1.JobList{}
			if err := f.client.List(context.Background(), jobs); err != nil || len(jobs.Items) != 0 {
				t.Fatalf("unready storage started external worker: %#v, %v", jobs.Items, err)
			}
			f.assertRetained(t, test.present)
		})
	}
}

func TestRestoreProvisioningFailureRestartsPreviousBeforeRelease(t *testing.T) {
	f := newRestoreProvisioningFixture(t, true, restoreProvisioningTimeout, true, false)
	got := f.reconcile(t)
	if !restoreFailureRecorded(got) {
		t.Fatal("storage timeout was not durably recorded")
	}
	f.reconcile(t) // Journals previous-world recovery intent before changing runtime.
	f.reconcile(t) // Requests exact original-world restart.
	server := &arcadev1alpha1.GameServer{}
	if err := f.client.Get(context.Background(), types.NamespacedName{Namespace: f.restore.Namespace, Name: f.restore.Spec.Target.Name}, server); err != nil {
		t.Fatal(err)
	}
	if server.Spec.DesiredState != arcadev1alpha1.DesiredStateRunning || server.Generation != 3 || !sameDataSelection(server.Status.ObservedData, exactReattach(f.previous)) {
		t.Fatalf("timeout did not restart only the previous world: %#v", server)
	}
	got = f.reconcile(t)
	leases := &coordinationv1.LeaseList{}
	if err := f.client.List(context.Background(), leases); err != nil || len(leases.Items) != 2 || restoreTerminal(got.Status.Phase) {
		t.Fatalf("leases released before exact restart observed: phase=%s leases=%d err=%v", got.Status.Phase, len(leases.Items), err)
	}
	server.Status.ObservedGeneration = server.Generation
	server.Status.Phase = arcadev1alpha1.PhaseReady
	if err := f.client.Status().Update(context.Background(), server); err != nil {
		t.Fatal(err)
	}
	got = f.reconcile(t)
	if got.Status.Phase != arcadev1alpha1.DataPhaseFailed || got.Status.Runtime == nil || got.Status.Runtime.Phase != arcadev1alpha1.PhaseReady || got.Status.ActivationStartedAt != nil {
		t.Fatalf("timeout failed to settle exact previous runtime: %#v", got.Status)
	}
	f.reconcile(t)
	if err := f.client.List(context.Background(), leases); err != nil || len(leases.Items) != 0 {
		t.Fatalf("settled failure did not release operation leases: %v", err)
	}
	f.assertRetained(t, true)
}

func TestRestoreProvisioningRecordedTimeoutCannotRevive(t *testing.T) {
	f := newRestoreProvisioningFixture(t, false, restoreProvisioningTimeout-time.Second, false, false)
	var binder client.Client
	f.createClaim = func(ctx context.Context, c client.WithWatch, claim *corev1.PersistentVolumeClaim, opts ...client.CreateOption) error {
		binder = c
		f.persistCandidate(t, ctx, c, claim, opts...)
		return apierrors.NewTimeoutError("candidate create response lost", 0)
	}
	f.assertProvisioning(t, f.reconcile(t), arcadev1alpha1.DataPhasePreparing, 1)
	f.now = f.now.Add(time.Second)
	got := f.reconcile(t)
	f.bindCandidate(t, binder)
	f.assertProvisioningFailed(t, got, arcadev1alpha1.ReasonStorageUnavailable, 1)
	f.assertRetained(t, true)
}

func (f *restoreProvisioningFixture) bindCandidate(t *testing.T, binder client.Client) {
	t.Helper()
	ctx := context.Background()
	candidate := &corev1.PersistentVolumeClaim{}
	if err := binder.Get(ctx, client.ObjectKeyFromObject(f.candidate), candidate); err != nil {
		t.Fatal(err)
	}
	candidate.Spec.VolumeName = "candidate-pv"
	if err := binder.Update(ctx, candidate); err != nil {
		t.Fatal(err)
	}
	candidate.Status.Phase = corev1.ClaimBound
	if err := binder.Status().Update(ctx, candidate); err != nil {
		t.Fatal(err)
	}
	f.candidate = candidate
}
