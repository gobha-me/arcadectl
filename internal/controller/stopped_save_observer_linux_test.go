// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package controller

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	arcade "github.com/gobha-me/arcadectl/api/v1alpha1"
	"github.com/gobha-me/arcadectl/internal/apiserver"
	"github.com/gobha-me/arcadectl/internal/games/factorio"
	"github.com/gobha-me/arcadectl/internal/operations"
	platformkube "github.com/gobha-me/arcadectl/internal/platform/kube"
	"github.com/gobha-me/arcadectl/internal/privatefs"
	"github.com/gobha-me/arcadectl/internal/saveworker"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

type stoppedSaveFixture struct {
	grant  StoppedSaveGrant
	server *arcade.GameServer
	claim  *corev1.PersistentVolumeClaim
	volume *corev1.PersistentVolume
	lease  *coordinationv1.Lease
	extra  []client.Object
}

func newStoppedSaveFixture(t *testing.T) stoppedSaveFixture {
	t.Helper()
	server := controllerTestServer(arcade.DesiredStateStopped)
	server.Generation = 4
	plan, err := platformkube.BuildStopClaims(server, factorio.Definition())
	if err != nil {
		t.Fatal(err)
	}
	claim := plan.DataClaims[0].Desired
	claim.UID = "claim-uid"
	claim.Status.Phase = corev1.ClaimBound
	claim.Spec.VolumeName = "original-pv"
	server.Status = arcade.GameServerStatus{Phase: arcade.PhaseStopped, ObservedGeneration: server.Generation,
		ObservedData: &arcade.RetainedDataReference{Identity: plan.DataIdentity, Claims: []arcade.RetainedDataClaimReference{{
			Path: "world", ClaimRef: arcade.ExactLocalReference{Name: claim.Name, UID: string(claim.UID)},
		}}}}
	volume := &corev1.PersistentVolume{ObjectMeta: metav1.ObjectMeta{Name: claim.Spec.VolumeName, UID: "pv-uid"},
		Spec: corev1.PersistentVolumeSpec{ClaimRef: &corev1.ObjectReference{Namespace: claim.Namespace, Name: claim.Name, UID: claim.UID},
			PersistentVolumeSource: corev1.PersistentVolumeSource{CSI: &corev1.CSIPersistentVolumeSource{Driver: "test.csi.example", VolumeHandle: "original-disk"}}},
		Status: corev1.PersistentVolumeStatus{Phase: corev1.VolumeBound}}
	acquired := metav1.NewMicroTime(time.Date(2026, 12, 1, 2, 3, 4, 123456000, time.UTC))
	lease := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: platformkube.DataOperationLeaseName(plan.DataIdentity), Namespace: server.Namespace, UID: "lease-uid",
		Labels: map[string]string{platformkube.LabelManagedBy: platformkube.ManagerName, platformkube.LabelInstance: server.Name, platformkube.LabelDataIdentity: plan.DataIdentity}},
		Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To("trusted-holder"), AcquireTime: &acquired}}
	grant := StoppedSaveGrant{Claim: saveworker.StoppedSaveClaim{Operation: "upload-operation", Namespace: server.Namespace, ServerName: server.Name,
		ServerUID: string(server.UID), Generation: server.Generation, ClaimName: claim.Name, ClaimUID: string(claim.UID),
		LeaseUID: string(lease.UID), Fence: "lease-acquired:2026-12-01T02:03:04.123456Z"},
		DataIdentity: plan.DataIdentity, LeaseHolder: *lease.Spec.HolderIdentity, PVName: volume.Name, PVUID: volume.UID,
		CSIDriver: volume.Spec.CSI.Driver, CSIVolumeHandle: volume.Spec.CSI.VolumeHandle}
	return stoppedSaveFixture{grant: grant, server: server, claim: claim, volume: volume, lease: lease}
}

func (f stoppedSaveFixture) reconciler(t *testing.T, hooks interceptor.Funcs) (*ArcadeOperationReconciler, client.Client) {
	t.Helper()
	native, _ := newTestReconciler(t)
	if err := batchv1.AddToScheme(native.Scheme); err != nil {
		t.Fatal(err)
	}
	if err := storagev1.AddToScheme(native.Scheme); err != nil {
		t.Fatal(err)
	}
	objects := f.extra
	if f.server != nil {
		objects = append(objects, f.server)
	}
	if f.claim != nil {
		objects = append(objects, f.claim)
	}
	if f.volume != nil {
		objects = append(objects, f.volume)
	}
	if f.lease != nil {
		objects = append(objects, f.lease)
	}
	kube := fake.NewClientBuilder().WithScheme(native.Scheme).WithObjects(objects...).Build()
	list := hooks.List
	if list == nil {
		list = func(ctx context.Context, c client.WithWatch, out client.ObjectList, opts ...client.ListOption) error {
			return c.List(ctx, out, opts...)
		}
	}
	hooks.List = func(ctx context.Context, c client.WithWatch, out client.ObjectList, opts ...client.ListOption) error {
		// The fake populates item resourceVersions. The apiserver also stamps
		// the list envelope, which is required by the detachment validator.
		if err := list(ctx, c, out, opts...); err != nil {
			return err
		}
		envelope, err := meta.ListAccessor(out)
		if err != nil {
			return err
		}
		envelope.SetResourceVersion("1000")
		return nil
	}
	return &ArcadeOperationReconciler{APIReader: interceptor.NewClient(kube, hooks), Catalog: native.Catalog}, kube
}

func (f stoppedSaveFixture) readEvidence(context.Context, StoppedSaveGrant) (StoppedSaveEvidence, error) {
	metadata := metav1.ListMeta{ResourceVersion: "1000"}
	return StoppedSaveEvidence{
		Grant: f.grant, VolumeAttachmentPathVerified: true,
		CronJobs: &batchv1.CronJobList{ListMeta: metadata}, StatefulSets: &appsv1.StatefulSetList{ListMeta: metadata},
		DaemonSets: &appsv1.DaemonSetList{ListMeta: metadata}, ReplicationControllers: &corev1.ReplicationControllerList{ListMeta: metadata},
		Driver: &storagev1.CSIDriver{
			ObjectMeta: metav1.ObjectMeta{Name: f.grant.CSIDriver, UID: "csi-driver-uid", ResourceVersion: "1000"},
			Spec:       storagev1.CSIDriverSpec{AttachRequired: ptr.To(true)},
		},
	}, nil
}

func TestStoppedSaveObserverExactGrant(t *testing.T) {
	f := newStoppedSaveFixture(t)
	if got := StoppedSaveLeaseFence(*f.lease.Spec.AcquireTime); got != f.grant.Claim.Fence {
		t.Fatalf("acquisition fence = %q, want %q", got, f.grant.Claim.Fence)
	}
	unrelated := f.volume.DeepCopy()
	unrelated.Name, unrelated.UID, unrelated.Spec.CSI.VolumeHandle = "unrelated-pv", "unrelated-uid", "other-disk"
	f.extra = []client.Object{unrelated, stoppedSaveAttachment(unrelated.Name), &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Name: "unrelated-job", Namespace: f.claim.Namespace, UID: "unrelated-job-uid"},
		Spec:       batchv1.JobSpec{Template: corev1.PodTemplateSpec{Spec: stoppedSavePodSpec("other-claim")}},
	}}
	r, kube := f.reconciler(t, interceptor.Funcs{})
	ctx := t.Context()
	observe := r.StoppedSaveObserverWithEvidence(f.grant, f.readEvidence)
	check := func() {
		t.Helper()
		if got, err := observe(ctx); err != nil || got != f.grant.Claim {
			t.Fatalf("observe = %#v, %v", got, err)
		}
	}
	check()
	var lease coordinationv1.Lease
	if err := kube.Get(ctx, client.ObjectKeyFromObject(f.lease), &lease); err != nil {
		t.Fatal(err)
	}
	renewed := metav1.NewMicroTime(lease.Spec.AcquireTime.Add(time.Minute))
	lease.Spec.RenewTime = &renewed
	if err := kube.Update(ctx, &lease); err != nil {
		t.Fatal(err)
	}
	check()
	lease.Spec.AcquireTime = &renewed
	if err := kube.Update(ctx, &lease); err != nil {
		t.Fatal(err)
	}
	assertStoppedSaveUnconfirmed(t, observe)
}

func TestStoppedSaveObserverExactReattach(t *testing.T) {
	f := newStoppedSaveFixture(t)
	f.reattach("retained-claim")
	r, _ := f.reconciler(t, interceptor.Funcs{})
	if got, err := r.StoppedSaveObserverWithEvidence(f.grant, f.readEvidence)(t.Context()); err != nil || got != f.grant.Claim {
		t.Fatalf("observe reattached claim = %#v, %v", got, err)
	}
}

func (f *stoppedSaveFixture) reattach(claimName string) {
	f.grant.DataIdentity = "retained-data-identity"
	f.grant.Claim.ClaimName = claimName
	f.claim.Name = f.grant.Claim.ClaimName
	f.claim.Labels[platformkube.LabelDataIdentity] = f.grant.DataIdentity
	f.volume.Spec.ClaimRef.Name = f.claim.Name
	f.server.Status.ObservedData.Identity = f.grant.DataIdentity
	f.server.Status.ObservedData.Claims[0].ClaimRef.Name = f.claim.Name
	f.server.Spec.Storage.Reattach = f.server.Status.ObservedData.DeepCopy()
	f.lease.Name = platformkube.DataOperationLeaseName(f.grant.DataIdentity)
	f.lease.Labels[platformkube.LabelDataIdentity] = f.grant.DataIdentity
}

func TestStoppedSaveObserverResolvedUpload(t *testing.T) {
	f := newStoppedSaveFixture(t)
	f.grant.Claim.Operation = "ao-" + strings.Repeat("a", 52)
	r, kube := f.reconciler(t, interceptor.Funcs{})
	base := t.TempDir()
	saves := filepath.Join(base, "saves")
	if err := os.Mkdir(saves, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(saves)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	store, err := privatefs.Open(filepath.Join(base, "private"), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	claim := f.grant.Claim
	resolved := apiserver.ResolvedSaveUpload{Resolution: apiserver.SaveUploadFresh, Claim: claim, Saves: root,
		Recorder: saveworker.NewLocalUploadCompletionRecorder(store), Observe: r.StoppedSaveObserverWithEvidence(f.grant, f.readEvidence)}
	const archive = "PK\x03\x04synthetic-test-stream"
	request := apiserver.SaveUploadRequest{SaveMutationRequest: apiserver.SaveMutationRequest{
		Namespace: claim.Namespace, ServerName: claim.ServerName, SaveName: "fixture.zip", OperationID: claim.Operation,
		ExpectedServer: operations.Precondition{Kind: "server", UID: claim.ServerUID, Generation: claim.Generation},
	}, ContentLength: int64(len(archive)), Body: strings.NewReader(archive)}
	if err := resolved.Upload(t.Context(), request); err != nil {
		t.Fatalf("local upload with exact live grant: %v", err)
	}
	if published, err := root.ReadFile(request.SaveName); err != nil || string(published) != archive {
		t.Fatalf("published fixture = %q, %v", published, err)
	}
	if err := kube.Delete(t.Context(), f.volume); err != nil {
		t.Fatal(err)
	}
	resolved.Resolution = apiserver.SaveUploadOriginal
	request.Body = strings.NewReader(archive)
	if err := resolved.Upload(t.Context(), request); !errors.Is(err, saveworker.ErrUnconfirmed) || !errors.Is(err, saveworker.ErrSaveClaimChanged) {
		t.Fatalf("retry without original backing volume = %v", err)
	}
}

func TestStoppedSaveObserverRejectsChangedOrMissingEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*stoppedSaveFixture)
	}{
		{"server absent", func(f *stoppedSaveFixture) { f.server = nil }},
		{"server replaced", func(f *stoppedSaveFixture) { f.server.UID = "replacement" }},
		{"server generation advanced", func(f *stoppedSaveFixture) { f.server.Generation++ }},
		{"stale stopped status", func(f *stoppedSaveFixture) { f.server.Status.ObservedGeneration-- }},
		{"desired running", func(f *stoppedSaveFixture) { f.server.Spec.DesiredState = arcade.DesiredStateRunning }},
		{"runtime draining", func(f *stoppedSaveFixture) { f.server.Status.Phase = arcade.PhaseStopping }},
		{"missing observed data", func(f *stoppedSaveFixture) { f.server.Status.ObservedData = nil }},
		{"status-only attachment switch", func(f *stoppedSaveFixture) {
			f.server.Status.ActiveData = f.server.Status.ObservedData.DeepCopy()
			f.server.Status.ActiveData.Claims[0].ClaimRef.UID = "replacement"
		}},
		{"claim absent", func(f *stoppedSaveFixture) { f.claim = nil }},
		{"claim replaced", func(f *stoppedSaveFixture) { f.claim.UID = "replacement" }},
		{"claim no longer bound", func(f *stoppedSaveFixture) { f.claim.Status.Phase = corev1.ClaimLost }},
		{"claim bound to different PV name", func(f *stoppedSaveFixture) { f.claim.Spec.VolumeName = "replacement-pv" }},
		{"ambiguous data identity", func(f *stoppedSaveFixture) {
			other := f.claim.DeepCopy()
			other.Name, other.UID = "second-claim", "second-uid"
			f.extra = append(f.extra, other)
		}},
		{"backing PV absent", func(f *stoppedSaveFixture) { f.volume = nil }},
		{"same-name PV replaced", func(f *stoppedSaveFixture) { f.volume.UID = "replacement" }},
		{"PV back reference changed", func(f *stoppedSaveFixture) { f.volume.Spec.ClaimRef.UID = "replacement" }},
		{"PV source changed", func(f *stoppedSaveFixture) { f.volume.Spec.CSI.VolumeHandle = "replacement" }},
		{"unknown PV source", func(f *stoppedSaveFixture) { f.volume.Spec.CSI = nil }},
		{"no original PV UID", func(f *stoppedSaveFixture) { f.grant.PVUID = "" }},
		{"no original CSI handle", func(f *stoppedSaveFixture) { f.grant.CSIVolumeHandle = "" }},
		{"lease absent", func(f *stoppedSaveFixture) { f.lease = nil }},
		{"lease replaced", func(f *stoppedSaveFixture) { f.lease.UID = "replacement" }},
		{"lease holder changed", func(f *stoppedSaveFixture) { f.lease.Spec.HolderIdentity = ptr.To("replacement") }},
		{"lease acquisition missing", func(f *stoppedSaveFixture) { f.lease.Spec.AcquireTime = nil }},
		{"unobservable opaque fence", func(f *stoppedSaveFixture) { f.grant.Claim.Fence = "opaque-grant" }},
		{"lease transferred", func(f *stoppedSaveFixture) { f.lease.Spec.LeaseTransitions = ptr.To[int32](1) }},
		{"expiring lease", func(f *stoppedSaveFixture) { f.lease.Spec.LeaseDurationSeconds = ptr.To[int32](30) }},
		{"foreign lifecycle lease", func(f *stoppedSaveFixture) { f.lease.Labels[operationReceiptUIDLabel] = f.grant.LeaseHolder }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStoppedSaveFixture(t)
			tc.change(&f)
			r, _ := f.reconciler(t, interceptor.Funcs{})
			assertStoppedSaveUnconfirmed(t, r.StoppedSaveObserverWithEvidence(f.grant, f.readEvidence))
		})
	}
}

func TestStoppedSaveObserverRejectsRuntimeAndAttachmentIntent(t *testing.T) {
	for _, tc := range []struct {
		name  string
		extra func(stoppedSaveFixture) []client.Object
	}{
		{"deployment still present", func(f stoppedSaveFixture) []client.Object {
			return []client.Object{&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: f.server.Name, Namespace: f.server.Namespace}}}
		}},
		{"renamed deployment with claim", func(f stoppedSaveFixture) []client.Object {
			return []client.Object{&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "other-deployment", Namespace: f.server.Namespace},
				Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{Spec: stoppedSavePodSpec(f.claim.Name)}}}}
		}},
		{"surviving ReplicaSet with claim", func(f stoppedSaveFixture) []client.Object {
			return []client.Object{&appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "old-replica-set", Namespace: f.server.Namespace},
				Spec: appsv1.ReplicaSetSpec{Template: corev1.PodTemplateSpec{Spec: stoppedSavePodSpec(f.claim.Name)}}}}
		}},
		{"suspended Job with read-only claim and no Pods", func(f stoppedSaveFixture) []client.Object {
			return []client.Object{&batchv1.Job{ObjectMeta: f.producerMetadata(), Spec: batchv1.JobSpec{
				Suspend: ptr.To(true), Template: corev1.PodTemplateSpec{Spec: stoppedSavePodSpec(f.claim.Name)},
			}}}
		}},
		{"terminal read-only Pod with claim", func(f stoppedSaveFixture) []client.Object {
			return []client.Object{&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "old-pod", Namespace: f.server.Namespace},
				Spec: stoppedSavePodSpec(f.claim.Name), Status: corev1.PodStatus{Phase: corev1.PodSucceeded}}}
		}},
		{"pending VolumeAttachment", func(f stoppedSaveFixture) []client.Object {
			return []client.Object{stoppedSaveAttachment(f.volume.Name)}
		}},
		{"attachment with missing named PV", func(f stoppedSaveFixture) []client.Object {
			return []client.Object{stoppedSaveAttachment("unresolved-pv")}
		}},
		{"attachment by CSI alias", func(f stoppedSaveFixture) []client.Object {
			alias := f.volume.DeepCopy()
			alias.Name, alias.UID = "alias-pv", "alias-uid"
			return []client.Object{alias, stoppedSaveAttachment(alias.Name)}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStoppedSaveFixture(t)
			f.extra = tc.extra(f)
			r, _ := f.reconciler(t, interceptor.Funcs{})
			assertStoppedSaveUnconfirmed(t, r.StoppedSaveObserverWithEvidence(f.grant, f.readEvidence))
		})
	}
}

func TestStoppedSaveObserverRejectsIncompleteOrFailedReads(t *testing.T) {
	for _, kind := range []string{"PersistentVolumeClaimList", "DeploymentList", "ReplicaSetList", "PodList", "JobList", "VolumeAttachmentList"} {
		for _, fail := range []bool{false, true} {
			name := "partial " + kind
			if fail {
				name = "failed " + kind
			}
			t.Run(name, func(t *testing.T) {
				f := newStoppedSaveFixture(t)
				r, kube := f.reconciler(t, interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, out client.ObjectList, opts ...client.ListOption) error {
					gvks, _, err := c.Scheme().ObjectKinds(out)
					if err != nil {
						return err
					}
					if gvks[0].Kind != kind {
						return c.List(ctx, out, opts...)
					}
					if fail {
						if kind == "JobList" {
							return apierrors.NewForbidden(schema.GroupResource{Group: "batch", Resource: "jobs"}, "", errors.New("read denied"))
						}
						return errors.New("Kubernetes list unavailable")
					}
					if err := c.List(ctx, out, opts...); err != nil {
						return err
					}
					envelope, err := meta.ListAccessor(out)
					if err != nil {
						return err
					}
					envelope.SetContinue("more")
					return nil
				}})
				r.Client = kube // Healthy cached evidence cannot replace the direct read.
				assertStoppedSaveUnconfirmed(t, r.StoppedSaveObserverWithEvidence(f.grant, f.readEvidence))
			})
		}
	}
}

func TestStoppedSaveObserverRequiresAuthorizedEvidence(t *testing.T) {
	f := newStoppedSaveFixture(t)
	r, _ := f.reconciler(t, interceptor.Funcs{})
	assertStoppedSaveUnconfirmed(t, r.StoppedSaveObserver(f.grant))
	for _, tc := range []struct {
		name   string
		change func(*StoppedSaveEvidence)
	}{
		{"zero value", func(e *StoppedSaveEvidence) { *e = StoppedSaveEvidence{} }},
		{"other operation", func(e *StoppedSaveEvidence) { e.Grant.Claim.Operation = "other" }},
		{"other lease fence", func(e *StoppedSaveEvidence) { e.Grant.Claim.Fence = "other" }},
		{"other volume handle", func(e *StoppedSaveEvidence) { e.Grant.CSIVolumeHandle = "other" }},
		{"absent driver", func(e *StoppedSaveEvidence) { e.Driver = nil }},
		{"same-name driver without path proof", func(e *StoppedSaveEvidence) { e.VolumeAttachmentPathVerified = false }},
		{"other driver", func(e *StoppedSaveEvidence) { e.Driver.Name = "other.csi.example" }},
		{"unversioned driver", func(e *StoppedSaveEvidence) { e.Driver.ResourceVersion = "" }},
		{"terminating driver", func(e *StoppedSaveEvidence) { e.Driver.DeletionTimestamp = ptr.To(metav1.Now()) }},
		{"AttachRequired unknown", func(e *StoppedSaveEvidence) { e.Driver.Spec.AttachRequired = nil }},
		{"AttachRequired false", func(e *StoppedSaveEvidence) { e.Driver.Spec.AttachRequired = ptr.To(false) }},
		{"absent CronJob inventory", func(e *StoppedSaveEvidence) { e.CronJobs = nil }},
		{"absent StatefulSet inventory", func(e *StoppedSaveEvidence) { e.StatefulSets = nil }},
		{"absent DaemonSet inventory", func(e *StoppedSaveEvidence) { e.DaemonSets = nil }},
		{"absent ReplicationController inventory", func(e *StoppedSaveEvidence) { e.ReplicationControllers = nil }},
		{"paginated CronJobs", func(e *StoppedSaveEvidence) { e.CronJobs.Continue = "more" }},
		{"truncated StatefulSets", func(e *StoppedSaveEvidence) { e.StatefulSets.RemainingItemCount = ptr.To(int64(1)) }},
		{"unversioned DaemonSets", func(e *StoppedSaveEvidence) { e.DaemonSets.ResourceVersion = "" }},
		{"foreign namespace CronJob", func(e *StoppedSaveEvidence) {
			metadata := f.producerMetadata()
			metadata.Namespace = "other"
			e.CronJobs.Items = []batchv1.CronJob{{ObjectMeta: metadata}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observe := r.StoppedSaveObserverWithEvidence(f.grant, func(ctx context.Context, grant StoppedSaveGrant) (StoppedSaveEvidence, error) {
				evidence, _ := f.readEvidence(ctx, grant)
				tc.change(&evidence)
				return evidence, nil
			})
			assertStoppedSaveUnconfirmed(t, observe)
		})
	}
}

func TestStoppedSaveObserverRejectsSurvivingSupplementalProducers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reason string
		change func(*StoppedSaveEvidence, stoppedSaveFixture)
	}{
		{"suspended CronJob", "a CronJob", func(e *StoppedSaveEvidence, f stoppedSaveFixture) {
			e.CronJobs.Items = []batchv1.CronJob{{ObjectMeta: f.producerMetadata(), Spec: batchv1.CronJobSpec{
				Suspend: ptr.To(true), JobTemplate: batchv1.JobTemplateSpec{Spec: batchv1.JobSpec{Template: corev1.PodTemplateSpec{Spec: stoppedSavePodSpec(f.claim.Name)}}},
			}}}
		}},
		{"scaled down StatefulSet with an explicit claim", "a StatefulSet can", func(e *StoppedSaveEvidence, f stoppedSaveFixture) {
			e.StatefulSets.Items = []appsv1.StatefulSet{{ObjectMeta: f.producerMetadata(), Spec: appsv1.StatefulSetSpec{
				Replicas: ptr.To(int32(0)), Template: corev1.PodTemplateSpec{Spec: stoppedSavePodSpec(f.claim.Name)},
			}}}
		}},
		{"scaled down StatefulSet with a generated claim", "a StatefulSet claim template", func(e *StoppedSaveEvidence, f stoppedSaveFixture) {
			e.StatefulSets.Items = []appsv1.StatefulSet{{ObjectMeta: f.producerMetadata(), Spec: appsv1.StatefulSetSpec{
				Replicas: ptr.To(int32(0)), VolumeClaimTemplates: []corev1.PersistentVolumeClaim{{ObjectMeta: metav1.ObjectMeta{Name: "world"}}},
			}}}
		}},
		{"DaemonSet", "a DaemonSet", func(e *StoppedSaveEvidence, f stoppedSaveFixture) {
			e.DaemonSets.Items = []appsv1.DaemonSet{{ObjectMeta: f.producerMetadata(), Spec: appsv1.DaemonSetSpec{
				Template: corev1.PodTemplateSpec{Spec: stoppedSavePodSpec(f.claim.Name)},
			}}}
		}},
		{"ReplicationController", "a ReplicationController template", func(e *StoppedSaveEvidence, f stoppedSaveFixture) {
			e.ReplicationControllers.Items = []corev1.ReplicationController{{ObjectMeta: f.producerMetadata(), Spec: corev1.ReplicationControllerSpec{
				Template: &corev1.PodTemplateSpec{Spec: stoppedSavePodSpec(f.claim.Name)},
			}}}
		}},
		{"ReplicationController without a template", "a ReplicationController template", func(e *StoppedSaveEvidence, f stoppedSaveFixture) {
			e.ReplicationControllers.Items = []corev1.ReplicationController{{ObjectMeta: f.producerMetadata()}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStoppedSaveFixture(t)
			f.reattach("world-" + f.producerMetadata().Name + "-12")
			r, _ := f.reconciler(t, interceptor.Funcs{})
			observe := r.StoppedSaveObserverWithEvidence(f.grant, func(ctx context.Context, grant StoppedSaveGrant) (StoppedSaveEvidence, error) {
				evidence, _ := f.readEvidence(ctx, grant)
				tc.change(&evidence, f)
				return evidence, nil
			})
			if err := assertStoppedSaveUnconfirmed(t, observe); !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("observe returned an unrelated failure: %v", err)
			}
		})
	}
}

func TestStoppedSaveObserverRefreshesAuthorizedEvidence(t *testing.T) {
	f := newStoppedSaveFixture(t)
	r, _ := f.reconciler(t, interceptor.Funcs{})
	reads := 0
	observe := r.StoppedSaveObserverWithEvidence(f.grant, func(ctx context.Context, grant StoppedSaveGrant) (StoppedSaveEvidence, error) {
		if grant != f.grant || ctx != t.Context() {
			t.Fatal("evidence read was not scoped to this grant and invocation")
		}
		reads++
		evidence, _ := f.readEvidence(ctx, grant)
		evidence.CronJobs.Items = []batchv1.CronJob{{ObjectMeta: f.producerMetadata(), Spec: batchv1.CronJobSpec{
			JobTemplate: batchv1.JobTemplateSpec{Spec: batchv1.JobSpec{Template: corev1.PodTemplateSpec{Spec: stoppedSavePodSpec("other-claim")}}},
		}}}
		if reads == 2 {
			return evidence, errors.New("evidence reader lost access")
		}
		return evidence, nil
	})
	if got, err := observe(t.Context()); err != nil || got != f.grant.Claim {
		t.Fatalf("unrelated CronJob blocked observation = %#v, %v", got, err)
	}
	assertStoppedSaveUnconfirmed(t, observe)
	if reads != 2 {
		t.Fatalf("authorized evidence reads = %d, want 2", reads)
	}
}

func TestStoppedSaveObserverRechecksServerAndLeaseAfterStorage(t *testing.T) {
	for _, check := range []string{"server", "lease"} {
		t.Run(check, func(t *testing.T) {
			f := newStoppedSaveFixture(t)
			reads := 0
			r, _ := f.reconciler(t, interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if err := c.Get(ctx, key, obj, opts...); err != nil {
					return err
				}
				switch observed := obj.(type) {
				case *arcade.GameServer:
					if check == "server" {
						reads++
						if reads == 2 {
							observed.ResourceVersion = "1001"
							observed.Status.ObservedData = nil
						}
					}
				case *coordinationv1.Lease:
					if check == "lease" {
						reads++
						if reads == 2 {
							observed.UID = "successor"
						}
					}
				}
				return nil
			}})
			assertStoppedSaveUnconfirmed(t, r.StoppedSaveObserverWithEvidence(f.grant, f.readEvidence))
			if reads != 2 {
				t.Fatalf("closing %s reads = %d, want 2", check, reads)
			}
		})
	}
}

func stoppedSaveAttachment(volumeName string) *storagev1.VolumeAttachment {
	return &storagev1.VolumeAttachment{ObjectMeta: metav1.ObjectMeta{Name: "attachment", UID: "attachment-uid"},
		Spec: storagev1.VolumeAttachmentSpec{Attacher: "test.csi.example", NodeName: "node", Source: storagev1.VolumeAttachmentSource{PersistentVolumeName: &volumeName}}}
}

func stoppedSavePodSpec(claimName string) corev1.PodSpec {
	return corev1.PodSpec{Volumes: []corev1.Volume{{Name: "data", VolumeSource: corev1.VolumeSource{
		PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: claimName, ReadOnly: true},
	}}}}
}

func (f stoppedSaveFixture) producerMetadata() metav1.ObjectMeta {
	return metav1.ObjectMeta{Name: "other-producer", Namespace: f.claim.Namespace, UID: "producer-uid", ResourceVersion: "1000"}
}

func assertStoppedSaveUnconfirmed(t *testing.T, observe func(context.Context) (saveworker.StoppedSaveClaim, error)) error {
	t.Helper()
	got, err := observe(t.Context())
	if got != (saveworker.StoppedSaveClaim{}) || !errors.Is(err, saveworker.ErrSaveClaimChanged) {
		t.Fatalf("observe = %#v, %v; want no claim and ErrSaveClaimChanged", got, err)
	}
	return err
}
