// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	arcade "github.com/gobha-me/arcadectl/api/v1alpha1"
	"github.com/gobha-me/arcadectl/internal/installsafety"
	platformkube "github.com/gobha-me/arcadectl/internal/platform/kube"
	"github.com/gobha-me/arcadectl/internal/saveworker"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// StoppedSaveGrant is trusted input from the grant issuer and original volume
// resolver. The caller holds the exclusive grant throughout the save operation.
// The holder and backing volume identity must be pinned at grant resolution and
// carried forward on retry. GameServer status records PVC identity only.
type StoppedSaveGrant struct {
	Claim           saveworker.StoppedSaveClaim
	DataIdentity    string
	PVName          string
	PVUID           types.UID
	CSIDriver       string
	CSIVolumeHandle string
}

const stoppedSaveFencePrefix = "lease-acquired:"

// StoppedSaveLeaseFence encodes the acquisition of a non-expiring data-operation
// Lease, used together with the exact Lease UID and holder. RenewTime and
// resourceVersion can change within the same grant. The current Lease contract
// has no separate save fence field, so grants with other token formats fail
// verification.
func StoppedSaveLeaseFence(acquired metav1.MicroTime) string {
	if acquired.IsZero() {
		return ""
	}
	return stoppedSaveFencePrefix + acquired.UTC().Format(time.RFC3339Nano)
}

// StoppedSaveWorker identifies the exact Job and Pod pinned by the holder.
// The Pod must be controlled by that Job and reference the granted claim.
type StoppedSaveWorker struct {
	Job arcade.ExactLocalReference
	Pod arcade.ExactLocalReference
	// JobCreateAborted is release evidence from the holder that Job creation
	// definitively did not commit. A timed-out or unresolved create cannot set it.
	JobCreateAborted bool
}

func (w StoppedSaveWorker) valid() bool {
	return !w.JobCreateAborted && w.Job.Name != "" && w.Job.UID != "" && w.Pod.Name != "" && w.Pod.UID != ""
}

const stoppedSaveOperationAnnotation = "arcade.gobha.me/save-operation"

// StoppedSaveObserver checks the boundary before launching a worker.
func (r *ArcadeOperationReconciler) StoppedSaveObserver(grant StoppedSaveGrant) func(context.Context) (saveworker.StoppedSaveClaim, error) {
	return r.stoppedSaveObserver(grant, StoppedSaveWorker{})
}

// StoppedSaveWorkerObserver checks the boundary while the exact worker is
// mounted. Its caller must retain the same Lease through the entire effect.
func (r *ArcadeOperationReconciler) StoppedSaveWorkerObserver(grant StoppedSaveGrant, worker StoppedSaveWorker) func(context.Context) (saveworker.StoppedSaveClaim, error) {
	if !worker.valid() {
		return func(context.Context) (saveworker.StoppedSaveClaim, error) {
			return saveworker.StoppedSaveClaim{}, stoppedSaveUnconfirmed("incomplete save worker identity")
		}
	}
	return r.stoppedSaveObserver(grant, worker)
}

func (r *ArcadeOperationReconciler) stoppedSaveObserver(grant StoppedSaveGrant, worker StoppedSaveWorker) func(context.Context) (saveworker.StoppedSaveClaim, error) {
	return func(ctx context.Context) (saveworker.StoppedSaveClaim, error) {
		_, err := r.observeStoppedSave(ctx, grant, worker, false)
		if err != nil {
			return saveworker.StoppedSaveClaim{}, err
		}
		return grant.Claim, nil
	}
}

// ReleaseStoppedSave retires the pinned fence after confirming worker and
// attachment absence. The holder must have ended the launch and worker I/O.
// Supply the exact Job after its deletion, with an empty Pod reference if no
// Pod was created, or the intended Job name with a definitive create abort.
// An already absent original Lease finishes reconciliation without a write
// and confers no authority for further worker effects.
func (r *ArcadeOperationReconciler) ReleaseStoppedSave(ctx context.Context, grant StoppedSaveGrant, worker StoppedSaveWorker) error {
	jobPinned := worker.Job.UID != ""
	noPod := worker.Pod == (arcade.ExactLocalReference{}) && jobPinned != worker.JobCreateAborted
	if r.Client == nil || worker.Job.Name != "save-"+grant.Claim.Operation || (!worker.valid() && !noPod) {
		return stoppedSaveUnconfirmed("incomplete save fence release")
	}
	stamp, ok := strings.CutPrefix(grant.Claim.Fence, stoppedSaveFencePrefix)
	acquired, err := time.Parse(time.RFC3339Nano, stamp)
	if !ok || err != nil || StoppedSaveLeaseFence(metav1.NewMicroTime(acquired)) != grant.Claim.Fence {
		return stoppedSaveUnconfirmed("invalid original save fence acquisition")
	}
	lease, err := r.observeStoppedSave(ctx, grant, worker, true)
	if err != nil || lease == nil {
		return err
	}
	if err := r.Delete(ctx, lease, client.Preconditions{UID: &lease.UID, ResourceVersion: &lease.ResourceVersion}); err != nil {
		return errors.Join(stoppedSaveUnconfirmed("save fence release is unconfirmed"), err)
	}
	return nil
}

func (r *ArcadeOperationReconciler) observeStoppedSave(ctx context.Context, grant StoppedSaveGrant, worker StoppedSaveWorker, release bool) (*coordinationv1.Lease, error) {
	claim := grant.Claim
	if ctx == nil || r.APIReader == nil || r.Catalog == nil || claim.Operation == "" || claim.Namespace == "" ||
		claim.ServerName == "" || claim.ServerUID == "" || claim.Generation < 1 || claim.ClaimName == "" || claim.ClaimUID == "" ||
		claim.LeaseUID == "" || claim.Fence == "" || grant.DataIdentity == "" ||
		grant.PVName == "" || grant.PVUID == "" || grant.CSIDriver == "" || grant.CSIVolumeHandle == "" {
		return nil, stoppedSaveUnconfirmed("incomplete stopped save grant or observer")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	reader := r.reader()
	if lease, err := verifyStoppedSaveLease(ctx, reader, grant, release); err != nil || lease == nil {
		return lease, err
	}
	serverKey := client.ObjectKey{Namespace: claim.Namespace, Name: claim.ServerName}
	var server arcade.GameServer
	if err := reader.Get(ctx, serverKey, &server); err != nil || client.ObjectKeyFromObject(&server) != serverKey ||
		string(server.UID) != claim.ServerUID || server.Generation != claim.Generation || !server.DeletionTimestamp.IsZero() {
		return nil, stoppedSaveUnconfirmed("exact GameServer unavailable")
	}
	definition, err := r.Catalog.Get(server.Spec.Game)
	if err != nil {
		return nil, stoppedSaveUnconfirmed("game definition unavailable")
	}
	plan, err := platformkube.BuildStopClaims(&server, definition)
	if err != nil || plan.DataIdentity != grant.DataIdentity || len(plan.DataClaims) != 1 {
		return nil, stoppedSaveUnconfirmed("retained data selection is unavailable or ambiguous")
	}
	planned := plan.DataClaims[0]
	if planned.Desired.Name != claim.ClaimName || string(planned.RequiredUID) != claim.ClaimUID {
		return nil, stoppedSaveUnconfirmed("selected claim differs from the original claim")
	}
	data := &arcade.RetainedDataReference{Identity: grant.DataIdentity, Claims: []arcade.RetainedDataClaimReference{{
		Path:     planned.Desired.Labels[platformkube.LabelDataPath],
		ClaimRef: arcade.ExactLocalReference{Name: claim.ClaimName, UID: claim.ClaimUID},
	}}}
	if server.Spec.DesiredState != arcade.DesiredStateStopped || !sameDataSelection(data, server.Status.ObservedData) {
		return nil, stoppedSaveUnconfirmed("desired state is not stopped or retained data selection changed")
	}
	var claims corev1.PersistentVolumeClaimList
	if err := reader.List(ctx, &claims, client.InNamespace(claim.Namespace), client.MatchingLabels{
		platformkube.LabelDataIdentity: grant.DataIdentity,
	}); err != nil || !installsafety.CompleteObservedList(&claims, claim.Namespace) || len(claims.Items) != 1 {
		return nil, stoppedSaveUnconfirmed("retained claim inventory is unavailable or ambiguous")
	}
	pvc := &claims.Items[0]
	if client.ObjectKeyFromObject(pvc) != client.ObjectKeyFromObject(planned.Desired) || validateExistingDataClaim(pvc, planned) != nil ||
		pvc.Status.Phase != corev1.ClaimBound || pvc.Spec.VolumeName != grant.PVName || !saveFilesystem(pvc.Spec.VolumeMode) {
		return nil, stoppedSaveUnconfirmed("original retained claim is not exactly bound")
	}
	if err := verifyStoppedSaveRuntime(ctx, reader, &server); err != nil {
		return nil, err
	}
	node, err := observeStoppedSavePods(ctx, reader, grant, worker, release)
	if err != nil {
		return nil, err
	}
	if err := verifyStoppedSaveBacking(ctx, reader, grant, pvc, node); err != nil {
		return nil, err
	}
	// Close the observation with the same server state and lease acquisition.
	// The caller's held grant provides serialization across these API reads.
	var current arcade.GameServer
	if err := reader.Get(ctx, serverKey, &current); err != nil || client.ObjectKeyFromObject(&current) != serverKey ||
		current.UID != server.UID || server.ResourceVersion == "" || current.ResourceVersion != server.ResourceVersion {
		return nil, stoppedSaveUnconfirmed("GameServer changed during stopped save observation")
	}
	return verifyStoppedSaveLease(ctx, reader, grant, release)
}

func verifyStoppedSaveLease(ctx context.Context, reader client.Reader, grant StoppedSaveGrant, release bool) (*coordinationv1.Lease, error) {
	claim := grant.Claim
	key := client.ObjectKey{Namespace: claim.Namespace, Name: platformkube.DataOperationLeaseName(grant.DataIdentity)}
	var lease coordinationv1.Lease
	err := reader.Get(ctx, key, &lease)
	if release && apierrors.IsNotFound(err) {
		return nil, ctx.Err()
	}
	if err != nil || client.ObjectKeyFromObject(&lease) != key || lease.UID == "" || lease.ResourceVersion == "" {
		return nil, stoppedSaveUnconfirmed("exact stopped save lease acquisition is unconfirmed")
	}
	if release && string(lease.UID) != claim.LeaseUID {
		// A different UID at the exact key confirms the original is gone.
		return nil, ctx.Err()
	}
	if string(lease.UID) != claim.LeaseUID || !lease.DeletionTimestamp.IsZero() || len(lease.OwnerReferences) != 0 ||
		lease.Labels[platformkube.LabelManagedBy] != platformkube.ManagerName || lease.Labels[platformkube.LabelInstance] != claim.ServerName ||
		lease.Labels[platformkube.LabelDataIdentity] != grant.DataIdentity ||
		lease.Labels[operationReceiptUIDLabel] != "" || lease.Labels[platformkube.LabelBackupUID] != "" ||
		lease.Labels[platformkube.LabelRestoreUID] != "" || lease.Labels[platformkube.LabelDestroyUID] != "" ||
		lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != claim.Operation || lease.Spec.LeaseDurationSeconds != nil ||
		lease.Spec.Strategy != nil || lease.Spec.PreferredHolder != nil || (lease.Spec.LeaseTransitions != nil && *lease.Spec.LeaseTransitions != 0) ||
		lease.Spec.AcquireTime == nil || StoppedSaveLeaseFence(*lease.Spec.AcquireTime) != claim.Fence {
		return nil, stoppedSaveUnconfirmed("exact stopped save lease acquisition is unconfirmed")
	}
	return &lease, ctx.Err()
}

func verifyStoppedSaveRuntime(ctx context.Context, reader client.Reader, server *arcade.GameServer) error {
	var deployments appsv1.DeploymentList
	if err := reader.List(ctx, &deployments, client.InNamespace(server.Namespace)); err != nil || !installsafety.CompleteObservedList(&deployments, server.Namespace) {
		return stoppedSaveUnconfirmed("Deployment inventory is unavailable or incomplete")
	}
	var sets appsv1.ReplicaSetList
	if err := reader.List(ctx, &sets, client.InNamespace(server.Namespace)); err != nil || !installsafety.CompleteObservedList(&sets, server.Namespace) {
		return stoppedSaveUnconfirmed("ReplicaSet inventory is unavailable or incomplete")
	}
	gameDeployments := map[string]bool{server.Name: true}
	for _, deployment := range deployments.Items {
		if deployment.Name != server.Name && !controlledBy(deployment.OwnerReferences, "GameServer", server.Name, server.UID) &&
			!saveGamePod(deployment.Spec.Template.Labels, server.Name) {
			continue
		}
		gameDeployments[deployment.Name] = true
		if !saveReplicasZero(deployment.Spec.Replicas, deployment.Status.Replicas, deployment.Status.TerminatingReplicas, deployment.Generation, deployment.Status.ObservedGeneration) {
			return stoppedSaveUnconfirmed("game Deployment replicas are not confirmed zero")
		}
	}
	for _, set := range sets.Items {
		owner := metav1.GetControllerOf(&set)
		if !saveGamePod(set.Spec.Template.Labels, server.Name) && !(owner != nil && owner.Kind == "Deployment" && gameDeployments[owner.Name]) {
			continue
		}
		if !saveReplicasZero(set.Spec.Replicas, set.Status.Replicas, set.Status.TerminatingReplicas, set.Generation, set.Status.ObservedGeneration) {
			return stoppedSaveUnconfirmed("game ReplicaSet replicas are not confirmed zero")
		}
	}
	return nil
}

func saveGamePod(labels map[string]string, serverName string) bool {
	return runtimePodBlocksDrain(labels, corev1.PodSpec{}, serverName, nil, true)
}

func saveReplicasZero(desired *int32, current int32, terminating *int32, generation, observed int64) bool {
	return desired != nil && *desired == 0 && current == 0 && ptr.Deref(terminating, 0) == 0 &&
		generation > 0 && observed == generation
}

// A worker may have an attachment while it is mounted. In both other phases
// this returns an empty node, requiring absence of every attachment for the PV.
func observeStoppedSavePods(ctx context.Context, reader client.Reader, grant StoppedSaveGrant, worker StoppedSaveWorker, release bool) (string, error) {
	claim := grant.Claim
	claims := map[string]bool{claim.ClaimName: true}
	if release || worker.valid() {
		if worker.Job.Name != "save-"+claim.Operation {
			return "", stoppedSaveUnconfirmed("save Job name does not match the grant")
		}
		var job batchv1.Job
		key := client.ObjectKey{Namespace: claim.Namespace, Name: worker.Job.Name}
		err := reader.Get(ctx, key, &job)
		switch {
		case release:
			if !apierrors.IsNotFound(err) {
				return "", stoppedSaveUnconfirmed("save Job disappearance is unconfirmed")
			}
		case err != nil || client.ObjectKeyFromObject(&job) != key || string(job.UID) != worker.Job.UID ||
			job.ResourceVersion == "" || job.Annotations[stoppedSaveOperationAnnotation] != claim.Operation || !job.DeletionTimestamp.IsZero() ||
			!runtimePodBlocksDrain(nil, job.Spec.Template.Spec, claim.ServerName, claims, true):
			return "", stoppedSaveUnconfirmed("exact save Job is unavailable")
		}
	}
	var pods corev1.PodList
	if err := reader.List(ctx, &pods, client.InNamespace(claim.Namespace)); err != nil || !installsafety.CompleteObservedList(&pods, claim.Namespace) {
		return "", stoppedSaveUnconfirmed("Pod inventory is unavailable or incomplete")
	}
	node := ""
	for _, pod := range pods.Items {
		usesClaim := runtimePodBlocksDrain(nil, pod.Spec, claim.ServerName, claims, true)
		owner := metav1.GetControllerOf(&pod)
		jobOwned := owner != nil && owner.APIVersion == "batch/v1" && owner.Kind == "Job"
		if release && jobOwned && (owner.Name == worker.Job.Name || (worker.Job.UID != "" && string(owner.UID) == worker.Job.UID)) {
			return "", stoppedSaveUnconfirmed("a save Job Pod remains")
		}
		workerOwned := jobOwned && owner.Name == worker.Job.Name && string(owner.UID) == worker.Job.UID
		if worker.valid() && (pod.Name == worker.Pod.Name || string(pod.UID) == worker.Pod.UID || workerOwned) {
			if release || pod.Name != worker.Pod.Name || string(pod.UID) != worker.Pod.UID || !workerOwned ||
				!usesClaim || pod.Spec.NodeName == "" || !pod.DeletionTimestamp.IsZero() || pod.Status.Phase != corev1.PodRunning {
				return "", stoppedSaveUnconfirmed("exact save Pod is unavailable or another worker remains")
			}
			node = pod.Spec.NodeName
			continue
		}
		if usesClaim || saveGamePod(pod.Labels, claim.ServerName) {
			return "", stoppedSaveUnconfirmed("a game Pod or another retained claim consumer remains")
		}
	}
	if worker.valid() && !release && node == "" {
		return "", stoppedSaveUnconfirmed("exact save Pod is unavailable")
	}
	return node, nil
}

func verifyStoppedSaveBacking(ctx context.Context, reader client.Reader, grant StoppedSaveGrant, pvc *corev1.PersistentVolumeClaim, workerNode string) error {
	bound := &corev1.PersistentVolume{}
	if err := reader.Get(ctx, client.ObjectKey{Name: grant.PVName}, bound); err != nil || bound.Name != grant.PVName ||
		bound.Namespace != "" || bound.UID != grant.PVUID || bound.ResourceVersion == "" || !bound.DeletionTimestamp.IsZero() ||
		bound.Status.Phase != corev1.VolumeBound || !saveFilesystem(bound.Spec.VolumeMode) ||
		bound.Spec.ClaimRef == nil || bound.Spec.ClaimRef.Namespace != pvc.Namespace || bound.Spec.ClaimRef.Name != pvc.Name ||
		bound.Spec.ClaimRef.UID != pvc.UID || bound.Spec.CSI == nil || bound.Spec.CSI.Driver != grant.CSIDriver ||
		bound.Spec.CSI.VolumeHandle != grant.CSIVolumeHandle {
		return stoppedSaveUnconfirmed("original backing volume is not bound to the exact retained claim")
	}
	var attachments storagev1.VolumeAttachmentList
	if err := reader.List(ctx, &attachments); err != nil || !installsafety.CompleteObservedList(&attachments, "") {
		return stoppedSaveUnconfirmed("volume attachment inventory is unavailable or incomplete")
	}
	matched := false
	for _, attachment := range attachments.Items {
		source := attachment.Spec.Source
		if (source.PersistentVolumeName == nil) == (source.InlineVolumeSpec == nil) {
			return stoppedSaveUnconfirmed("volume attachment source is ambiguous")
		}
		if source.PersistentVolumeName == nil {
			if csi := source.InlineVolumeSpec.CSI; csi != nil && csi.Driver == grant.CSIDriver && csi.VolumeHandle == grant.CSIVolumeHandle {
				return stoppedSaveUnconfirmed("an inline attachment names the original backing volume")
			}
			continue
		}
		if *source.PersistentVolumeName == "" {
			return stoppedSaveUnconfirmed("volume attachment source is incomplete")
		}
		if *source.PersistentVolumeName != grant.PVName {
			continue
		}
		if matched || workerNode == "" || attachment.Spec.NodeName != workerNode || attachment.Spec.Attacher != grant.CSIDriver ||
			!attachment.DeletionTimestamp.IsZero() || !attachment.Status.Attached ||
			attachment.Status.AttachError != nil || attachment.Status.DetachError != nil {
			return stoppedSaveUnconfirmed("original volume attachment is not confirmed for the exact worker")
		}
		matched = true
	}
	return nil
}

func saveFilesystem(mode *corev1.PersistentVolumeMode) bool {
	return mode == nil || *mode == corev1.PersistentVolumeFilesystem
}

func stoppedSaveUnconfirmed(reason string) error {
	return fmt.Errorf("%w: %s", saveworker.ErrSaveClaimChanged, reason)
}
