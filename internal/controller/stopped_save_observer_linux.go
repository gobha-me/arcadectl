// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package controller

import (
	"context"
	"fmt"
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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// StoppedSaveGrant is trusted input from the grant issuer and original volume
// resolver. The caller holds the exclusive grant throughout the save operation.
// The holder and backing volume identity must be pinned at grant resolution and
// carried forward on retry. GameServer status records PVC identity only.
type StoppedSaveGrant struct {
	Claim           saveworker.StoppedSaveClaim
	DataIdentity    string
	LeaseHolder     string
	PVName          string
	PVUID           types.UID
	CSIDriver       string
	CSIVolumeHandle string
}

// StoppedSaveLeaseFence encodes the acquisition of a non-expiring data-operation
// Lease, used together with the exact Lease UID and holder. RenewTime and
// resourceVersion can change within the same grant. The current Lease contract
// has no separate save fence field, so grants with other token formats fail
// verification.
func StoppedSaveLeaseFence(acquired metav1.MicroTime) string {
	if acquired.IsZero() {
		return ""
	}
	return "lease-acquired:" + acquired.UTC().Format(time.RFC3339Nano)
}

// StoppedSaveEvidence supplies reads outside the controller's standing access.
// Lists must be fresh, complete, unfiltered namespace reads from the same API
// server as the observer. Driver must be the fresh cluster-scoped CSIDriver GET
// for the bound PV. The caller must verify that Kubernetes VolumeAttachments
// govern the exact backing volume on its original path, including any prior
// use. A current driver setting alone cannot prove that history.
type StoppedSaveEvidence struct {
	Grant                        StoppedSaveGrant
	CronJobs                     *batchv1.CronJobList
	StatefulSets                 *appsv1.StatefulSetList
	DaemonSets                   *appsv1.DaemonSetList
	ReplicationControllers       *corev1.ReplicationControllerList
	Driver                       *storagev1.CSIDriver
	VolumeAttachmentPathVerified bool
}

// StoppedSaveEvidenceReader is a trusted, already authorized caller's read-only
// callback. It must collect evidence anew on every invocation under the exact
// held grant and return that grant with the evidence. The operation boundary
// must exclude concurrent consumers through the save effect.
type StoppedSaveEvidenceReader func(context.Context, StoppedSaveGrant) (StoppedSaveEvidence, error)

// StoppedSaveObserver is the controller-only entry point. Controller reads
// alone leave this save path unconfirmed.
func (r *ArcadeOperationReconciler) StoppedSaveObserver(grant StoppedSaveGrant) func(context.Context) (saveworker.StoppedSaveClaim, error) {
	return r.StoppedSaveObserverWithEvidence(grant, nil)
}

// StoppedSaveObserverWithEvidence binds the grant by value for ResolvedSaveUpload.
// It requires the controller's uncached APIReader and a trusted evidence reader.
// This slice supports one retained CSI filesystem claim with no exempt mount.
func (r *ArcadeOperationReconciler) StoppedSaveObserverWithEvidence(grant StoppedSaveGrant, readEvidence StoppedSaveEvidenceReader) func(context.Context) (saveworker.StoppedSaveClaim, error) {
	return func(ctx context.Context) (saveworker.StoppedSaveClaim, error) {
		if err := r.observeStoppedSave(ctx, grant, readEvidence); err != nil {
			return saveworker.StoppedSaveClaim{}, err
		}
		return grant.Claim, nil
	}
}

func (r *ArcadeOperationReconciler) observeStoppedSave(ctx context.Context, grant StoppedSaveGrant, readEvidence StoppedSaveEvidenceReader) error {
	claim := grant.Claim
	if ctx == nil || r.APIReader == nil || r.Catalog == nil || claim.Operation == "" || claim.Namespace == "" ||
		claim.ServerName == "" || claim.ServerUID == "" || claim.Generation < 1 || claim.ClaimName == "" || claim.ClaimUID == "" ||
		claim.LeaseUID == "" || claim.Fence == "" || grant.DataIdentity == "" || grant.LeaseHolder == "" ||
		grant.PVName == "" || grant.PVUID == "" || grant.CSIDriver == "" || grant.CSIVolumeHandle == "" {
		return stoppedSaveUnconfirmed("incomplete stopped save grant or observer")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	reader := r.reader()
	if err := verifyStoppedSaveLease(ctx, reader, grant); err != nil {
		return err
	}
	serverKey := client.ObjectKey{Namespace: claim.Namespace, Name: claim.ServerName}
	var server arcade.GameServer
	if err := reader.Get(ctx, serverKey, &server); err != nil || client.ObjectKeyFromObject(&server) != serverKey ||
		string(server.UID) != claim.ServerUID || server.Generation != claim.Generation || !server.DeletionTimestamp.IsZero() {
		return stoppedSaveUnconfirmed("exact GameServer unavailable")
	}
	definition, err := r.Catalog.Get(server.Spec.Game)
	if err != nil {
		return stoppedSaveUnconfirmed("game definition unavailable")
	}
	plan, err := platformkube.BuildStopClaims(&server, definition)
	if err != nil || plan.DataIdentity != grant.DataIdentity || len(plan.DataClaims) != 1 {
		return stoppedSaveUnconfirmed("retained data selection is unavailable or ambiguous")
	}
	planned := plan.DataClaims[0]
	if planned.Desired.Name != claim.ClaimName || string(planned.RequiredUID) != claim.ClaimUID {
		return stoppedSaveUnconfirmed("selected claim differs from the original claim")
	}
	data := &arcade.RetainedDataReference{Identity: grant.DataIdentity, Claims: []arcade.RetainedDataClaimReference{{
		Path:     planned.Desired.Labels[platformkube.LabelDataPath],
		ClaimRef: arcade.ExactLocalReference{Name: claim.ClaimName, UID: claim.ClaimUID},
	}}}
	if !operationRuntimeObserved(&server, arcade.DesiredStateStopped, data) {
		return stoppedSaveUnconfirmed("exact stopped generation and retained data are unobserved")
	}
	var claims corev1.PersistentVolumeClaimList
	if err := reader.List(ctx, &claims, client.InNamespace(claim.Namespace), client.MatchingLabels{
		platformkube.LabelDataIdentity: grant.DataIdentity,
	}); err != nil || !completeStoppedSaveList(claims.ListMeta) || len(claims.Items) != 1 {
		return stoppedSaveUnconfirmed("retained claim inventory is unavailable or ambiguous")
	}
	pvc := &claims.Items[0]
	if client.ObjectKeyFromObject(pvc) != client.ObjectKeyFromObject(planned.Desired) || validateExistingDataClaim(pvc, planned) != nil ||
		pvc.Status.Phase != corev1.ClaimBound || pvc.Spec.VolumeName != grant.PVName || !saveFilesystem(pvc.Spec.VolumeMode) {
		return stoppedSaveUnconfirmed("original retained claim is not exactly bound")
	}
	if err := verifyStoppedSaveEvidence(ctx, grant, readEvidence); err != nil {
		return err
	}
	if err := verifyStoppedSaveRuntime(ctx, reader, &server, pvc.Name); err != nil {
		return err
	}
	if err := verifyStoppedSaveBacking(ctx, reader, grant, &claims); err != nil {
		return err
	}
	// Close the observation with the same server state and lease acquisition.
	// The caller's held grant provides serialization across these API reads.
	var current arcade.GameServer
	if err := reader.Get(ctx, serverKey, &current); err != nil || client.ObjectKeyFromObject(&current) != serverKey ||
		current.UID != server.UID || server.ResourceVersion == "" || current.ResourceVersion != server.ResourceVersion {
		return stoppedSaveUnconfirmed("GameServer changed during stopped save observation")
	}
	if err := verifyStoppedSaveLease(ctx, reader, grant); err != nil {
		return err
	}
	return ctx.Err()
}

func verifyStoppedSaveLease(ctx context.Context, reader client.Reader, grant StoppedSaveGrant) error {
	claim := grant.Claim
	key := client.ObjectKey{Namespace: claim.Namespace, Name: platformkube.DataOperationLeaseName(grant.DataIdentity)}
	var lease coordinationv1.Lease
	if err := reader.Get(ctx, key, &lease); err != nil || client.ObjectKeyFromObject(&lease) != key ||
		string(lease.UID) != claim.LeaseUID || !lease.DeletionTimestamp.IsZero() || len(lease.OwnerReferences) != 0 ||
		lease.Labels[platformkube.LabelManagedBy] != platformkube.ManagerName || lease.Labels[platformkube.LabelInstance] != claim.ServerName ||
		lease.Labels[platformkube.LabelDataIdentity] != grant.DataIdentity ||
		lease.Labels[operationReceiptUIDLabel] != "" || lease.Labels[platformkube.LabelBackupUID] != "" ||
		lease.Labels[platformkube.LabelRestoreUID] != "" || lease.Labels[platformkube.LabelDestroyUID] != "" ||
		lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != grant.LeaseHolder || lease.Spec.LeaseDurationSeconds != nil ||
		lease.Spec.Strategy != nil || lease.Spec.PreferredHolder != nil || (lease.Spec.LeaseTransitions != nil && *lease.Spec.LeaseTransitions != 0) ||
		lease.Spec.AcquireTime == nil || StoppedSaveLeaseFence(*lease.Spec.AcquireTime) != claim.Fence {
		return stoppedSaveUnconfirmed("exact stopped save lease acquisition is unconfirmed")
	}
	return nil
}

func verifyStoppedSaveRuntime(ctx context.Context, reader client.Reader, server *arcade.GameServer, claimName string) error {
	var deployments appsv1.DeploymentList
	if err := reader.List(ctx, &deployments, client.InNamespace(server.Namespace)); err != nil || !completeStoppedSaveList(deployments.ListMeta) {
		return stoppedSaveUnconfirmed("Deployment inventory is unavailable or incomplete")
	}
	claims := map[string]bool{claimName: true}
	for _, deployment := range deployments.Items {
		if deployment.Name == server.Name || controlledBy(deployment.OwnerReferences, "GameServer", server.Name, server.UID) ||
			runtimePodBlocksDrain(deployment.Spec.Template.Labels, deployment.Spec.Template.Spec, server.Name, claims, true) {
			return stoppedSaveUnconfirmed("a Deployment can still produce a runtime or retained claim consumer")
		}
	}
	var jobs batchv1.JobList
	if err := reader.List(ctx, &jobs, client.InNamespace(server.Namespace)); err != nil || !installsafety.CompleteObservedList(&jobs, server.Namespace) {
		return stoppedSaveUnconfirmed("Job inventory is unavailable or incomplete")
	}
	for _, job := range jobs.Items {
		template := &job.Spec.Template
		if runtimePodBlocksDrain(template.Labels, template.Spec, server.Name, claims, true) {
			return stoppedSaveUnconfirmed("a Job can still produce a runtime or retained claim consumer")
		}
	}
	runtime := GameServerReconciler{APIReader: reader}
	if remains, err := runtime.runtimePodsRemainWithMounts(ctx, server, nil, true); err != nil || remains {
		return stoppedSaveUnconfirmed("runtime or retained claim consumers are not confirmed drained")
	}
	return nil
}

func verifyStoppedSaveEvidence(ctx context.Context, grant StoppedSaveGrant, readEvidence StoppedSaveEvidenceReader) error {
	if readEvidence == nil {
		return stoppedSaveUnconfirmed("authorized producer and CSI path evidence is required")
	}
	evidence, err := readEvidence(ctx, grant)
	if err != nil || evidence.Grant != grant {
		return stoppedSaveUnconfirmed("authorized evidence for the exact grant is unavailable")
	}
	driver := evidence.Driver
	if !evidence.VolumeAttachmentPathVerified || driver == nil || driver.Name != grant.CSIDriver || driver.Namespace != "" ||
		driver.UID == "" || driver.ResourceVersion == "" || !driver.DeletionTimestamp.IsZero() || driver.Spec.AttachRequired == nil || !*driver.Spec.AttachRequired {
		return stoppedSaveUnconfirmed("the original CSI path is not confirmed to require VolumeAttachment")
	}
	namespace := grant.Claim.Namespace
	if evidence.CronJobs == nil || !installsafety.CompleteObservedList(evidence.CronJobs, namespace) ||
		evidence.StatefulSets == nil || !installsafety.CompleteObservedList(evidence.StatefulSets, namespace) ||
		evidence.DaemonSets == nil || !installsafety.CompleteObservedList(evidence.DaemonSets, namespace) ||
		evidence.ReplicationControllers == nil || !installsafety.CompleteObservedList(evidence.ReplicationControllers, namespace) {
		return stoppedSaveUnconfirmed("additional workload producer inventory is unavailable or incomplete")
	}
	claims := map[string]bool{grant.Claim.ClaimName: true}
	blocks := func(template *corev1.PodTemplateSpec) bool {
		return template == nil || runtimePodBlocksDrain(template.Labels, template.Spec, grant.Claim.ServerName, claims, true)
	}
	for _, job := range evidence.CronJobs.Items {
		if blocks(&job.Spec.JobTemplate.Spec.Template) {
			return stoppedSaveUnconfirmed("a CronJob can still produce a runtime or retained claim consumer")
		}
	}
	for _, set := range evidence.StatefulSets.Items {
		if blocks(&set.Spec.Template) {
			return stoppedSaveUnconfirmed("a StatefulSet can still produce a runtime or retained claim consumer")
		}
		for _, template := range set.Spec.VolumeClaimTemplates {
			if installsafety.StatefulSetClaimNameMatches(grant.Claim.ClaimName, set.Name, template.Name) {
				return stoppedSaveUnconfirmed("a StatefulSet claim template can still select the retained claim")
			}
		}
	}
	for _, set := range evidence.DaemonSets.Items {
		if blocks(&set.Spec.Template) {
			return stoppedSaveUnconfirmed("a DaemonSet can still produce a runtime or retained claim consumer")
		}
	}
	for _, controller := range evidence.ReplicationControllers.Items {
		if blocks(controller.Spec.Template) {
			return stoppedSaveUnconfirmed("a ReplicationController template is unavailable or can still use the retained claim")
		}
	}
	return nil
}

func verifyStoppedSaveBacking(ctx context.Context, reader client.Reader, grant StoppedSaveGrant, claims *corev1.PersistentVolumeClaimList) error {
	pvc := &claims.Items[0]
	bound := &corev1.PersistentVolume{}
	if err := reader.Get(ctx, client.ObjectKey{Name: grant.PVName}, bound); err != nil || bound.Name != grant.PVName ||
		bound.UID != grant.PVUID || bound.Status.Phase != corev1.VolumeBound || !saveFilesystem(bound.Spec.VolumeMode) ||
		bound.Spec.ClaimRef == nil || bound.Spec.ClaimRef.Namespace != pvc.Namespace || bound.Spec.ClaimRef.Name != pvc.Name ||
		bound.Spec.ClaimRef.UID != pvc.UID || bound.Spec.CSI == nil || bound.Spec.CSI.Driver != grant.CSIDriver ||
		bound.Spec.CSI.VolumeHandle != grant.CSIVolumeHandle {
		return stoppedSaveUnconfirmed("original backing volume is not bound to the exact retained claim")
	}
	var attachments storagev1.VolumeAttachmentList
	if err := reader.List(ctx, &attachments); err != nil || !completeStoppedSaveList(attachments.ListMeta) || len(attachments.Items) > installsafety.MaxObjectsPerList {
		return stoppedSaveUnconfirmed("volume attachment inventory is unavailable or incomplete")
	}
	volumes := []*corev1.PersistentVolume{bound}
	seen := map[string]bool{bound.Name: true}
	for _, attachment := range attachments.Items {
		name := attachment.Spec.Source.PersistentVolumeName
		if name == nil || seen[*name] {
			continue
		}
		// A different PV name can refer to the same physical CSI volume.
		volume := &corev1.PersistentVolume{}
		if err := reader.Get(ctx, client.ObjectKey{Name: *name}, volume); err != nil || volume.Name != *name {
			return stoppedSaveUnconfirmed("backing volume of an attachment is unavailable")
		}
		volumes = append(volumes, volume)
		seen[*name] = true
	}
	if err := installsafety.ValidateCSIDetachment(claims, &attachments, volumes); err != nil {
		return stoppedSaveUnconfirmed("original backing volume detachment is unconfirmed")
	}
	return nil
}

func saveFilesystem(mode *corev1.PersistentVolumeMode) bool {
	return mode == nil || *mode == corev1.PersistentVolumeFilesystem
}

func completeStoppedSaveList(meta metav1.ListMeta) bool {
	return meta.Continue == "" && (meta.RemainingItemCount == nil || *meta.RemainingItemCount == 0)
}

func stoppedSaveUnconfirmed(reason string) error {
	return fmt.Errorf("%w: %s", saveworker.ErrSaveClaimChanged, reason)
}
