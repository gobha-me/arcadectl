//go:build envtest

// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package controller

import (
	"context"
	"strings"
	"testing"

	arcade "github.com/gobha-me/arcadectl/api/v1alpha1"
	kube "github.com/gobha-me/arcadectl/internal/platform/kube"
	"github.com/gobha-me/arcadectl/internal/restoreworker"
	batchv1 "k8s.io/api/batch/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

type cleanupProbe struct {
	client.Client
	beforeDelete func(client.Object)
	options      client.DeleteOptions
	calls        int
	err          error
}

func (p *cleanupProbe) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	p.calls++
	p.options.ApplyOptions(opts)
	p.beforeDelete(obj)
	p.err = p.Client.Delete(ctx, obj, opts...)
	return p.err
}

const cleanupNamespace = "data-cleanup"

func testNativeDataCleanup(t *testing.T, ctx context.Context, api client.Client) {
	if err := api.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: cleanupNamespace}}); err != nil {
		t.Fatal(err)
	}
	for _, resource := range []string{"backup-job", "backup-lease", "restore-job", "restore-lease", "binding", "role", "account", "input"} {
		for _, change := range []string{"owned", "replacement", "transfer"} {
			t.Run(resource+"/"+change, func(t *testing.T) {
				id := resource + "-" + change
				probe := &cleanupProbe{Client: api}
				obj, cleanup := nativeCleanupTarget(resource, id, probe)
				changed := obj.DeepCopyObject().(client.Object)
				if err := api.Create(ctx, obj); err != nil {
					t.Fatal(err)
				}
				probe.beforeDelete = func(seen client.Object) {
					if change == "owned" {
						return
					}
					if change == "replacement" {
						if err := api.Delete(ctx, seen, client.PropagationPolicy(metav1.DeletePropagationBackground)); err != nil {
							t.Fatal(err)
						}
					} else {
						changed = seen.DeepCopyObject().(client.Object)
					}
					if lease, ok := changed.(*coordinationv1.Lease); ok {
						lease.Spec.HolderIdentity = ptr.To("next-operation")
					} else {
						changed.SetOwnerReferences(nil)
					}
					if change == "replacement" {
						if err := api.Create(ctx, changed); err != nil {
							t.Fatal(err)
						}
					} else if err := api.Update(ctx, changed); err != nil {
						t.Fatal(err)
					}
					if (changed.GetUID() != obj.GetUID()) != (change == "replacement") || changed.GetResourceVersion() == obj.GetResourceVersion() {
						t.Fatal("race did not change the expected identity")
					}
				}
				pending, err := cleanup(ctx)
				got := obj.DeepCopyObject().(client.Object)
				readErr := api.Get(ctx, client.ObjectKeyFromObject(obj), got)
				if change != "owned" {
					if err == nil || !apierrors.IsConflict(probe.err) || readErr != nil || got.GetUID() != changed.GetUID() || got.GetResourceVersion() != changed.GetResourceVersion() || got.GetDeletionTimestamp() != nil {
						t.Fatalf("stale cleanup did not preserve the new owner: cleanup %v, DELETE %v, GET %v", err, probe.err, readErr)
					}
					if _, err := cleanup(ctx); err == nil || probe.calls != 1 {
						t.Fatal("retry accepted foreign object")
					}
				} else {
					if err != nil {
						t.Fatal(err)
					}
					if _, job := obj.(*batchv1.Job); job {
						// Envtest has no garbage collector to finish foreground deletion.
						if !pending || readErr != nil || got.GetDeletionTimestamp() == nil || ptr.Deref(probe.options.PropagationPolicy, "") != metav1.DeletePropagationForeground {
							t.Fatal("expected pending foreground deletion")
						}
					} else {
						if !apierrors.IsNotFound(readErr) {
							t.Fatalf("expected absence, got %v", readErr)
						}
						if pending, err := cleanup(ctx); pending || err != nil || probe.calls != 1 {
							t.Fatalf("retry after deletion: pending %v, err %v", pending, err)
						}
					}
				}
				pre := probe.options.Preconditions
				if pre == nil || ptr.Deref(pre.UID, "") != obj.GetUID() || ptr.Deref(pre.ResourceVersion, "") != obj.GetResourceVersion() {
					t.Fatal("missing original UID or resource version")
				}
			})
		}
	}
}

func nativeCleanupTarget(resource, id string, c client.Client) (client.Object, func(context.Context) (bool, error)) {
	const stage = restoreworker.StagePreflight
	parent := metav1.ObjectMeta{Name: id, Namespace: cleanupNamespace, UID: types.UID(id)}
	restore := &arcade.GameRestore{ObjectMeta: parent}
	restore.Spec.Target.Name = "server"
	restore.Status.PreviousDataIdentity = id
	r := &GameRestoreReconciler{Client: c}
	cleanup := func(ctx context.Context) (bool, error) { return r.deleteRestoreWorkerAndWait(ctx, restore, stage) }
	kind, name := "GameRestore", kube.RestoreResourceName(parent.UID, stage)
	label, annotation := kube.LabelRestoreUID, kube.AnnotationRestoreName
	if resource == "restore-lease" {
		cleanup = func(ctx context.Context) (bool, error) { return false, r.releaseRestoreLeases(ctx, restore) }
	}
	if strings.HasPrefix(resource, "backup-") {
		backup := &arcade.GameBackup{ObjectMeta: parent}
		backup.Spec.Source.Name = "server"
		b := &GameBackupReconciler{Client: c}
		kind, name = "GameBackup", kube.BackupResourceName(parent.UID)
		label, annotation = kube.LabelBackupUID, kube.AnnotationBackupName
		cleanup = func(ctx context.Context) (bool, error) { return b.deleteWorkerAndWait(ctx, backup) }
		if resource == "backup-lease" {
			cleanup = func(ctx context.Context) (bool, error) { return false, b.releaseLeases(ctx, backup) }
		}
	}
	meta := metav1.ObjectMeta{Namespace: cleanupNamespace, Name: name + "-authority", Labels: map[string]string{kube.LabelRestoreStage: string(stage)},
		OwnerReferences: []metav1.OwnerReference{{APIVersion: arcade.GroupVersion.String(), Kind: kind, Name: id, UID: parent.UID, Controller: ptr.To(true)}}}
	switch resource {
	case "backup-lease", "restore-lease":
		return &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Namespace: cleanupNamespace, Name: kube.DataOperationLeaseName(id),
			Labels:      map[string]string{kube.LabelManagedBy: kube.ManagerName, kube.LabelDataIdentity: id, kube.LabelInstance: "server", label: id},
			Annotations: map[string]string{annotation: id}}, Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To(id)}}, cleanup
	case "backup-job", "restore-job":
		meta.Name = name
		return &batchv1.Job{
			ObjectMeta: meta,
			Spec: batchv1.JobSpec{
				Suspend: ptr.To(true), Parallelism: ptr.To(int32(0)),
				Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{
					RestartPolicy: corev1.RestartPolicyNever,
					Containers:    []corev1.Container{{Name: "probe", Image: testWorkerImage}},
				}},
			},
		}, cleanup
	case "binding":
		return &rbacv1.RoleBinding{ObjectMeta: meta, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: meta.Name}}, cleanup
	case "role":
		return &rbacv1.Role{ObjectMeta: meta}, cleanup
	case "account":
		return &corev1.ServiceAccount{ObjectMeta: meta}, cleanup
	case "input":
		meta.Name = name + "-input"
		return &corev1.ConfigMap{ObjectMeta: meta}, cleanup
	default:
		panic(resource)
	}
}
