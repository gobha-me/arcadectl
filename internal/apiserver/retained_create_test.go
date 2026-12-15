// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	arcade "github.com/gobha-me/arcadectl/api/v1alpha1"
	"github.com/gobha-me/arcadectl/internal/catalog"
	"github.com/gobha-me/arcadectl/internal/controller"
	platformkube "github.com/gobha-me/arcadectl/internal/platform/kube"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// Override only the operation controller's live reads. The backing store
// remains available for independent assertions about writes.
type createReadView struct {
	client.Reader
	observe func(client.ObjectKey, client.Object) error
}

func (v createReadView) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if err := v.Reader.Get(ctx, key, obj, opts...); err != nil {
		return err
	}
	return v.observe(key, obj)
}

func TestAuthenticatedCreateAfterDecommission(t *testing.T) {
	ctx := context.Background()
	original := operationTestServer(t)
	boundary, store, _, _ := operationFixture(t)
	scheme := store.Scheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	catalog, err := catalog.Builtins()
	if err != nil {
		t.Fatal(err)
	}
	definition, err := catalog.Get(original.Spec.Game)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := platformkube.Build(original, definition)
	if err != nil || len(plan.DataClaims) != 1 {
		t.Fatalf("original claim plan: %v, %v", plan.DataClaims, err)
	}
	claim := plan.DataClaims[0].Desired
	claim.UID = "original-claim-uid"
	claim.Spec.VolumeName = "original-volume"
	claim.Status.Phase = corev1.ClaimBound
	claim.Status.Capacity = claim.Spec.Resources.Requests.DeepCopy()
	original.Spec.Storage.StorageClassName = nil // Simulate defaulting on the PVC only.
	store.Client = fake.NewClientBuilder().WithScheme(scheme).WithObjects(original, claim).
		WithStatusSubresource(&arcade.GameServer{}, &arcade.ArcadeOperation{}, &corev1.PersistentVolumeClaim{}).
		WithInterceptorFuncs(interceptor.Funcs{Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, receipt := obj.(*arcade.ArcadeOperation); receipt || obj.GetUID() == "" {
				obj.SetUID(types.UID("uid-" + obj.GetName()))
			}
			if obj.GetGeneration() == 0 {
				obj.SetGeneration(1)
			}
			return c.Create(ctx, obj, opts...)
		}}).Build()
	operations := &controller.ArcadeOperationReconciler{Client: store.Client, APIReader: store, Catalog: catalog}
	native := &controller.GameServerReconciler{Client: store.Client, Catalog: catalog, Scheme: scheme}
	serverKey := client.ObjectKeyFromObject(original)
	claimKey := client.ObjectKeyFromObject(claim)
	readClaim := func() *corev1.PersistentVolumeClaim {
		t.Helper()
		pvc := &corev1.PersistentVolumeClaim{}
		if err := store.Get(ctx, claimKey, pvc); err != nil {
			t.Fatal(err)
		}
		return pvc
	}
	before := readClaim()
	admit := func(path, key, precondition, body string) adminv1.Operation {
		t.Helper()
		response := operationHTTP(boundary, "POST", path, key, precondition, body)
		var receipt adminv1.Operation
		if (response.Code != 202 && response.Code != 200) || json.Unmarshal(response.Body.Bytes(), &receipt) != nil || receipt.OperationID == "" {
			t.Fatalf("admission %s: %d %s", key, response.Code, response.Body.String())
		}
		return receipt
	}
	advance := func(id, phase string) adminv1.Operation {
		t.Helper()
		for range 16 {
			if _, err := operations.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: original.Namespace, Name: id}}); err != nil {
				t.Fatal(err)
			}
			if _, err := native.Reconcile(ctx, ctrl.Request{NamespacedName: serverKey}); err != nil {
				t.Fatal(err)
			}
			read := operationHTTP(boundary, "GET", "/v1/operations/"+id, "", "", "")
			var receipt adminv1.Operation
			if read.Code != 200 || json.Unmarshal(read.Body.Bytes(), &receipt) != nil {
				t.Fatalf("poll: %d %s", read.Code, read.Body.String())
			}
			if receipt.Phase == phase {
				return receipt
			}
			if receipt.Phase == "Succeeded" || receipt.Phase == "Failed" {
				t.Fatalf("wanted %s, got %s", phase, read.Body.String())
			}
		}
		current := &arcade.GameServer{}
		_ = store.Get(ctx, serverKey, current)
		t.Fatalf("receipt %s did not reach %s: server status %+v", id, phase, current.Status)
		return adminv1.Operation{}
	}
	decommission := admit("/v1/servers/factory/decommission", "decommission", serverETag(original), `{"version":"v1"}`)
	advance(decommission.OperationID, "Succeeded")
	advance(decommission.OperationID, "Succeeded") // Release the terminal receipt fence.
	retained := operationHTTP(boundary, "GET", "/v1/retained-worlds/"+decommission.OperationID, "", "", "")
	var world adminv1.RetainedWorld
	if retained.Code != 200 || json.Unmarshal(retained.Body.Bytes(), &world) != nil {
		t.Fatalf("retained world: %d %s", retained.Code, retained.Body.String())
	}
	body := testCreateBody(`{"digest":"` + original.Spec.ImageDigest + `"}`)
	var request adminv1.CreateRequest
	if err := json.Unmarshal([]byte(body), &request); err != nil {
		t.Fatal(err)
	}
	create := func(key string) adminv1.Operation {
		t.Helper()
		payload, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		return admit("/v1/servers", key, "*", string(payload))
	}
	checkRefusal := func(receipt adminv1.Operation, key, code, guidance string) {
		t.Helper()
		refused := advance(receipt.OperationID, "Failed")
		if refused.Failure == nil || refused.Failure.Retryable || refused.Failure.Code != code || !strings.Contains(refused.Failure.SuggestedAction, guidance) {
			t.Fatalf("unexpected refusal: %+v", refused.Failure)
		}
		if (code == "retained_world_required" || code == "storage_claim_conflict") && !strings.Contains(refused.Failure.SuggestedAction, "docs/RETAINED_WORLD_RECOVERY.md") {
			t.Fatalf("missing recovery link: %+v", refused.Failure)
		}
		if replay := create(key); replay.OperationID != receipt.OperationID || replay.Phase != "Failed" {
			t.Fatalf("replay changed refusal: %+v", replay)
		}
		if err := store.Get(ctx, serverKey, &arcade.GameServer{}); !apierrors.IsNotFound(err) {
			t.Fatalf("refusal occupied server name: %v", err)
		}
		if !reflect.DeepEqual(before, readClaim()) {
			t.Fatal("refusal changed retained claim")
		}
	}
	observeClaim := func(mutate func(*corev1.PersistentVolumeClaim) error) {
		operations.APIReader = createReadView{store, func(key client.ObjectKey, obj client.Object) error {
			if pvc, ok := obj.(*corev1.PersistentVolumeClaim); ok && key == claimKey {
				return mutate(pvc)
			}
			return nil
		}}
	}
	checkTerminating := func(key string) adminv1.Operation {
		t.Helper()
		receipt := create(key)
		advance(receipt.OperationID, "Accepted")
		observed := false
		observeClaim(func(pvc *corev1.PersistentVolumeClaim) error {
			observed = true
			now := metav1.Now()
			pvc.DeletionTimestamp = &now
			return nil
		})
		req := ctrl.Request{NamespacedName: client.ObjectKey{Namespace: original.Namespace, Name: receipt.OperationID}}
		// Install the receipt finalizer, then attempt planning.
		for range 2 {
			result, err := operations.Reconcile(ctx, req)
			if err != nil || result.RequeueAfter == 0 {
				t.Fatalf("terminating PVC did not requeue: %v, %v", result, err)
			}
		}
		operations.APIReader = store
		if !observed {
			t.Fatal("planning did not read terminating claim")
		}
		pending := &arcade.ArcadeOperation{}
		if err := store.Get(ctx, req.NamespacedName, pending); err != nil || pending.Status.Phase != arcade.OperationPhaseAccepted || pending.Status.Plan != nil || pending.Status.Failure != nil || pending.Status.Child != nil {
			t.Fatalf("terminating PVC changed receipt: %+v, %v", pending.Status, err)
		}
		if err := store.Get(ctx, serverKey, &arcade.GameServer{}); !apierrors.IsNotFound(err) {
			t.Fatalf("terminating PVC occupied name: %v", err)
		}
		return receipt
	}
	request.Storage.StorageClassName = nil
	checkRefusal(checkTerminating("plain"), "plain", "retained_world_required", "--retained-world")
	observeClaim(func(pvc *corev1.PersistentVolumeClaim) error {
		delete(pvc.Labels, platformkube.LabelDataIdentity)
		return nil
	})
	checkRefusal(create("unlabeled"), "unlabeled", "storage_claim_conflict", "different server name")
	operations.APIReader = store
	request.RetainedWorld = &adminv1.RetainedSelector{
		DecommissionOperationRef: adminv1.ExactReference{Name: world.OperationID, UID: world.OperationUID},
		SnapshotDigest:           world.SnapshotDigest,
	}
	checkRefusal(create("omitted-class"), "omitted-class", "retained_storage_conflict", "--storage-class")
	wrongClass := "different-class"
	request.Storage.StorageClassName = &wrongClass
	checkRefusal(create("wrong-class"), "wrong-class", "retained_storage_conflict", "--storage-class")
	request.Storage.StorageClassName = before.Spec.StorageClassName
	lateReattach := checkTerminating("late-reattach")
	advance(lateReattach.OperationID, "Planning")
	observeClaim(func(pvc *corev1.PersistentVolumeClaim) error {
		return apierrors.NewNotFound(corev1.Resource("persistentvolumeclaims"), pvc.Name)
	})
	checkRefusal(lateReattach, "late-reattach", "invalid_reference", "claim names and UIDs")
	checkRefusal(create("missing-claim"), "missing-claim", "invalid_reference", "claim names and UIDs")
	observeClaim(func(pvc *corev1.PersistentVolumeClaim) error {
		pvc.UID = "replacement"
		return nil
	})
	checkRefusal(create("replaced-claim"), "replaced-claim", "invalid_reference", "claim names and UIDs")
	operations.APIReader = store
	advance(create("reattach").OperationID, "Succeeded")
	reattached := &arcade.GameServer{}
	if err := store.Get(ctx, serverKey, reattached); err != nil {
		t.Fatal(err)
	}
	if reattached.Status.ObservedData == nil || len(reattached.Status.ObservedData.Claims) != 1 ||
		reattached.Status.ObservedData.Claims[0].ClaimRef.UID != string(before.UID) || !reflect.DeepEqual(before, readClaim()) {
		t.Fatal("reattach did not preserve the exact original claim")
	}

	// Freeze a fresh intent, then introduce a retained claim before the write.
	request.Name = "late"
	request.RetainedWorld = nil
	serverKey.Name = request.Name
	late := create("late")
	advance(late.OperationID, "Planning")
	prior := original.DeepCopy()
	prior.Name = request.Name
	prior.UID = "late-prior-server"
	plan, err = platformkube.Build(prior, definition)
	if err != nil {
		t.Fatal(err)
	}
	lateClaim := plan.DataClaims[0].Desired
	store.getError = func(key client.ObjectKey, obj client.Object) error {
		if _, pvc := obj.(*corev1.PersistentVolumeClaim); pvc && key == client.ObjectKeyFromObject(lateClaim) {
			return errors.New("transient PVC read failure")
		}
		return nil
	}
	lateKey := types.NamespacedName{Namespace: original.Namespace, Name: late.OperationID}
	result, err := operations.Reconcile(ctx, ctrl.Request{NamespacedName: lateKey})
	store.getError = nil
	if err == nil || result.RequeueAfter == 0 {
		t.Fatalf("transient preflight did not retry: %v, %v", result, err)
	}
	pending := &arcade.ArcadeOperation{}
	if err := store.Get(ctx, lateKey, pending); err != nil || pending.Status.Phase != arcade.OperationPhasePlanning ||
		pending.Status.Failure != nil || pending.Status.Child != nil {
		t.Fatalf("transient observation altered receipt: %+v, %v", pending.Status, err)
	}
	if err := store.Get(ctx, serverKey, &arcade.GameServer{}); !apierrors.IsNotFound(err) {
		t.Fatalf("transient observation occupied the name: %v", err)
	}
	if err := store.Client.Create(ctx, lateClaim); err != nil {
		t.Fatal(err)
	}
	refused := advance(late.OperationID, "Failed")
	if refused.Failure == nil || refused.Failure.Code != "retained_world_required" {
		t.Fatalf("late collision: %+v", refused.Failure)
	}
	if err := store.Get(ctx, serverKey, &arcade.GameServer{}); !apierrors.IsNotFound(err) {
		t.Fatalf("late collision occupied server name: %v", err)
	}

	request.Name = "fresh"
	serverKey.Name = request.Name
	fresh := create("fresh")
	advance(fresh.OperationID, "Planning")
	freshKey := client.ObjectKey{Namespace: original.Namespace, Name: fresh.OperationID}
	if _, err := operations.Reconcile(ctx, ctrl.Request{NamespacedName: freshKey}); err != nil {
		t.Fatal(err)
	}
	if _, err := native.Reconcile(ctx, ctrl.Request{NamespacedName: serverKey}); err != nil {
		t.Fatal(err)
	}
	created := &arcade.GameServer{}
	if err := store.Get(ctx, serverKey, created); err != nil {
		t.Fatal(err)
	}
	plan, err = platformkube.Build(created, definition)
	if err != nil {
		t.Fatal(err)
	}
	freshClaim := &corev1.PersistentVolumeClaim{}
	if err := store.Get(ctx, client.ObjectKeyFromObject(plan.DataClaims[0].Desired), freshClaim); err != nil {
		t.Fatal(err)
	}
	// Simulate a missed server read after Create but before journaling.
	missed := false
	operations.APIReader = createReadView{store, func(key client.ObjectKey, obj client.Object) error {
		if _, ok := obj.(*arcade.GameServer); ok && key == serverKey && !missed {
			missed = true
			return apierrors.NewNotFound(arcade.GroupVersion.WithResource("gameservers").GroupResource(), key.Name)
		}
		return nil
	}}
	running := advance(fresh.OperationID, "Running")
	operations.APIReader = store
	if !missed || running.Child == nil || running.Child.UID != string(created.UID) {
		t.Fatalf("failed to resume exact child: %+v", running)
	}
	freshClaim.Spec.VolumeName = "fresh-volume"
	if err := store.Client.Update(ctx, freshClaim); err != nil {
		t.Fatal(err)
	}
	freshClaim.Status.Phase = corev1.ClaimBound
	freshClaim.Status.Capacity = freshClaim.Spec.Resources.Requests.DeepCopy()
	if err := store.Client.Status().Update(ctx, freshClaim); err != nil {
		t.Fatal(err)
	}
	advance(fresh.OperationID, "Succeeded")
	if err := store.Get(ctx, serverKey, created); err != nil {
		t.Fatal(err)
	}
	data := created.Status.ObservedData
	if freshClaim.UID == "" || freshClaim.UID == before.UID || !reflect.DeepEqual(before, readClaim()) ||
		data == nil || data.Identity != freshClaim.Labels[platformkube.LabelDataIdentity] || data.Identity == before.Labels[platformkube.LabelDataIdentity] ||
		len(data.Claims) != 1 || data.Claims[0].ClaimRef.Name != freshClaim.Name || data.Claims[0].ClaimRef.UID != string(freshClaim.UID) {
		t.Fatal("fresh create did not use independent storage")
	}

	// Admit a separate fresh world through HTTP and simulate the default
	// class assigned by Kubernetes on the PVC alone.
	mode := storagev1.VolumeBindingWaitForFirstConsumer
	class := &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: "dynamic"}, Provisioner: "example.test/csi", VolumeBindingMode: &mode}
	if err := store.Create(ctx, class); err != nil {
		t.Fatal(err)
	}
	request.Name = "delayed"
	request.Storage.StorageClassName = nil
	serverKey.Name = request.Name
	delayed := create("delayed")
	advance(delayed.OperationID, "Running")
	stopped := &arcade.GameServer{}
	if err := store.Get(ctx, serverKey, stopped); err != nil {
		t.Fatal(err)
	}
	plan, err = platformkube.Build(stopped, definition)
	if err != nil {
		t.Fatal(err)
	}
	waitingClaim := &corev1.PersistentVolumeClaim{}
	if err := store.Get(ctx, client.ObjectKeyFromObject(plan.DataClaims[0].Desired), waitingClaim); err != nil {
		t.Fatal(err)
	}
	waitingClaim.Spec.StorageClassName = &class.Name
	if err := store.Update(ctx, waitingClaim); err != nil {
		t.Fatal(err)
	}
	waitingClaim.Status.Phase = corev1.ClaimPending
	if err := store.Status().Update(ctx, waitingClaim); err != nil {
		t.Fatal(err)
	}
	advance(delayed.OperationID, "Succeeded")
	advance(delayed.OperationID, "Succeeded") // Release the create fence.
	if err := store.Get(ctx, serverKey, stopped); err != nil || stopped.Status.Phase != arcade.PhaseStopped ||
		stopped.Status.ObservedData == nil || len(stopped.Status.ObservedData.Claims) != 1 ||
		stopped.Status.ObservedData.Claims[0].ClaimRef.UID != string(waitingClaim.UID) {
		t.Fatal("stopped create lost the exact defaulted claim")
	}
	start := admit("/v1/servers/delayed/start", "first-start", serverETag(stopped), `{"version":"v1"}`)
	advance(start.OperationID, "Planning")
	planned := &arcade.ArcadeOperation{}
	if err := store.Get(ctx, client.ObjectKey{Namespace: original.Namespace, Name: start.OperationID}, planned); err != nil ||
		planned.Status.Plan == nil || !reflect.DeepEqual(planned.Status.Plan.Data, stopped.Status.ObservedData) || !reflect.DeepEqual(before, readClaim()) {
		t.Fatal("first start did not select the pinned pending world or changed retained storage")
	}
}
