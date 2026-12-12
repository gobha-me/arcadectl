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
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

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
	checkRefusal := func(key, code, guidance string) {
		t.Helper()
		receipt := create(key)
		refused := advance(receipt.OperationID, "Failed")
		if refused.Failure == nil || refused.Failure.Retryable || refused.Failure.Code != code || !strings.Contains(refused.Failure.SuggestedAction, guidance) {
			t.Fatalf("unexpected refusal: %+v", refused.Failure)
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
	request.Storage.StorageClassName = nil
	checkRefusal("plain", "retained_world_required", "--retained-world")
	request.RetainedWorld = &adminv1.RetainedSelector{
		DecommissionOperationRef: adminv1.ExactReference{Name: world.OperationID, UID: world.OperationUID},
		SnapshotDigest:           world.SnapshotDigest,
	}
	checkRefusal("omitted-class", "retained_storage_conflict", "--storage-class")
	wrongClass := "different-class"
	request.Storage.StorageClassName = &wrongClass
	checkRefusal("wrong-class", "retained_storage_conflict", "--storage-class")
	request.Storage.StorageClassName = before.Spec.StorageClassName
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
	advance(fresh.OperationID, "Running")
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
	if freshClaim.UID == before.UID || !reflect.DeepEqual(before, readClaim()) {
		t.Fatal("fresh create did not use independent storage")
	}
}
