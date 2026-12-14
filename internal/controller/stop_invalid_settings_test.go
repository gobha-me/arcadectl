// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	arcade "github.com/gobha-me/arcadectl/api/v1alpha1"
	"github.com/gobha-me/arcadectl/internal/adminauth"
	"github.com/gobha-me/arcadectl/internal/apiserver"
	"github.com/gobha-me/arcadectl/internal/catalog"
	"github.com/gobha-me/arcadectl/internal/operations"
	"github.com/gobha-me/arcadectl/internal/platform/image"
	platformkube "github.com/gobha-me/arcadectl/internal/platform/kube"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

type stopTestAuthenticator struct{}

func (stopTestAuthenticator) Authenticate(_ context.Context, bearer string) (adminauth.Principal, error) {
	if bearer != "test-stop" {
		return adminauth.Principal{}, adminauth.ErrUnauthorized
	}
	return adminauth.Principal{ID: "admin", CredentialID: "test-id", Roles: []adminauth.Role{adminauth.RoleAdministrator}, ExpiresAt: time.Now().Add(time.Hour)}, nil
}

func TestAuthenticatedStopDrainsRuntimeWithStoredSettings(t *testing.T) {
	for _, invalid := range []bool{false, true} {
		t.Run(fmt.Sprintf("invalid=%t", invalid), func(t *testing.T) {
			ctx := context.Background()
			native, _ := newTestReconciler(t)
			seed := controllerTestServer(arcade.DesiredStateRunning)
			definition, err := native.Catalog.Get(seed.Spec.Game)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := platformkube.Build(seed, definition)
			if err != nil {
				t.Fatal(err)
			}
			pod := drainTestPod(seed, "running-game", plan.DataClaims[0].Desired.Name, false)
			r, placeholder, seed := newOperationTest(t, arcade.OperationServerStop, plan.Workload, plan.PlayerService, plan.Configuration, pod)
			if err := r.Delete(ctx, placeholder); err != nil {
				t.Fatal(err)
			}
			native.Client = r.Client
			server := operationTestGetServer(t, r, seed)
			originalData := server.Status.ObservedData.DeepCopy()
			originalClaim := &corev1.PersistentVolumeClaim{}
			claimKey := client.ObjectKeyFromObject(plan.DataClaims[0].Desired)
			assertObjectExists(t, r.Client, claimKey, originalClaim)
			server.Spec.Settings.Raw = []byte(`{"maxPlayers":8,"name":"test","visibility":"private"}`)
			if invalid {
				server.Spec.Settings.Raw = []byte(`{"maxPlayers":0,"name":"test","visibility":"private"}`)
			}
			server.Generation++
			if err := r.Update(ctx, server); err != nil {
				t.Fatal(err)
			}
			reconcileNative := func() {
				t.Helper()
				if _, err := native.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(server)}); err != nil {
					t.Fatal(err)
				}
			}
			if invalid {
				reconcileNative()
				assertPhase(t, r.Client, client.ObjectKeyFromObject(server), arcade.PhaseFailed, metav1.ConditionFalse, arcade.ReasonInvalidSpec)
			}
			endpoint, err := apiserver.New(apiserver.Config{Authenticator: stopTestAuthenticator{}, Authorizer: apiserver.AdministratorAuthorizer{}, Audit: apiserver.NewJSONAudit(io.Discard), Namespace: server.Namespace})
			if err != nil {
				t.Fatal(err)
			}
			if err := endpoint.RegisterOperations(apiserver.OperationsConfig{Store: apiserver.NewKubernetesReceiptStore(r.Client, r.Client), Catalog: r.Catalog.(*catalog.Catalog), Resolver: image.NewRegistryResolver()}); err != nil {
				t.Fatal(err)
			}
			const key = "stop-invalid-settings"
			etag := fmt.Sprintf("\"server:%s:%d\"", server.UID, server.Generation)
			request := func(method, path, idempotencyKey, precondition, body string, want int) *httptest.ResponseRecorder {
				t.Helper()
				req := httptest.NewRequest(method, path, strings.NewReader(body))
				req.Header.Set("Authorization", "Bearer test-stop")
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Idempotency-Key", idempotencyKey)
				if precondition == "*" {
					req.Header.Set("If-None-Match", "*")
				} else {
					req.Header.Set("If-Match", precondition)
				}
				response := httptest.NewRecorder()
				endpoint.ServeHTTP(response, req)
				if response.Code != want {
					t.Fatalf("%s %s got %d, want %d: %s", method, path, response.Code, want, response.Body)
				}
				return response
			}
			path := "/v1/servers/" + server.Name
			if invalid {
				request(http.MethodPost, path+"/start", "invalid-start", etag, `{"version":"v1"}`, 422)
				request(http.MethodPatch, path, "invalid-configure", etag, `{"version":"v1","settings":{"maxPlayers":0,"name":"test","visibility":"private"}}`, 422)
				request(http.MethodPost, "/v1/servers", "invalid-create", "*", `{"version":"v1","name":"other","game":"factorio","image":{"digest":"`+server.Spec.ImageDigest+`"},"desiredState":"Stopped","compute":{"cpuRequest":"50m","cpuLimit":"1","memoryRequest":"64Mi","memoryLimit":"256Mi"},"storage":{"size":"512Mi"},"settings":{"maxPlayers":0,"name":"test","visibility":"private"}}`, 422)
			}
			request(http.MethodPost, path+"/stop", "stale-stop", fmt.Sprintf("\"server:%s:%d\"", server.UID, server.Generation-1), `{"version":"v1"}`, 412)
			request(http.MethodPost, path+"/stop", key, etag, `{"version":"v1"}`, 202)
			name, err := operations.ReceiptName(server.Namespace, "admin", key)
			if err != nil {
				t.Fatal(err)
			}
			receipt := &arcade.ArcadeOperation{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: server.Namespace}}
			for i := 0; i < 10; i++ {
				receipt = operationTestStep(t, r, receipt)
			}
			stopped := operationTestGetServer(t, r, server)
			if receipt.Status.Phase != arcade.OperationPhaseRunning || stopped.Spec.DesiredState != arcade.DesiredStateStopped {
				t.Fatalf("stop did not reach runtime drain: phase %s, failure %#v, intent %s", receipt.Status.Phase, receipt.Status.Failure, stopped.Spec.DesiredState)
			}
			reconcileNative()
			receipt = operationTestStep(t, r, receipt)
			if receipt.Status.Phase != arcade.OperationPhaseRunning {
				t.Fatalf("stop settled while the original Pod exists: %s", receipt.Status.Phase)
			}
			if err := r.Delete(ctx, pod); err != nil {
				t.Fatal(err)
			}
			reconcileNative()
			receipt = operationTestStep(t, r, receipt)
			if receipt.Status.Phase != arcade.OperationPhaseSucceeded || !sameDataSelection(receipt.Status.Plan.Data, originalData) {
				t.Fatalf("stop did not settle with the original data: %#v", receipt.Status)
			}
			stopped = operationTestGetServer(t, r, server)
			if stopped.UID != server.UID || stopped.Generation != server.Generation+1 || string(stopped.Spec.Settings.Raw) != string(server.Spec.Settings.Raw) {
				t.Fatalf("stop changed server identity, unexpected generation, or settings: %#v", stopped)
			}
			if invalid {
				valid := meta.FindStatusCondition(stopped.Status.Conditions, arcade.ConditionSpecValid)
				ready := meta.FindStatusCondition(stopped.Status.Conditions, arcade.ConditionReady)
				response := request(http.MethodGet, path, "", "", "", 200)
				var projected adminv1.Server
				if err := json.Unmarshal(response.Body.Bytes(), &projected); err != nil {
					t.Fatal(err)
				}
				reportedInvalid := false
				for _, condition := range projected.Conditions {
					reportedInvalid = reportedInvalid || condition.Type == arcade.ConditionSpecValid && condition.Status == "False" && condition.Reason == arcade.ReasonInvalidSpec
				}
				if !reportedInvalid || projected.DesiredState != string(arcade.DesiredStateStopped) {
					t.Fatalf("server API lost stopped intent or invalid spec: %s", response.Body)
				}
				if valid == nil || valid.Reason != arcade.ReasonInvalidSpec || valid.Status != metav1.ConditionFalse || ready == nil || ready.Status != metav1.ConditionFalse {
					t.Fatalf("stop lost invalid spec or implied readiness: %#v", stopped.Status)
				}
			}
			assertNotFound(t, r.Client, client.ObjectKeyFromObject(plan.Workload), &appsv1.Deployment{})
			assertNotFound(t, r.Client, client.ObjectKeyFromObject(plan.PlayerService), &corev1.Service{})
			assertNotFound(t, r.Client, client.ObjectKeyFromObject(plan.Configuration), &corev1.ConfigMap{})
			claim := &corev1.PersistentVolumeClaim{}
			assertObjectExists(t, r.Client, claimKey, claim)
			if claim.UID != originalClaim.UID || claim.ResourceVersion != originalClaim.ResourceVersion {
				t.Fatalf("stop changed the retained claim: %#v", claim)
			}
			response := request(http.MethodPost, path+"/stop", key, etag, `{"version":"v1"}`, 200)
			var replay adminv1.Operation
			if err := json.Unmarshal(response.Body.Bytes(), &replay); err != nil {
				t.Fatal(err)
			}
			if replay.UID != string(receipt.UID) || replay.Phase != string(arcade.OperationPhaseSucceeded) {
				t.Fatalf("retry did not return the original successful receipt: %s", response.Body)
			}
		})
	}
}
