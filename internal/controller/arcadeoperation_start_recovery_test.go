// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	arcade "github.com/gobha-me/arcadectl/api/v1alpha1"
	"github.com/gobha-me/arcadectl/internal/adminauth"
	"github.com/gobha-me/arcadectl/internal/apiserver"
	"github.com/gobha-me/arcadectl/internal/catalog"
	"github.com/gobha-me/arcadectl/internal/platform/image"
	platformkube "github.com/gobha-me/arcadectl/internal/platform/kube"
	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

type recoveryTestAuthenticator struct{ expires time.Time }

func (a recoveryTestAuthenticator) Authenticate(_ context.Context, token string) (adminauth.Principal, error) {
	if token != "test-administrator" {
		return adminauth.Principal{}, adminauth.ErrUnauthorized
	}
	return adminauth.Principal{ID: "admin", CredentialID: "credential", Roles: []adminauth.Role{adminauth.RoleAdministrator}, ExpiresAt: a.expires}, nil
}

func TestArcadeOperationStartDeadlineAllowsAuthenticatedStop(t *testing.T) {
	for _, scenario := range []string{"persistent", "recovers", "stale Deployment", "stale GameServer", "missing Deployment", "unavailable Deployment", "foreign Deployment"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			server := controllerTestServer(arcade.DesiredStateStopped)
			claim := plannedBoundClaim(t, server, "world-uid")
			native, _ := newTestReconciler(t)
			kube := operationTestClient(native.Scheme, server, claim)
			native.Client, native.APIReader = kube, kube
			now := time.Unix(1_800_000_000, 0)
			r := &ArcadeOperationReconciler{Client: kube, APIReader: kube, Catalog: native.Catalog, Now: func() metav1.Time { return metav1.NewTime(now) }}
			boundary, err := apiserver.New(apiserver.Config{
				Authenticator: recoveryTestAuthenticator{expires: now.Add(time.Hour)},
				Authorizer:    apiserver.AdministratorAuthorizer{}, Audit: apiserver.NewJSONAudit(io.Discard),
				Namespace: server.Namespace, Clock: func() time.Time { return now },
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := boundary.RegisterOperations(apiserver.OperationsConfig{
				Store: apiserver.NewKubernetesReceiptStore(kube, kube), Catalog: native.Catalog.(*catalog.Catalog), Resolver: image.NewRegistryResolver(),
			}); err != nil {
				t.Fatal(err)
			}
			serverKey := client.ObjectKeyFromObject(server)
			reconcileNative := func() {
				t.Helper()
				if _, err := native.Reconcile(ctx, ctrl.Request{NamespacedName: serverKey}); err != nil {
					t.Fatal(err)
				}
			}
			request := func(method, path, key, tag string) *httptest.ResponseRecorder {
				req := httptest.NewRequest(method, path, strings.NewReader(`{"version":"v1"}`))
				req.Header.Set("Authorization", "Bearer test-administrator")
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("If-Match", tag)
				req.Header.Set("Idempotency-Key", key)
				res := httptest.NewRecorder()
				boundary.ServeHTTP(res, req)
				return res
			}
			path := "/v1/servers/" + server.Name
			submit := func(action, key, etag string) adminv1.Operation {
				t.Helper()
				res := request("POST", path+"/"+action, key, etag)
				var output adminv1.Operation
				if (res.Code != 202 && res.Code != 200) || json.Unmarshal(res.Body.Bytes(), &output) != nil {
					t.Fatalf("%s: HTTP %d: %s", action, res.Code, res.Body.String())
				}
				return output
			}

			reconcileNative()
			if got := operationTestGetServer(t, r, server); got.Status.Phase != arcade.PhaseStopped {
				t.Fatalf("initial phase = %s", got.Status.Phase)
			}
			tag := request("GET", path, "", "").Header().Get("ETag")
			started := submit("start", "start-world", tag)
			start := &arcade.ArcadeOperation{ObjectMeta: metav1.ObjectMeta{Name: started.OperationID, Namespace: server.Namespace}}
			start = operationTestPlanned(t, r, start)
			start = operationTestStep(t, r, start)
			if operationTransition(start, "Apply") == nil || operationTestGetServer(t, r, server).Spec.DesiredState != arcade.DesiredStateStopped {
				t.Fatal("start must journal before writing running intent")
			}
			start = operationTestStep(t, r, start)
			reconcileNative()
			leaseKey := types.NamespacedName{Namespace: server.Namespace, Name: platformkube.DataOperationLeaseName(start.Status.Plan.Data.Identity)}
			assertStartFence := func() {
				t.Helper()
				lease := &coordinationv1.Lease{}
				if err := kube.Get(ctx, leaseKey, lease); err != nil || !operationLeaseMatches(lease, start, server.Name, start.Status.Plan.Data.Identity) {
					t.Fatalf("expected exact start fence: %v", err)
				}
			}
			now = now.Add(20 * time.Minute)
			start = operationTestStep(t, r, start)
			if start.Status.Phase != arcade.OperationPhaseRunning || start.Status.Failure == nil || !start.Status.Failure.Retryable {
				t.Fatalf("ordinary progress past wait threshold: %#v", start.Status)
			}
			assertStartFence()
			running := operationTestGetServer(t, r, server)
			stopTag := request("GET", path, "", "").Header().Get("ETag")
			blocked := submit("stop", "stop-during-progress", stopTag)
			conflict := operationTestPlanned(t, r, &arcade.ArcadeOperation{ObjectMeta: metav1.ObjectMeta{Name: blocked.OperationID, Namespace: server.Namespace}})
			conflict = operationTestStep(t, r, conflict)
			if conflict.Status.Phase != arcade.OperationPhaseFailed || conflict.Status.Failure == nil ||
				conflict.Status.Failure.Code != "operation_conflict" || len(conflict.Status.Transitions) != 0 ||
				operationTestGetServer(t, r, server).Generation != running.Generation {
				t.Fatalf("ordinary progress authorized another writer: %#v", conflict.Status)
			}

			deployment := &appsv1.Deployment{}
			if err := kube.Get(ctx, serverKey, deployment); err != nil {
				t.Fatal(err)
			}
			deployment.Status.ObservedGeneration = deployment.Generation
			deployment.Status.Conditions = []appsv1.DeploymentCondition{{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionFalse, Reason: "ProgressDeadlineExceeded", Message: "provider-canary"}}
			if err := kube.Status().Update(ctx, deployment); err != nil {
				t.Fatal(err)
			}
			reconcileNative()
			failed := operationTestGetServer(t, r, server)
			if failed.Status.Phase != arcade.PhaseFailed || failed.Status.ObservedGeneration != failed.Generation {
				t.Fatalf("expected current native failure, got %#v", failed.Status)
			}
			switch scenario {
			case "stale Deployment", "recovers":
				if scenario == "stale Deployment" {
					deployment.Status.ObservedGeneration--
				} else {
					deployment.Status.Conditions = nil
					deployment.Status.Replicas, deployment.Status.UpdatedReplicas = 1, 1
					deployment.Status.AvailableReplicas, deployment.Status.ReadyReplicas = 1, 1
					service := &corev1.Service{}
					if err := kube.Get(ctx, serverKey, service); err != nil {
						t.Fatal(err)
					}
					service.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: "192.0.2.10"}}
					if err := kube.Status().Update(ctx, service); err != nil {
						t.Fatal(err)
					}
				}
				latest := &appsv1.Deployment{}
				if err := kube.Get(ctx, serverKey, latest); err != nil {
					t.Fatal(err)
				}
				latest.Status = deployment.Status
				if err := kube.Status().Update(ctx, latest); err != nil {
					t.Fatal(err)
				}
			case "stale GameServer":
				failed.Status.ObservedGeneration--
				if err := kube.Status().Update(ctx, failed); err != nil {
					t.Fatal(err)
				}
			case "missing Deployment":
				if err := kube.Delete(ctx, deployment); err != nil {
					t.Fatal(err)
				}
			case "foreign Deployment":
				if err := kube.Get(ctx, serverKey, deployment); err != nil {
					t.Fatal(err)
				}
				deployment.OwnerReferences[0].UID = "foreign-server"
				if err := kube.Update(ctx, deployment); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "unavailable Deployment" {
				r.APIReader = &operationFailingReader{Reader: kube, kind: "deployment", name: server.Name, nth: 1}
				if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(start)}); err == nil ||
					err.Error() != "operation reconciliation is awaiting Kubernetes API availability" {
					t.Fatalf("ambiguous observation must return a bounded retry error: %v", err)
				}
				r.APIReader = kube
				if err := kube.Get(ctx, client.ObjectKeyFromObject(start), start); err != nil {
					t.Fatal(err)
				}
			} else {
				start = operationTestStep(t, r, start)
			}
			if scenario != "persistent" {
				if start.Status.Phase != arcade.OperationPhaseRunning {
					t.Fatalf("settled without live, exact failure evidence: %#v", start.Status)
				}
				assertStartFence()
				if scenario == "recovers" {
					reconcileNative()
					start = operationTestStep(t, r, start)
					if start.Status.Phase != arcade.OperationPhaseSucceeded || start.Status.Failure != nil {
						t.Fatalf("recovered start did not succeed: %#v", start.Status)
					}
				}
				return
			}
			if start.Status.Phase != arcade.OperationPhaseFailed || start.Status.Failure == nil || start.Status.Failure.Retryable {
				t.Fatalf("persistent deadline failure did not settle: %#v", start.Status)
			}
			assertStartFence()
			reconcileNative()
			assertPhase(t, kube, serverKey, arcade.PhaseFailed, metav1.ConditionFalse, arcade.ReasonReconcileFailed)
			replay := submit("start", "start-world", tag)
			if replay.UID != started.UID || replay.OperationID != started.OperationID || replay.Phase != "Failed" ||
				replay.Failure == nil || replay.Failure.Code != "workload_progress_deadline_exceeded" ||
				!strings.Contains(replay.Failure.SuggestedAction, "server stop") || strings.Contains(fmt.Sprint(replay.Failure), "provider-canary") {
				t.Fatalf("unexpected start replay: %#v, failure=%#v", replay, replay.Failure)
			}

			stopTag = request("GET", path, "", "").Header().Get("ETag")
			stopped := submit("stop", "stop-world", stopTag)
			stop := operationTestPlanned(t, r, &arcade.ArcadeOperation{ObjectMeta: metav1.ObjectMeta{Name: stopped.OperationID, Namespace: server.Namespace}})
			if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(stop)}); err == nil {
				t.Fatal("stop must wait for the exact start receipt to release its fence")
			}
			assertStartFence()
			operationTestStep(t, r, start)
			if err := kube.Get(ctx, leaseKey, &coordinationv1.Lease{}); !apierrors.IsNotFound(err) {
				t.Fatalf("start retained its fence: %v", err)
			}
			stop = operationTestStep(t, r, stop)
			stop = operationTestStep(t, r, stop)
			reconcileNative()
			stop = operationTestStep(t, r, stop)
			if stop.Status.Phase == arcade.OperationPhaseSucceeded {
				t.Fatal("stop settled before native drain observation")
			}
			reconcileNative()
			stop = operationTestStep(t, r, stop)
			final := operationTestGetServer(t, r, server)
			if stop.Status.Phase != arcade.OperationPhaseSucceeded || final.UID != server.UID || final.Status.Phase != arcade.PhaseStopped ||
				!sameDataSelection(start.Status.Plan.Data, final.Status.ObservedData) || !sameDataSelection(stop.Status.Plan.Data, final.Status.ObservedData) {
				t.Fatalf("stop did not settle on original server and world: receipt=%#v server=%#v", stop.Status, final)
			}
			assertNoRuntime(t, kube, serverKey)
			replayed := submit("start", "start-world", tag)
			if replayed.UID != replay.UID || replayed.CompletedAt != replay.CompletedAt || replayed.Phase != replay.Phase {
				t.Fatalf("stop changed the original start receipt: %#v", replayed)
			}
			retained := &corev1.PersistentVolumeClaim{}
			if err := kube.Get(ctx, client.ObjectKeyFromObject(claim), retained); err != nil || retained.UID != claim.UID {
				t.Fatalf("retained claim changed: %v", err)
			}
		})
	}
}
