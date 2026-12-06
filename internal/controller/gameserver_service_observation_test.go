// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package controller

import (
	"context"
	"errors"
	"slices"
	"testing"

	arcade "github.com/gobha-me/arcadectl/api/v1alpha1"
	"github.com/gobha-me/arcadectl/internal/games/factorio"
	platformkube "github.com/gobha-me/arcadectl/internal/platform/kube"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const originalPlayerAddress = "192.0.2.40"

func TestReconcileWithdrawnLivePlayerIngressWithStaleCache(t *testing.T) {
	t.Parallel()
	r, live, cache, request := readyPlayerServiceFixture(t)
	key := request.NamespacedName
	claimKey := client.ObjectKey{Namespace: key.Namespace, Name: "factory-factorio-world"}
	beforeDeployment := &appsv1.Deployment{}
	beforeClaim := &corev1.PersistentVolumeClaim{}
	assertObjectExists(t, live, key, beforeDeployment)
	assertObjectExists(t, live, claimKey, beforeClaim)

	service := &corev1.Service{}
	assertObjectExists(t, live, key, service)
	service.Status.LoadBalancer.Ingress = nil
	if err := live.Status().Update(t.Context(), service); err != nil {
		t.Fatalf("withdraw live ingress: %v", err)
	}
	if _, err := r.Reconcile(t.Context(), request); err != nil {
		t.Fatalf("reconcile withdrawn ingress: %v", err)
	}
	assertPlayerServiceEndpoints(t, live, key)
	assertPhase(t, live, key, arcade.PhaseStarting, metav1.ConditionFalse, arcade.ReasonPlayerEndpointPending)
	assertCondition(t, live, key, arcade.ConditionNetworkReady, metav1.ConditionFalse, arcade.ReasonPlayerEndpointPending)
	assertCondition(t, live, key, arcade.ConditionWorkloadReady, metav1.ConditionTrue, arcade.ReasonWorkloadAvailable)
	assertCondition(t, live, key, arcade.ConditionStorageReady, metav1.ConditionTrue, arcade.ReasonClaimsReady)

	assertObjectExists(t, live, key, service)
	if service.UID != cache.service.UID || len(service.Status.LoadBalancer.Ingress) != 0 {
		t.Fatalf("Service after ingress withdrawal = UID %q, ingress %v", service.UID, service.Status.LoadBalancer.Ingress)
	}
	const recoveredAddress = "factory.example.test"
	service.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{
		Hostname: recoveredAddress,
		Ports:    []corev1.PortStatus{{Port: 34197, Protocol: corev1.ProtocolUDP}},
	}}
	if err := live.Status().Update(t.Context(), service); err != nil {
		t.Fatalf("restore live ingress: %v", err)
	}
	if _, err := r.Reconcile(t.Context(), request); err != nil {
		t.Fatalf("reconcile restored ingress: %v", err)
	}
	assertPhase(t, live, key, arcade.PhaseReady, metav1.ConditionTrue, arcade.ReasonReady)
	assertCondition(t, live, key, arcade.ConditionNetworkReady, metav1.ConditionTrue, arcade.ReasonPlayerEndpointReady)
	assertPlayerServiceEndpoints(t, live, key, arcade.ObservedEndpoint{
		Name: "game", Protocol: "UDP", Address: recoveredAddress, Port: 34197,
	})
	assertObjectExists(t, live, key, service)
	if service.UID != cache.service.UID {
		t.Fatalf("Service UID after recovery = %q, want %q", service.UID, cache.service.UID)
	}
	deployment := &appsv1.Deployment{}
	claim := &corev1.PersistentVolumeClaim{}
	assertObjectExists(t, live, key, deployment)
	assertObjectExists(t, live, claimKey, claim)
	if deployment.UID != beforeDeployment.UID || deployment.Generation != beforeDeployment.Generation {
		t.Fatalf("Deployment after networking recovery = UID %q, generation %d, want UID %q, generation %d",
			deployment.UID, deployment.Generation, beforeDeployment.UID, beforeDeployment.Generation)
	}
	if claim.UID != beforeClaim.UID || claim.Spec.VolumeName != beforeClaim.Spec.VolumeName {
		t.Fatalf("retained claim after networking recovery = UID %q, volume %q, want UID %q, volume %q",
			claim.UID, claim.Spec.VolumeName, beforeClaim.UID, beforeClaim.Spec.VolumeName)
	}
}

func TestReconcileUnusableAppliedPlayerServiceClearsEndpoints(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		observe func(*corev1.Service) error
	}{
		{name: "missing", observe: func(service *corev1.Service) error {
			return apierrors.NewNotFound(corev1.Resource("services"), service.Name)
		}},
		{name: "read error", observe: func(*corev1.Service) error {
			return errors.New("live Service read unavailable")
		}},
		{name: "replacement with same owner", observe: func(service *corev1.Service) error {
			service.UID = "replacement-player-service-uid"
			return nil
		}},
		{name: "same UID with different controller", observe: func(service *corev1.Service) error {
			service.OwnerReferences[0].UID = "different-server-uid"
			return nil
		}},
		{name: "matching owner no longer controls Service", observe: func(service *corev1.Service) error {
			service.OwnerReferences[0].Controller = nil
			return nil
		}},
		{name: "terminating with valid ingress", observe: func(service *corev1.Service) error {
			now := metav1.Now()
			service.DeletionTimestamp = &now
			return nil
		}},
		{name: "certified port missing", observe: func(service *corev1.Service) error {
			service.Spec.Ports[0].Name = "other"
			return nil
		}},
		{name: "public port drift", observe: func(service *corev1.Service) error {
			service.Spec.Ports[0].Port++
			return nil
		}},
		{name: "protocol drift", observe: func(service *corev1.Service) error {
			service.Spec.Ports[0].Protocol = corev1.ProtocolTCP
			return nil
		}},
		{name: "target port drift", observe: func(service *corev1.Service) error {
			service.Spec.Ports[0].TargetPort = intstr.FromInt32(34198)
			return nil
		}},
		{name: "selector drift", observe: func(service *corev1.Service) error {
			service.Spec.Selector = map[string]string{"app.kubernetes.io/instance": "different-server"}
			return nil
		}},
		{name: "selector missing", observe: func(service *corev1.Service) error {
			service.Spec.Selector = nil
			return nil
		}},
		{name: "additional selector requirement", observe: func(service *corev1.Service) error {
			service.Spec.Selector["routing.example.test/role"] = "other"
			return nil
		}},
		{name: "Service type drift with valid ingress", observe: func(service *corev1.Service) error {
			service.Spec.Type = corev1.ServiceTypeClusterIP
			return nil
		}},
		{name: "only ineligible ingress addresses", observe: func(service *corev1.Service) error {
			service.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{
				{IP: "127.0.0.1"}, {IP: "0.0.0.0"}, {Hostname: "Invalid_Host"},
			}
			return nil
		}},
		{name: "provider reports wrong protocol", observe: func(service *corev1.Service) error {
			service.Status.LoadBalancer.Ingress[0].Ports = []corev1.PortStatus{{
				Port: 34197, Protocol: corev1.ProtocolTCP,
			}}
			return nil
		}},
		{name: "provider ingress port error", observe: func(service *corev1.Service) error {
			failure := "UnsupportedProtocol"
			service.Status.LoadBalancer.Ingress[0].Ports = []corev1.PortStatus{{
				Port: 34197, Protocol: corev1.ProtocolUDP, Error: &failure,
			}}
			return nil
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, live, cache, request := readyPlayerServiceFixture(t)
			readback := &playerServiceReadback{Reader: live, cache: cache, observe: tt.observe}
			r.APIReader = readback
			// A failed live observation may use the reconcile error path, but
			// that status must still revoke the previously published endpoint.
			_, _ = r.Reconcile(t.Context(), request)
			if !readback.observed {
				t.Error("the player Service was not read live after Apply")
			}
			server := assertPlayerServiceEndpoints(t, live, request.NamespacedName)
			for _, kind := range []string{arcade.ConditionReady, arcade.ConditionNetworkReady} {
				condition := meta.FindStatusCondition(server.Status.Conditions, kind)
				if condition == nil || condition.Status != metav1.ConditionFalse || condition.ObservedGeneration != server.Generation {
					t.Errorf("%s condition = %#v, want False for generation %d", kind, condition, server.Generation)
				}
			}
		})
	}
}

func TestReconcilePlayerServiceApplyCannotUpdateConcurrentReplacement(t *testing.T) {
	t.Parallel()
	r, live, cache, request := readyPlayerServiceFixture(t)
	key := request.NamespacedName
	var replacementVersion string
	const replacementUID = "replacement-player-service-uid"
	cache.beforeApply = func(ctx context.Context) {
		original := &corev1.Service{}
		assertObjectExists(t, live, key, original)
		if err := live.Delete(ctx, original); err != nil {
			t.Fatalf("remove original player Service before Apply: %v", err)
		}
		replacement := original.DeepCopy()
		replacement.UID = replacementUID
		replacement.ResourceVersion = ""
		if err := live.Create(ctx, replacement); err != nil {
			t.Fatalf("create replacement player Service: %v", err)
		}
		replacement.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: "192.0.2.41"}}
		if err := live.Status().Update(ctx, replacement); err != nil {
			t.Fatalf("publish replacement player Service ingress: %v", err)
		}
		replacementVersion = replacement.ResourceVersion
	}

	if _, err := r.Reconcile(t.Context(), request); err == nil {
		t.Error("reconcile accepted Apply against a replacement Service")
	}
	assertPlayerServiceEndpoints(t, live, key)
	assertCondition(t, live, key, arcade.ConditionNetworkReady, metav1.ConditionFalse, arcade.ReasonNetworkOperationFailed)
	if replacementVersion == "" {
		t.Fatal("replacement was never created during Service Apply")
	}
	replacement := &corev1.Service{}
	assertObjectExists(t, live, key, replacement)
	if replacement.UID != replacementUID || replacement.ResourceVersion != replacementVersion {
		t.Fatalf("replacement Service after Apply has UID %q and resourceVersion %q, want %q and %q",
			replacement.UID, replacement.ResourceVersion, replacementUID, replacementVersion)
	}
}

// The cached preflight can still see the original owner after the live
// Service's controller changes. A live UID match alone cannot authorize Apply.
func TestReconcilePlayerServiceLiveOwnerChangeBeforeApply(t *testing.T) {
	t.Parallel()
	r, live, cache, request := readyPlayerServiceFixture(t)
	key := request.NamespacedName
	service := &corev1.Service{}
	assertObjectExists(t, live, key, service)
	const foreignOwnerUID = "different-server-uid"
	service.OwnerReferences[0].UID = foreignOwnerUID
	if err := live.Update(t.Context(), service); err != nil {
		t.Fatalf("change live Service owner: %v", err)
	}
	beforeVersion := service.ResourceVersion
	if service.UID != cache.service.UID {
		t.Fatal("fixture changed Service identity instead of ownership")
	}
	applyAttempted := false
	cache.beforeApply = func(context.Context) { applyAttempted = true }

	if _, err := r.Reconcile(t.Context(), request); err == nil {
		t.Error("reconcile accepted a Service controlled by another GameServer")
	}
	if applyAttempted {
		t.Error("reconcile attempted to apply a Service not controlled by this GameServer")
	}
	assertPlayerServiceEndpoints(t, live, key)
	assertCondition(t, live, key, arcade.ConditionNetworkReady, metav1.ConditionFalse, arcade.ReasonNetworkOperationFailed)
	assertPhase(t, live, key, arcade.PhaseFailed, metav1.ConditionFalse, arcade.ReasonReconcileFailed)

	after := &corev1.Service{}
	assertObjectExists(t, live, key, after)
	owner := metav1.GetControllerOf(after)
	if after.UID != service.UID || after.ResourceVersion != beforeVersion || owner == nil || owner.UID != foreignOwnerUID {
		t.Fatalf("foreign Service changed: UID %q, resourceVersion %q, owner %v", after.UID, after.ResourceVersion, owner)
	}
}

func TestReconcilePlayerServiceInitialLiveReadFailureClearsEndpoints(t *testing.T) {
	t.Parallel()
	r, live, cache, request := readyPlayerServiceFixture(t)
	key := request.NamespacedName
	before := &corev1.Service{}
	assertObjectExists(t, live, key, before)
	reader := &playerServiceInitialReadFailure{Reader: live, key: key}
	r.APIReader = reader

	if _, err := r.Reconcile(t.Context(), request); err == nil {
		t.Error("reconcile accepted an unavailable live Service read")
	}
	if !reader.attempted {
		t.Error("the initial player Service read did not use the live API")
	}
	if cache.applied {
		t.Error("reconcile applied a Service without a successful live observation")
	}
	assertPlayerServiceEndpoints(t, live, key)
	assertCondition(t, live, key, arcade.ConditionNetworkReady, metav1.ConditionFalse, arcade.ReasonNetworkOperationFailed)
	assertPhase(t, live, key, arcade.PhaseFailed, metav1.ConditionFalse, arcade.ReasonReconcileFailed)

	after := &corev1.Service{}
	assertObjectExists(t, live, key, after)
	if after.UID != before.UID || after.ResourceVersion != before.ResourceVersion {
		t.Fatalf("Service changed despite live read failure: UID %q, resourceVersion %q; want %q, %q",
			after.UID, after.ResourceVersion, before.UID, before.ResourceVersion)
	}

	r.APIReader = live
	if _, err := r.Reconcile(t.Context(), request); err != nil {
		t.Fatalf("reconcile after live read recovers: %v", err)
	}
	assertPhase(t, live, key, arcade.PhaseReady, metav1.ConditionTrue, arcade.ReasonReady)
	assertPlayerServiceEndpoints(t, live, key, arcade.ObservedEndpoint{
		Name: "game", Protocol: "UDP", Address: originalPlayerAddress, Port: 34197,
	})
}

func TestReconcileMissingLivePlayerServiceDoesNotReuseCachedIngress(t *testing.T) {
	t.Parallel()
	r, live, cache, request := readyPlayerServiceFixture(t)
	key := request.NamespacedName
	service := &corev1.Service{}
	assertObjectExists(t, live, key, service)
	if err := live.Delete(t.Context(), service); err != nil {
		t.Fatalf("remove live player Service: %v", err)
	}
	// The manager still sees the old owned Service with a certified ingress,
	// but only the newly created Service can establish player readiness.
	if _, err := r.Reconcile(t.Context(), request); err != nil {
		t.Fatalf("reconcile missing live player Service: %v", err)
	}
	assertPlayerServiceEndpoints(t, live, key)
	assertPhase(t, live, key, arcade.PhaseStarting, metav1.ConditionFalse, arcade.ReasonPlayerEndpointPending)
	assertCondition(t, live, key, arcade.ConditionNetworkReady, metav1.ConditionFalse, arcade.ReasonPlayerEndpointPending)
	assertCondition(t, live, key, arcade.ConditionWorkloadReady, metav1.ConditionTrue, arcade.ReasonWorkloadAvailable)
	assertCondition(t, live, key, arcade.ConditionStorageReady, metav1.ConditionTrue, arcade.ReasonClaimsReady)

	if cache.applied {
		t.Error("reconcile applied the missing Service instead of creating it")
	}
	recreated := &corev1.Service{}
	assertObjectExists(t, live, key, recreated)
	if len(recreated.Status.LoadBalancer.Ingress) != 0 {
		t.Fatalf("recreated Service unexpectedly has ingress: %v", recreated.Status.LoadBalancer.Ingress)
	}
}

// A cache miss must not cause an attempted create when the current live Service
// already exists and has eligible ingress.
func TestReconcilePlayerServiceCacheMissWithLiveIngress(t *testing.T) {
	t.Parallel()
	r, live, cache, request := readyPlayerServiceFixture(t)
	key := request.NamespacedName
	cache.missing = true
	service := &corev1.Service{}
	assertObjectExists(t, live, key, service)
	const currentAddress = "192.0.2.42"
	service.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: currentAddress}}
	if err := live.Status().Update(t.Context(), service); err != nil {
		t.Fatalf("update live ingress: %v", err)
	}

	if _, err := r.Reconcile(t.Context(), request); err != nil {
		t.Fatalf("reconcile with cached Service missing: %v", err)
	}
	if !cache.applied {
		t.Error("reconcile did not apply the existing live player Service")
	}
	assertPhase(t, live, key, arcade.PhaseReady, metav1.ConditionTrue, arcade.ReasonReady)
	assertCondition(t, live, key, arcade.ConditionNetworkReady, metav1.ConditionTrue, arcade.ReasonPlayerEndpointReady)
	assertPlayerServiceEndpoints(t, live, key, arcade.ObservedEndpoint{
		Name: "game", Protocol: "UDP", Address: currentAddress, Port: 34197,
	})
	assertObjectExists(t, live, key, service)
	if service.UID != cache.service.UID {
		t.Fatalf("live Service UID = %q, want %q", service.UID, cache.service.UID)
	}
}

func TestReconcilePlayerServiceDisappearsBeforeApply(t *testing.T) {
	t.Parallel()
	r, live, cache, request := readyPlayerServiceFixture(t)
	key := request.NamespacedName
	deleted := false
	cache.beforeApply = func(ctx context.Context) {
		service := &corev1.Service{}
		assertObjectExists(t, live, key, service)
		if err := live.Delete(ctx, service); err != nil {
			t.Fatalf("delete player Service before Apply: %v", err)
		}
		deleted = true
	}

	if _, err := r.Reconcile(t.Context(), request); err == nil {
		t.Error("reconcile accepted Apply after the observed player Service disappeared")
	}
	if !deleted {
		t.Fatal("fixture did not delete the Service during Apply")
	}
	assertPlayerServiceEndpoints(t, live, key)
	assertCondition(t, live, key, arcade.ConditionNetworkReady, metav1.ConditionFalse, arcade.ReasonNetworkOperationFailed)
	assertPhase(t, live, key, arcade.PhaseFailed, metav1.ConditionFalse, arcade.ReasonReconcileFailed)
	if err := live.Get(t.Context(), key, &corev1.Service{}); !apierrors.IsNotFound(err) {
		t.Fatalf("Service after failed Apply: want NotFound, got %v", err)
	}

	cache.beforeApply = nil
	if _, err := r.Reconcile(t.Context(), request); err != nil {
		t.Fatalf("reconcile after player Service disappeared: %v", err)
	}
	assertPlayerServiceEndpoints(t, live, key)
	assertPhase(t, live, key, arcade.PhaseStarting, metav1.ConditionFalse, arcade.ReasonPlayerEndpointPending)
	assertCondition(t, live, key, arcade.ConditionNetworkReady, metav1.ConditionFalse, arcade.ReasonPlayerEndpointPending)
	assertCondition(t, live, key, arcade.ConditionWorkloadReady, metav1.ConditionTrue, arcade.ReasonWorkloadAvailable)
	assertCondition(t, live, key, arcade.ConditionStorageReady, metav1.ConditionTrue, arcade.ReasonClaimsReady)
}

type playerServiceInitialReadFailure struct {
	client.Reader
	key       client.ObjectKey
	attempted bool
}

func (r *playerServiceInitialReadFailure) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*corev1.Service); ok && key == r.key {
		r.attempted = true
		return errors.New("live Service observation unavailable")
	}
	return r.Reader.Get(ctx, key, obj, opts...)
}

// The manager keeps one frozen Service while writes and uncached reads use
// the backing API. Other objects continue to use the backing API directly.
type playerServiceCache struct {
	client.Client
	service     *corev1.Service
	missing     bool
	beforeApply func(context.Context)
	applied     bool
}

func (c *playerServiceCache) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if service, ok := obj.(*corev1.Service); ok && key == client.ObjectKeyFromObject(c.service) {
		if c.missing {
			return apierrors.NewNotFound(corev1.Resource("services"), key.Name)
		}
		*service = *c.service.DeepCopy()
		return nil
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func (c *playerServiceCache) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	_, isService := obj.(*corev1.Service)
	isPlayerApply := isService && client.ObjectKeyFromObject(obj) == client.ObjectKeyFromObject(c.service) && patch.Type() == types.ApplyPatchType
	if isPlayerApply && c.beforeApply != nil {
		c.beforeApply(ctx)
	}
	if err := c.Client.Patch(ctx, obj, patch, opts...); err != nil {
		return err
	}
	if isPlayerApply {
		c.applied = true
	}
	return nil
}

// Inject the concurrent change or read failure only after a successful Apply.
type playerServiceReadback struct {
	client.Reader
	cache    *playerServiceCache
	observe  func(*corev1.Service) error
	observed bool
}

func (r *playerServiceReadback) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if err := r.Reader.Get(ctx, key, obj, opts...); err != nil {
		return err
	}
	if service, ok := obj.(*corev1.Service); ok && key == client.ObjectKeyFromObject(r.cache.service) && r.cache.applied {
		r.observed = true
		return r.observe(service)
	}
	return nil
}

func readyPlayerServiceFixture(t *testing.T) (*GameServerReconciler, client.Client, *playerServiceCache, ctrl.Request) {
	t.Helper()
	server := controllerTestServer(arcade.DesiredStateRunning)
	plan, err := platformkube.Build(server, factorio.Definition())
	if err != nil {
		t.Fatalf("build ready Service fixture: %v", err)
	}
	deployment := plan.Workload.DeepCopy()
	deployment.UID, deployment.Generation = "original-deployment-uid", 1
	deployment.Status = appsv1.DeploymentStatus{
		ObservedGeneration: 1, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1,
	}
	service := plan.PlayerService.DeepCopy()
	const serviceUID = "original-player-service-uid"
	service.UID = serviceUID
	service.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: originalPlayerAddress}}
	claim := plannedBoundClaim(t, server, "original-world-uid")
	r, live := newTestReconciler(t, server, deployment, service, plan.Configuration, claim)
	r.APIReader = live
	request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(server)}
	if _, err := r.Reconcile(t.Context(), request); err != nil {
		t.Fatalf("reconcile initially ready server: %v", err)
	}
	assertPhase(t, live, request.NamespacedName, arcade.PhaseReady, metav1.ConditionTrue, arcade.ReasonReady)
	assertPlayerServiceEndpoints(t, live, request.NamespacedName, arcade.ObservedEndpoint{
		Name: "game", Protocol: "UDP", Address: originalPlayerAddress, Port: 34197,
	})
	assertObjectExists(t, live, request.NamespacedName, service)
	if service.UID != serviceUID {
		t.Fatalf("ready Service UID = %q, want %q", service.UID, serviceUID)
	}
	cache := &playerServiceCache{Client: live, service: service.DeepCopy()}
	r.Client = cache
	return r, live, cache, request
}

func assertPlayerServiceEndpoints(t *testing.T, live client.Client, key client.ObjectKey, want ...arcade.ObservedEndpoint) *arcade.GameServer {
	t.Helper()
	server := &arcade.GameServer{}
	assertObjectExists(t, live, key, server)
	if server.Status.ObservedGeneration != server.Generation || !slices.Equal(server.Status.Endpoints, want) {
		t.Fatalf("endpoints = %+v at observed generation %d, want %+v at generation %d",
			server.Status.Endpoints, server.Status.ObservedGeneration, want, server.Generation)
	}
	return server
}
