// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package controller

import (
	"slices"
	"testing"

	arcadev1alpha1 "github.com/gobha-me/arcadectl/api/v1alpha1"
	"github.com/gobha-me/arcadectl/internal/catalog"
	"github.com/gobha-me/arcadectl/internal/games/synthetic"
	"github.com/gobha-me/arcadectl/internal/platform/game"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	sharedPlayerPort = 65535
	sharedTCPName    = "player-game-tcp"
	sharedUDPName    = "player-game-udp"
)

func TestReconcileSharedPlayerPortRequiresBothTransportsAtOneIngress(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	server, definition := sharedPortReconcileFixture()
	gameCatalog, err := catalog.New(definition)
	if err != nil {
		t.Fatalf("register shared-port definition: %v", err)
	}
	reconciler, kubeClient := newTestReconciler(t, server)
	reconciler.Catalog = gameCatalog
	request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(server)}
	if _, err := reconciler.Reconcile(ctx, request); err != nil {
		t.Fatalf("create shared-port runtime: %v", err)
	}
	claimKey := types.NamespacedName{Namespace: server.Namespace, Name: server.Name + "-" + definition.ID + "-state"}
	markClaimBound(t, kubeClient, claimKey, resource.MustParse("10Gi"))
	deployment := &appsv1.Deployment{}
	assertObjectExists(t, kubeClient, request.NamespacedName, deployment)
	deployment.Status = appsv1.DeploymentStatus{
		ObservedGeneration: deployment.Generation,
		Replicas:           1,
		UpdatedReplicas:    1,
		AvailableReplicas:  1,
		ReadyReplicas:      1,
	}
	if err := kubeClient.Status().Update(ctx, deployment); err != nil {
		t.Fatalf("mark shared-port workload available: %v", err)
	}

	tcp := corev1.PortStatus{Port: sharedPlayerPort, Protocol: corev1.ProtocolTCP}
	udp := corev1.PortStatus{Port: sharedPlayerPort, Protocol: corev1.ProtocolUDP}
	for _, test := range []struct {
		name          string
		ingress       []corev1.LoadBalancerIngress
		phase         arcadev1alpha1.GameServerPhase
		ready         metav1.ConditionStatus
		reason        string
		wantEndpoints []arcadev1alpha1.ObservedEndpoint
	}{
		{
			name: "publish both transports at the complete ingress",
			ingress: []corev1.LoadBalancerIngress{
				{IP: "192.0.2.10", Ports: []corev1.PortStatus{tcp}},
				{IP: "192.0.2.20", Ports: []corev1.PortStatus{udp, tcp}},
			},
			phase: arcadev1alpha1.PhaseReady, ready: metav1.ConditionTrue, reason: arcadev1alpha1.ReasonReady,
			wantEndpoints: []arcadev1alpha1.ObservedEndpoint{
				{Name: sharedTCPName, Protocol: "TCP", Address: "192.0.2.20", Port: sharedPlayerPort},
				{Name: sharedUDPName, Protocol: "UDP", Address: "192.0.2.20", Port: sharedPlayerPort},
			},
		},
		{
			name: "withdraw endpoints when transports report at different addresses",
			ingress: []corev1.LoadBalancerIngress{
				{IP: "192.0.2.10", Ports: []corev1.PortStatus{tcp}},
				{IP: "192.0.2.20", Ports: []corev1.PortStatus{udp}},
			},
			phase: arcadev1alpha1.PhaseStarting, ready: metav1.ConditionFalse, reason: arcadev1alpha1.ReasonPlayerEndpointPending,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := &corev1.Service{}
			assertObjectExists(t, kubeClient, request.NamespacedName, service)
			service.Status.LoadBalancer.Ingress = test.ingress
			if err := kubeClient.Status().Update(ctx, service); err != nil {
				t.Fatalf("report ingress ports: %v", err)
			}
			if _, err := reconciler.Reconcile(ctx, request); err != nil {
				t.Fatalf("observe shared-port ingress: %v", err)
			}
			assertPhase(t, kubeClient, request.NamespacedName, test.phase, test.ready, test.reason)
			stored := &arcadev1alpha1.GameServer{}
			assertObjectExists(t, kubeClient, request.NamespacedName, stored)
			if !slices.Equal(stored.Status.Endpoints, test.wantEndpoints) {
				t.Errorf("status endpoints = %+v, want %+v", stored.Status.Endpoints, test.wantEndpoints)
			}
		})
	}
}

func TestReconcileRejectsInvalidSharedPortDefinitionBeforeResourceCreation(t *testing.T) {
	t.Parallel()

	for _, endpoint := range []game.Endpoint{
		{Name: "shadow-tcp", Protocol: game.ProtocolTCP, ContainerPort: sharedPlayerPort, Scope: game.ScopeAdmin},
		{Name: "shadow-udp", Protocol: game.ProtocolUDP, ContainerPort: sharedPlayerPort, Scope: game.ScopeInternal},
		{Name: "admin-console-ui", Protocol: game.ProtocolTCP, ContainerPort: sharedPlayerPort - 2, Scope: game.ScopeAdmin},
	} {
		t.Run(endpoint.Name, func(t *testing.T) {
			server, definition := sharedPortReconcileFixture()
			definition.Endpoints = append(definition.Endpoints, endpoint)
			reconciler, kubeClient := newTestReconciler(t, server)
			// Supply the invalid definition directly to exercise the planner's validation through Reconcile.
			reconciler.Catalog = fixedCatalog{definition: definition}
			request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(server)}
			if _, err := reconciler.Reconcile(t.Context(), request); err != nil {
				t.Fatalf("Reconcile() error = %v, want status-only invalid spec", err)
			}
			assertPhase(t, kubeClient, request.NamespacedName, arcadev1alpha1.PhaseFailed, metav1.ConditionFalse, arcadev1alpha1.ReasonInvalidSpec)
			assertCondition(t, kubeClient, request.NamespacedName, arcadev1alpha1.ConditionSpecValid, metav1.ConditionFalse, arcadev1alpha1.ReasonInvalidSpec)
			assertListLength(t, kubeClient, &corev1.PersistentVolumeClaimList{}, 0)
			assertListLength(t, kubeClient, &corev1.ConfigMapList{}, 0)
			assertListLength(t, kubeClient, &appsv1.DeploymentList{}, 0)
			assertListLength(t, kubeClient, &corev1.ServiceList{}, 0)
		})
	}
}

func sharedPortReconcileFixture() (*arcadev1alpha1.GameServer, game.Definition) {
	definition := synthetic.Definition()
	definition.Endpoints = []game.Endpoint{
		{Name: sharedTCPName, Protocol: game.ProtocolTCP, ContainerPort: sharedPlayerPort, Scope: game.ScopePlayer},
		{Name: sharedUDPName, Protocol: game.ProtocolUDP, ContainerPort: sharedPlayerPort, Scope: game.ScopePlayer},
		{Name: "admin", Protocol: game.ProtocolTCP, ContainerPort: sharedPlayerPort - 1, Scope: game.ScopeAdmin},
	}
	definition.ReadinessEndpoint = sharedTCPName
	server := controllerTestServer(arcadev1alpha1.DesiredStateRunning)
	server.Name, server.Spec.Game = "shared-port", definition.ID
	server.Spec.Settings.Raw = []byte(`{}`)
	return server, definition
}
