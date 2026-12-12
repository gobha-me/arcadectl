// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	arcadev1 "github.com/gobha-me/arcadectl/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestAuthenticatedServerEndpointsRequireCurrentReady(t *testing.T) {
	ctx := context.Background()
	server := operationTestServer(t)
	server.Spec.DesiredState = arcadev1.DesiredStateRunning
	server.Status.Phase = arcadev1.PhaseReady
	server.Status.ObservedGeneration = server.Generation
	ready := metav1.Condition{Type: arcadev1.ConditionReady, Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: server.Generation}
	server.Status.Conditions = []metav1.Condition{ready}
	endpoint := arcadev1.ObservedEndpoint{Name: "game", Protocol: "UDP", Address: "192.0.2.1", Port: 34197}
	server.Status.Endpoints = []arcadev1.ObservedEndpoint{endpoint}
	boundary, store, _, _ := operationFixture(t, server)

	detail := "/v1/servers/" + server.Name
	check := func(t *testing.T, boundary *Server, expected *arcadev1.GameServer, publish bool) {
		t.Helper()
		for _, path := range []string{detail, "/v1/servers"} {
			t.Run(path, func(t *testing.T) {
				response := operationHTTP(boundary, http.MethodGet, path, "", "", "")
				if response.Code != http.StatusOK {
					t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
				}
				var got adminv1.Server
				if path == detail {
					if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
						t.Fatal(err)
					}
				} else {
					var list adminv1.ServerList
					if err := json.Unmarshal(response.Body.Bytes(), &list); err != nil {
						t.Fatal(err)
					}
					if list.Version != "v1" || len(list.Items) != 1 {
						t.Fatalf("unexpected server list: %+v", list)
					}
					got = list.Items[0]
				}
				if got.Version != "v1" || got.Name != expected.Name || got.Generation != expected.Generation ||
					got.ObservedGeneration != expected.Status.ObservedGeneration || got.DesiredState != string(expected.Spec.DesiredState) {
					t.Errorf("unexpected server identity or generations: %+v", got)
				}
				if len(got.Conditions) != len(expected.Status.Conditions) {
					t.Errorf("unexpected conditions: %+v", got.Conditions)
				} else if len(got.Conditions) > 0 {
					want := expected.Status.Conditions[0]
					if condition := got.Conditions[0]; condition.Type != want.Type || condition.Status != string(want.Status) || condition.ObservedGeneration != want.ObservedGeneration {
						t.Errorf("unexpected readiness evidence: %+v", condition)
					}
				}
				if publish {
					if len(got.Endpoints) != 1 || got.Endpoints[0] != (adminv1.Endpoint{
						Name: endpoint.Name, Protocol: endpoint.Protocol, Address: endpoint.Address, Port: endpoint.Port,
					}) {
						t.Errorf("expected the exact current endpoint, got %+v", got.Endpoints)
					}
				} else if got.Endpoints == nil || len(got.Endpoints) != 0 {
					t.Errorf("expected an empty endpoints array, got %s", response.Body.String())
				}
			})
		}
	}

	t.Run("stop before status refresh", func(t *testing.T) {
		read := operationHTTP(boundary, http.MethodGet, detail, "", "", "")
		stop := operationHTTP(boundary, http.MethodPost, detail+"/stop", "stop-key", read.Header().Get("ETag"), `{"version":"v1"}`)
		if stop.Code != http.StatusAccepted {
			t.Fatalf("stop status=%d body=%s", stop.Code, stop.Body.String())
		}

		// Model the receipt controller's spec write. The fake client needs an
		// explicit generation bump to match the Kubernetes API server.
		stopped := server.DeepCopy()
		patch := client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"generation":5},"spec":{"desiredState":"Stopped"}}`))
		if err := store.Client.Patch(ctx, stopped, patch); err != nil {
			t.Fatal(err)
		}
		if stopped.Generation != server.Generation+1 || stopped.Spec.DesiredState != arcadev1.DesiredStateStopped ||
			stopped.Status.ObservedGeneration != server.Generation || len(stopped.Status.Endpoints) != 1 {
			t.Fatalf("expected the stop write with the old status still present: %+v", stopped)
		}
		check(t, boundary, stopped, false)
	})

	for _, tc := range []struct {
		name             string
		statusGeneration int64
		readyGeneration  int64
		readyStatus      metav1.ConditionStatus
		publish          bool
	}{
		{name: "stale status", statusGeneration: 3, readyGeneration: 4, readyStatus: metav1.ConditionTrue},
		{name: "stale Ready", statusGeneration: 4, readyGeneration: 3, readyStatus: metav1.ConditionTrue},
		{name: "missing Ready", statusGeneration: 4},
		{name: "false Ready", statusGeneration: 4, readyGeneration: 4, readyStatus: metav1.ConditionFalse},
		{name: "unknown Ready", statusGeneration: 4, readyGeneration: 4, readyStatus: metav1.ConditionUnknown},
		{name: "current Ready", statusGeneration: 4, readyGeneration: 4, readyStatus: metav1.ConditionTrue, publish: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := server.DeepCopy()
			input.Status.ObservedGeneration = tc.statusGeneration
			input.Status.Conditions = nil
			if tc.readyStatus != "" {
				condition := ready
				condition.ObservedGeneration = tc.readyGeneration
				condition.Status = tc.readyStatus
				input.Status.Conditions = []metav1.Condition{condition}
			}
			boundary, _, _, _ := operationFixture(t, input)
			check(t, boundary, input, tc.publish)
		})
	}
}
