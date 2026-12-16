// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	arcade "github.com/gobha-me/arcadectl/api/v1alpha1"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// mode == "" denotes a shared dependency. "neither" checks an unrelated kind.
// This is the REVIEW-147 watch contract, including the Lease/PVC Watches.
var healthWiringFamilies = []struct {
	object client.Object
	mode   string
}{
	{&corev1.ConfigMap{}, ""},
	{&corev1.ServiceAccount{}, ""},
	{&rbacv1.Role{}, ""},
	{&rbacv1.RoleBinding{}, ""},
	{&batchv1.Job{}, ""},
	{&arcade.GameDestroy{}, "destroy"},
	{&arcade.GameServer{}, "normal"},
	{&arcade.GameBackup{}, "normal"},
	{&arcade.GameRestore{}, "normal"},
	{&arcade.ArcadeOperation{}, "normal"},
	{&appsv1.Deployment{}, "normal"},
	{&corev1.Service{}, "normal"},
	{&coordinationv1.Lease{}, "normal"},
	{&corev1.PersistentVolumeClaim{}, "normal"},
	{&corev1.Secret{}, "neither"},
}

func TestSetupHealthReadinessWiring(t *testing.T) {
	for _, mode := range []string{"normal", "destroy"} {
		for _, cancelBeforeSync := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/cancel-before-sync=%t", mode, cancelBeforeSync), func(t *testing.T) {
				manager, releaseLists, probeURL := newHealthWiringManager(t, mode)
				lifecycle, cancelLifecycle := context.WithCancel(t.Context())
				defer cancelLifecycle()

				// Exercise exactly the function called by main. The manager, cache,
				// informer synchronization and registered checker are all real.
				setupHealth(manager, lifecycle, mode)
				for _, family := range healthWiringFamilies {
					// ReaderFailOnMissingInformer means this read cannot create the
					// informer whose registration the assertion is meant to verify.
					object := family.object.DeepCopyObject().(client.Object)
					err := manager.GetCache().Get(t.Context(), client.ObjectKey{Namespace: "games", Name: "absent"}, object)
					var notStarted *cache.ErrCacheNotStarted
					var notCached *cache.ErrResourceNotCached
					if family.mode == "" || family.mode == mode {
						if !errors.As(err, &notStarted) {
							t.Errorf("%s: readiness informer for %T was not registered before cache start: %v", mode, object, err)
						}
					} else if !errors.As(err, &notCached) {
						t.Errorf("%s: inactive/unrelated informer for %T was registered: %v", mode, object, err)
					}
				}

				// Keep the HTTP server alive independently so shutdown readiness is
				// observable after cancelling the lifecycle passed to setupHealth.
				startHealthWiringManager(t, manager)
				probe := &http.Client{Timeout: 3 * time.Second}
				t.Cleanup(probe.CloseIdleConnections)
				waitForHealthWiringHTTP(t, probe, probeURL+"/healthz/healthz")
				assertHealthWiringStatus(t, probe, probeURL+"/healthz/healthz", http.StatusOK, "live before sync")
				assertHealthWiringStatus(t, probe, probeURL+"/readyz", http.StatusInternalServerError, "unsynced cache must not report ready")

				if cancelBeforeSync {
					cancelLifecycle()
					assertHealthWiringStatus(t, probe, probeURL+"/readyz", http.StatusInternalServerError, "lifecycle cancelled before sync")
				}
				releaseLists()
				syncContext, cancelSync := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancelSync()
				if !manager.GetCache().WaitForCacheSync(syncContext) {
					t.Fatal("real informer cache did not synchronize after releasing fixture lists")
				}
				if cancelBeforeSync {
					assertHealthWiringStatus(t, probe, probeURL+"/readyz/readyz", http.StatusInternalServerError, "late cache sync must not revive cancelled lifecycle")
				} else {
					assertHealthWiringStatus(t, probe, probeURL+"/readyz", http.StatusOK, "synced cache must become ready")
					assertHealthWiringStatus(t, probe, probeURL+"/readyz/readyz", http.StatusOK, "named readiness checker is registered")
					cancelLifecycle()
					assertHealthWiringStatus(t, probe, probeURL+"/readyz", http.StatusInternalServerError, "cancelled lifecycle must stop readiness")
				}
				assertHealthWiringStatus(t, probe, probeURL+"/healthz", http.StatusOK, "liveness remains independent of readiness")
			})
		}
	}
}

// Only the external API transport is a fixture: empty LISTs are gated, then
// real reflectors populate the real cache. No Kubernetes config is loaded and
// no network request leaves loopback. A static mapper avoids discovery traffic.
func newHealthWiringManager(t *testing.T, mode string) (ctrl.Manager, func(), string) {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme, appsv1.AddToScheme, batchv1.AddToScheme,
		arcade.AddToScheme, coordinationv1.AddToScheme, rbacv1.AddToScheme, storagev1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	mapper := meta.NewDefaultRESTMapper(scheme.PrioritizedVersionsAllGroups())
	resources := make(map[string]schema.GroupVersionKind)
	for _, family := range healthWiringFamilies {
		gvks, _, err := scheme.ObjectKinds(family.object)
		if err != nil {
			t.Fatal(err)
		}
		gvk := gvks[0]
		mapper.Add(gvk, meta.RESTScopeNamespace)
		plural, _ := meta.UnsafeGuessKindToResource(gvk)
		resources[plural.Resource] = gvk
	}
	lists := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(lists) }) }
	t.Cleanup(release)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(r.URL.Path, "/")
		gvk, known := resources[parts[len(parts)-1]]
		if r.Method != http.MethodGet || !known || !strings.Contains(r.URL.Path, "/namespaces/games/") {
			t.Errorf("unexpected fixture API request: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
			return
		}
		watch := r.URL.Query().Get("watch") == "true"
		initialEvents := r.URL.Query().Get("sendInitialEvents") == "true"
		if !watch || initialEvents {
			select {
			case <-lists:
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		encoder := json.NewEncoder(w)
		if !watch {
			if err := encoder.Encode(map[string]any{
				"apiVersion": gvk.GroupVersion().String(), "kind": gvk.Kind + "List",
				"metadata": map[string]string{"resourceVersion": "1"}, "items": []any{},
			}); err != nil {
				t.Errorf("encode fixture list: %v", err)
			}
			return
		}
		// Support client-go's streaming initial lists as well as LIST+WATCH.
		if initialEvents {
			if err := encoder.Encode(map[string]any{
				"type": "BOOKMARK", "object": map[string]any{
					"apiVersion": gvk.GroupVersion().String(), "kind": gvk.Kind,
					"metadata": map[string]any{"resourceVersion": "1", "annotations": map[string]string{"k8s.io/initial-events-end": "true"}},
				},
			}); err != nil {
				t.Errorf("encode fixture bookmark: %v", err)
			}
		}
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(api.Close)

	// Manager has no public API to retrieve its bound probe port. Reserve a
	// loopback port, release it, and let NewManager bind it immediately.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	options, err := managerOptionsForMode(scheme, "games", "0", address, false, mode)
	if err != nil {
		t.Fatal(err)
	}
	options.Cache.ReaderFailOnMissingInformer = true
	options.MapperProvider = func(*rest.Config, *http.Client) (meta.RESTMapper, error) { return mapper, nil }
	manager, err := ctrl.NewManager(&rest.Config{
		Host: api.URL, QPS: 100, Burst: 100,
		ContentConfig: rest.ContentConfig{ContentType: "application/json", AcceptContentTypes: "application/json"},
	}, options)
	if err != nil {
		t.Fatal(err)
	}
	return manager, release, "http://" + address
}

func startHealthWiringManager(t *testing.T, manager ctrl.Manager) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	finished := make(chan error, 1)
	go func() { finished <- manager.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-finished:
			if err != nil {
				t.Errorf("manager shutdown: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("manager did not stop")
		}
	})
}

func waitForHealthWiringHTTP(t *testing.T, probe *http.Client, url string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		response, err := probe.Get(url)
		if err == nil {
			if err := response.Body.Close(); err != nil {
				t.Fatal(err)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("manager health server did not start: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func assertHealthWiringStatus(t *testing.T, probe *http.Client, url string, want int, reason string) {
	t.Helper()
	response, err := probe.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil {
		t.Fatalf("read/close probe response: %v / %v", readErr, closeErr)
	}
	if response.StatusCode != want {
		t.Errorf("%s: GET %s status=%d want=%d body=%q", reason, url, response.StatusCode, want, body)
	}
}
