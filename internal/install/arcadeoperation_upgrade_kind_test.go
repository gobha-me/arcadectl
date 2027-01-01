//go:build kindapi

// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	arcade "github.com/gobha-me/arcadectl/api/v1alpha1"
	"github.com/google/uuid"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/kind/pkg/cluster"
)

// This proof owns its Kind control plane and installs only the CRD and inert receipts.
func TestKindArcadeOperationSchemaUpgrade(t *testing.T) {
	old, upgraded := operationUpgradeSchemas(t)
	fixtures := operationUpgradeReceipts(t)
	kube := operationUpgradeKindClient(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	strict := client.FieldValidation(metav1.FieldValidationStrict)
	if err := kube.Create(ctx, old, strict); err != nil {
		t.Fatalf("install old CRD: %v", err)
	}
	installed := &apiextensionsv1.CustomResourceDefinition{}
	key := client.ObjectKeyFromObject(old)
	if err := wait.PollUntilContextTimeout(ctx, 200*time.Millisecond, 30*time.Second, true, func(ctx context.Context) (bool, error) {
		if err := kube.Get(ctx, key, installed); err != nil {
			return false, err
		}
		return slices.ContainsFunc(installed.Status.Conditions, func(condition apiextensionsv1.CustomResourceDefinitionCondition) bool {
			return condition.Type == apiextensionsv1.Established && condition.Status == apiextensionsv1.ConditionTrue
		}), nil
	}); err != nil {
		t.Fatalf("wait for old CRD: %v", err)
	}
	if !slices.Equal(installed.Status.StoredVersions, []string{"v1alpha1"}) {
		t.Fatalf("old CRD stored versions = %v", installed.Status.StoredVersions)
	}
	if err := kube.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: fixtures[0].Namespace}}, strict); err != nil {
		t.Fatal(err)
	}
	for _, receipt := range fixtures {
		if err := kube.Create(ctx, receipt, strict); err != nil {
			t.Fatalf("persist pre-upgrade %s: %v", receipt.Name, err)
		}
		receipt.Status.Phase = arcade.OperationPhaseAccepted
		receipt.Status.ObservedGeneration = receipt.Generation
		if err := kube.Status().Update(ctx, receipt); err != nil {
			t.Fatalf("persist accepted status for %s: %v", receipt.Name, err)
		}
		t.Logf("persisted %s with %s and receipt version %s", receipt.Name, receipt.Status.Phase, receipt.Spec.Version)
	}

	stopped := fixtures[0].Spec.Request.DeepCopy()
	stopped.Target.DesiredState = arcade.DesiredStateStopped
	upload := operationUpgradeReceipt(t, "probe-save-upload", arcade.OperationSaveUpload, *stopped)
	if err := kube.Create(ctx, upload.DeepCopy(), strict, client.DryRunAll); !apierrors.IsInvalid(err) || !strings.Contains(err.Error(), "spec.action") {
		t.Fatalf("expected old CRD to reject save.upload: %v", err)
	}
	beforePatch := installed.DeepCopy()
	installed.Spec.Versions[0].Schema = upgraded.Spec.Versions[0].Schema.DeepCopy()
	if err := kube.Patch(ctx, installed, client.MergeFrom(beforePatch), strict); err != nil {
		t.Fatalf("patch CRD schema in place: %v", err)
	}
	// A strict dry-run of a newly added enum value witnesses serving convergence.
	var probeErr error
	if err := wait.PollUntilContextTimeout(ctx, 200*time.Millisecond, 30*time.Second, true, func(ctx context.Context) (bool, error) {
		probeErr = kube.Create(ctx, upload.DeepCopy(), strict, client.DryRunAll)
		if apierrors.IsInvalid(probeErr) && strings.Contains(probeErr.Error(), "spec.action") {
			return false, nil
		}
		return probeErr == nil, probeErr
	}); err != nil {
		t.Fatalf("wait for upgraded admission: %v, last response: %v", err, probeErr)
	}
	remove := operationUpgradeReceipt(t, "probe-save-remove", arcade.OperationSaveRemove, *stopped)
	if err := kube.Create(ctx, remove, strict, client.DryRunAll); err != nil {
		t.Fatalf("upgraded CRD rejected save.remove: %v", err)
	}
	if err := kube.Get(ctx, key, installed); err != nil {
		t.Fatal(err)
	}
	if installed.UID != beforePatch.UID || !slices.Equal(installed.Status.StoredVersions, beforePatch.Status.StoredVersions) {
		t.Fatalf("patched CRD identity or stored versions changed: %v", installed.Status.StoredVersions)
	}
	t.Logf("patched the original CRD, stored versions %v", installed.Status.StoredVersions)

	for _, receipt := range fixtures {
		readback := &arcade.ArcadeOperation{}
		if err := kube.Get(ctx, client.ObjectKeyFromObject(receipt), readback); err != nil {
			t.Fatalf("read existing %s after upgrade: %v", receipt.Name, err)
		}
		if readback.UID != receipt.UID || readback.Generation != receipt.Generation || readback.Spec.Version != "v1" || !reflect.DeepEqual(readback.Spec, receipt.Spec) || !reflect.DeepEqual(readback.Status, receipt.Status) {
			t.Fatalf("existing %s identity, spec or status changed", receipt.Name)
		}
		// Fresh admission of the persisted spec avoids relying on readback or
		// on update ratcheting of unchanged fields as evidence of validity.
		probe := &arcade.ArcadeOperation{
			ObjectMeta: metav1.ObjectMeta{Name: receipt.Name + "-revalidation", Namespace: receipt.Namespace},
			Spec:       readback.Spec,
		}
		if err := kube.Create(ctx, probe.DeepCopy(), strict, client.DryRunAll); err != nil {
			t.Fatalf("revalidate persisted spec for %s: %v", receipt.Name, err)
		}
		probe.Spec.Request.Target.Namespace = ptr.To(receipt.Namespace)
		if err := kube.Create(ctx, probe, strict, client.DryRunAll); !apierrors.IsInvalid(err) || !strings.Contains(err.Error(), "namespace must be omitted") {
			t.Fatalf("expected invalid local reference rejection for %s: %v", receipt.Name, err)
		}
		t.Logf("read and revalidated persisted %s and confirmed invalid namespace rejection", receipt.Name)
	}
}

func operationUpgradeKindClient(t *testing.T) client.Client {
	t.Helper()
	name := "arcade-crd-" + uuid.NewString()
	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig")
	t.Setenv("KUBECONFIG", kubeconfig)
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	provider := cluster.NewProvider(cluster.ProviderWithDocker())
	clusters, err := provider.List()
	if err != nil || slices.Contains(clusters, name) {
		t.Fatalf("Kind cluster ownership preflight failed: %v", err)
	}
	t.Cleanup(func() {
		if err := provider.Delete(name, kubeconfig); err != nil {
			t.Errorf("delete owned Kind cluster: %v", err)
			return
		}
		clusters, err := provider.List()
		if err != nil || slices.Contains(clusters, name) {
			t.Errorf("owned Kind cluster cleanup could not be verified: %v", err)
		}
	})
	if err := provider.Create(name, cluster.CreateWithNodeImage(apiKindNode), cluster.CreateWithKubeconfigPath(kubeconfig), cluster.CreateWithWaitForReady(3*time.Minute)); err != nil {
		t.Fatalf("create owned Kind cluster: %v", err)
	}
	config, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	scheme := runtime.NewScheme()
	for _, register := range []func(*runtime.Scheme) error{arcade.AddToScheme, corev1.AddToScheme, apiextensionsv1.AddToScheme} {
		if err := register(scheme); err != nil {
			t.Fatal(err)
		}
	}
	kube, err := client.New(config, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	return kube
}
