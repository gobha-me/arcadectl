// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	arcade "github.com/gobha-me/arcadectl/api/v1alpha1"
	"github.com/gobha-me/arcadectl/internal/operations"
	"github.com/santhosh-tekuri/jsonschema/v6"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

const operationUpgradeCRDName = "arcadeoperations.arcade.gobha.me"

func operationUpgradeSchemas(t *testing.T) (old, upgraded *apiextensionsv1.CustomResourceDefinition) {
	t.Helper()
	read := func(path string) *unstructured.Unstructured {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(repositoryRoot(t), path))
		if err != nil {
			t.Fatal(err)
		}
		for _, object := range decodeObjects(t, data) {
			if object.GetKind() == "CustomResourceDefinition" && object.GetName() == operationUpgradeCRDName {
				return object
			}
		}
		t.Fatalf("missing ArcadeOperation CRD in %s", path)
		return nil
	}
	// The legacy anchor carries the pre-upgrade ArcadeOperation schema.
	baseline := read("config/legacy7dcbad/install/anchors.yaml")
	active := read("config/crd/bases/arcade.gobha.me_arcadeoperations.yaml")
	if !reflect.DeepEqual(active.Object, read("config/install/anchors.yaml").Object) {
		t.Fatal("active ArcadeOperation CRD differs from the install anchor")
	}
	expected := baseline.DeepCopy()
	versions, _, err := unstructured.NestedSlice(expected.Object, "spec", "versions")
	if err != nil || len(versions) != 1 {
		t.Fatal("expected one historical CRD version")
	}
	version, ok := versions[0].(map[string]any)
	if !ok {
		t.Fatal("invalid historical CRD version")
	}
	enumPath := []string{"schema", "openAPIV3Schema", "properties", "spec", "properties", "action", "enum"}
	actions, found, err := unstructured.NestedStringSlice(version, enumPath...)
	if err != nil || !found {
		t.Fatal("missing historical action enum")
	}
	if err := unstructured.SetNestedStringSlice(version, append(actions, "save.upload", "save.remove"), enumPath...); err != nil {
		t.Fatal(err)
	}
	if err := unstructured.SetNestedSlice(expected.Object, versions, "spec", "versions"); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(active.Object, expected.Object) {
		t.Fatal("expected the full serialized CRD to differ only by the two appended save actions")
	}
	old, upgraded = &apiextensionsv1.CustomResourceDefinition{}, &apiextensionsv1.CustomResourceDefinition{}
	convertObject(t, baseline, old)
	convertObject(t, active, upgraded)
	return old, upgraded
}

func operationUpgradeReceipts(t *testing.T) []*arcade.ArcadeOperation {
	t.Helper()
	owner := arcade.OperationRequest{
		Precondition: `"server:fixture-owner:2"`,
		ServerName:   "fixture-world",
		Target: &arcade.ExactGameServerReference{
			ExactLocalReference: arcade.ExactLocalReference{Name: "fixture-world", UID: "fixture-owner"},
			Generation:          2,
			DesiredState:        arcade.DesiredStateRunning,
		},
	}
	backup := owner.DeepCopy()
	backup.Target.DesiredState = arcade.DesiredStateStopped
	backup.Backup = &arcade.OperationBackupInput{RepositorySecretName: "fixture-repository", RestartPolicy: arcade.RestartLeaveStopped}
	return []*arcade.ArcadeOperation{
		operationUpgradeReceipt(t, "existing-stop", arcade.OperationServerStop, owner),
		operationUpgradeReceipt(t, "existing-backup", arcade.OperationWorldBackup, *backup),
	}
}

func operationUpgradeReceipt(t *testing.T, name string, action arcade.ArcadeOperationAction, request arcade.OperationRequest) *arcade.ArcadeOperation {
	t.Helper()
	const namespace = "operation-schema-upgrade"
	keyDigest, err := operations.KeyDigest(namespace, "synthetic-admin", name)
	if err != nil {
		t.Fatal(err)
	}
	requestDigest, err := operations.RequestDigest(action, request)
	if err != nil {
		t.Fatal(err)
	}
	admitted := metav1.NewTime(time.Unix(1_800_000_000, 0))
	return &arcade.ArcadeOperation{
		TypeMeta:   metav1.TypeMeta{APIVersion: arcade.GroupVersion.String(), Kind: "ArcadeOperation"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec: arcade.ArcadeOperationSpec{
			Version: "v1", Action: action, Request: request, KeyDigest: keyDigest, RequestDigest: requestDigest,
			Admission: arcade.OperationAdmission{
				PrincipalID: "synthetic-admin", CredentialID: "synthetic-key", RequestID: strings.Repeat("a", 32),
				AdmittedAt: admitted, CredentialExpiresAt: metav1.NewTime(admitted.Add(time.Hour)),
			},
		},
	}
}

func TestArcadeOperationSchemaUpgradeCompatibility(t *testing.T) {
	old, upgraded := operationUpgradeSchemas(t)
	existing := operationUpgradeReceipts(t)
	for _, phase := range []struct {
		name     string
		crd      *apiextensionsv1.CustomResourceDefinition
		newSaves bool
	}{{"old", old, false}, {"upgraded", upgraded, true}} {
		t.Run(phase.name, func(t *testing.T) {
			version := phase.crd.Spec.Versions[0]
			if version.Name != "v1alpha1" || !version.Served || !version.Storage {
				t.Fatalf("unexpected served or storage version: %s", version.Name)
			}
			const schemaURL = "https://example.invalid/arcadeoperation.schema.json"
			compiler := jsonschema.NewCompiler()
			if err := compiler.AddResource(schemaURL, operationUpgradeJSON(t, version.Schema.OpenAPIV3Schema)); err != nil {
				t.Fatal(err)
			}
			openAPI, err := compiler.Compile(schemaURL)
			if err != nil {
				t.Fatal(err)
			}
			for _, receipt := range existing {
				if err := openAPI.Validate(operationUpgradeJSON(t, receipt)); err != nil {
					t.Fatalf("existing %s receipt rejected: %v", receipt.Spec.Action, err)
				}
				if err := operations.ValidateRequest(receipt.Spec.Action, receipt.Spec.Request); err != nil {
					t.Fatalf("existing %s request rejected: %v", receipt.Spec.Action, err)
				}
			}
			bad := existing[0].DeepCopy()
			bad.Spec.Request.Target.Generation = 0
			if err := openAPI.Validate(operationUpgradeJSON(t, bad)); err == nil || !strings.Contains(err.Error(), "/spec/request/target/generation") {
				t.Fatalf("expected invalid target generation rejection, got %v", err)
			}
			stopped := existing[0].Spec.Request.DeepCopy()
			stopped.Target.DesiredState = arcade.DesiredStateStopped
			for _, action := range []arcade.ArcadeOperationAction{arcade.OperationSaveUpload, arcade.OperationSaveRemove, "save.delete"} {
				receipt := operationUpgradeReceipt(t, "save-enum-probe", action, *stopped)
				err := openAPI.Validate(operationUpgradeJSON(t, receipt))
				if phase.newSaves && action != "save.delete" {
					if err != nil {
						t.Fatalf("%s rejected by upgraded enum: %v", action, err)
					}
				} else if err == nil || !strings.Contains(err.Error(), "/spec/action") {
					t.Fatalf("expected %s enum rejection, got %v", action, err)
				}
			}
		})
	}
}

func operationUpgradeJSON(t *testing.T, object any) any {
	t.Helper()
	data, err := json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	value, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return value
}
