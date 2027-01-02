// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package installrender

import "k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

const (
	SaveHandoffAPISecret        = "arcadectl-save-handoff-api"
	SaveHandoffControllerSecret = "arcadectl-save-handoff-controller"
)

// These projections belong only to the current signed installation. The
// standalone manifest scripts also consume the base Deployment templates.
func addSaveHandoffProjection(deployment *unstructured.Unstructured, containerName, secretName string) error {
	if deployment.GetKind() != "Deployment" || deployment.GetName() != "arcadectl-"+containerName {
		return ErrInvalid
	}
	pod, found, err := unstructured.NestedMap(deployment.Object, "spec", "template", "spec")
	if err != nil || !found {
		return ErrInvalid
	}
	containers, _, err := unstructured.NestedSlice(pod, "containers")
	if err != nil || len(containers) != 1 {
		return ErrInvalid
	}
	container, ok := containers[0].(map[string]any)
	if !ok || container["name"] != containerName {
		return ErrInvalid
	}
	volumes, _, err := unstructured.NestedSlice(pod, "volumes")
	if err != nil {
		return ErrInvalid
	}
	mounts, _, err := unstructured.NestedSlice(container, "volumeMounts")
	if err != nil {
		return ErrInvalid
	}
	items := []any{}
	for _, key := range []string{"tls.crt", "tls.key", "ca.crt"} {
		items = append(items, map[string]any{"key": key, "path": key})
	}
	pod["volumes"] = append(volumes, map[string]any{
		"name": "save-handoff",
		"secret": map[string]any{
			"secretName":  secretName,
			"optional":    true,
			"defaultMode": int64(0440),
			"items":       items,
		},
	})
	container["volumeMounts"] = append(mounts, map[string]any{
		"name": "save-handoff", "mountPath": "/var/run/arcadectl/save-handoff", "readOnly": true,
	})
	pod["containers"] = containers
	if containerName == "controller" {
		if err := unstructured.SetNestedField(pod, int64(65532), "securityContext", "fsGroup"); err != nil {
			return ErrInvalid
		}
	}
	if err := unstructured.SetNestedMap(deployment.Object, pod, "spec", "template", "spec"); err != nil {
		return ErrInvalid
	}
	return nil
}
