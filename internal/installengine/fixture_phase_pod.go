// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package installengine

import (
	"context"
	"encoding/json"
	"reflect"

	"github.com/gobha-me/arcadectl/internal/installstate"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// The kubelet can reconcile the applied CPU request after readiness. Retain
// only the values needed to reconstruct the original whole-object hash. A
// reloaded WAL has no such evidence and keeps exact whole-row comparison.
type phasePodReport struct {
	version string
	at      metav1.Time
	index   int
}

func kubeletCPUReport(pod *corev1.Pod) (phasePodReport, bool) {
	if pod.Status.Resources == nil {
		return phasePodReport{}, false
	}
	cpu := pod.Status.AllocatedResources[corev1.ResourceCPU]
	if cpu.Sign() <= 0 || !cpu.Equal(pod.Status.Resources.Requests[corev1.ResourceCPU]) {
		return phasePodReport{}, false
	}
	for i, field := range pod.ManagedFields {
		if field.Manager == "kubelet" && field.Subresource == "status" && field.Operation == metav1.ManagedFieldsOperationUpdate && field.APIVersion == "v1" && !field.Time.IsZero() && field.FieldsType == "FieldsV1" && field.FieldsV1 != nil {
			return phasePodReport{pod.ResourceVersion, *field.Time, i}, true
		}
	}
	return phasePodReport{}, false
}

// On a private copy only. Reconstruct the initial applied CPU from the
// unchanged allocation. A zero request disappears from both status and
// kubelet's field set. The caller compares the entire result with the
// original hash or LIST member, including all other managed fields.
func (old phasePodReport) restore(pod *corev1.Pod) bool {
	if pod.Status.Resources == nil || pod.Status.Resources.Requests == nil || old.index >= len(pod.ManagedFields) {
		return false
	}
	field := &pod.ManagedFields[old.index]
	if field.Time.IsZero() || field.Time.Before(&old.at) || field.FieldsV1 == nil {
		return false
	}
	allocated := pod.Status.AllocatedResources[corev1.ResourceCPU]
	applied, present := pod.Status.Resources.Requests[corev1.ResourceCPU]
	if allocated.Sign() <= 0 || applied.Cmp(allocated) >= 0 || present && applied.Sign() <= 0 {
		return false
	}
	var fields map[string]any
	if json.Unmarshal(field.FieldsV1.GetRawBytes(), &fields) != nil {
		return false
	}
	path := []string{"f:status", "f:resources", "f:requests", "f:cpu"}
	marker, owned, err := unstructured.NestedMap(fields, path...)
	if err != nil || owned != present || len(marker) != 0 {
		return false
	}
	if !present {
		if unstructured.SetNestedMap(fields, map[string]any{}, path...) != nil {
			return false
		}
		raw, err := json.Marshal(fields)
		if err != nil {
			return false
		}
		field.FieldsV1.SetRawBytes(raw)
	}
	pod.Status.Resources.Requests[corev1.ResourceCPU] = allocated
	field.Time = &old.at
	pod.ResourceVersion = old.version
	return true
}

// Only a live phase may resolve a split read. Refusal classifiers have no
// reader. Bind the complete GET to the GC row, then compare the entire Pod
// with the sealed LIST member. Neither input is modified.
func (f *fixtureLedger) confirmRuntimePod(ctx context.Context, access *HTTPAccess, key installstate.Key, listed *corev1.Pod, observed metav1.ObjectMeta) bool {
	if access == nil || listed == nil || key.APIVersion != "v1" || key.Kind != "Pod" || observed.ResourceVersion == "" || observed.ResourceVersion == listed.ResourceVersion {
		return false
	}
	for _, entry := range f.document.Entries {
		if entry.Key == key {
			return false
		}
	}
	original, ok := kubeletCPUReport(listed)
	if !ok {
		return false
	}
	object, err := access.Serving().GetPod(ctx, key.Namespace, key.Name)
	var fresh corev1.Pod
	if err != nil || decodeServing(object, &fresh) != nil || fresh.APIVersion != key.APIVersion || fresh.Kind != key.Kind || !reflect.DeepEqual(fixtureGCMetadata(&fresh), observed) {
		return false
	}
	return original.restore(&fresh) && reflect.DeepEqual(&fresh, listed)
}
