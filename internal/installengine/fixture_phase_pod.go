// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package installengine

import (
	"context"
	"encoding/json"
	"maps"
	"reflect"
	"strconv"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	strictjson "sigs.k8s.io/json"
)

// The kubelet can reconcile the applied CPU request after readiness. Retain
// only the values needed to reconstruct the original whole-object hash. A
// reloaded WAL has no such evidence and keeps exact whole-row comparison.
type phasePodReport struct {
	version string
	at      metav1.Time
	index   int
}

// Manager names are client-supplied, not authenticated identities. This
// exception trusts the cluster's pods/status writers to report applied CPU
// honestly. The manager and field set constrain the shape of that report.
// A writer with those rights can imitate it.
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
	if errs, err := strictjson.UnmarshalStrict(field.FieldsV1.GetRawBytes(), &fields); err != nil || len(errs) != 0 {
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

// FieldsV1 embeds raw JSON. LIST, GET and the reconstructed field set can
// encode identical ownership trees in different orders. Canonicalize only
// those trees on a private copy before hashing, retaining every key.
func canonicalPhasePod(pod *corev1.Pod) (*corev1.Pod, error) {
	copy := pod.DeepCopy()
	for _, field := range copy.ManagedFields {
		if field.FieldsV1 == nil {
			continue
		}
		var fields map[string]any
		if errs, err := strictjson.UnmarshalStrict(field.FieldsV1.GetRawBytes(), &fields); err != nil || len(errs) != 0 || fields == nil {
			return nil, ErrFixtures
		}
		raw, err := json.Marshal(fields)
		if err != nil {
			return nil, err
		}
		field.FieldsV1.SetRawBytes(raw)
	}
	return copy, nil
}

type phasePodChange struct {
	sealed, live fixtureWorldRow
}

func samePhaseRows(before, after fixturePhaseBaseline) bool {
	if len(before.Rows) != len(after.Rows) || (before.Rows == nil) != (after.Rows == nil) {
		return false
	}
	for i, old := range before.Rows {
		row := after.Rows[i]
		if row != old {
			change, ok := after.podChanges[old.UID]
			if !ok || change.sealed != old || change.live != row {
				return false
			}
		}
	}
	return true
}

// Carry forward only completed confirmations. Leaving a differing row
// unconfirmed makes the subsequent samePhaseBaseline check fail closed.
func (f *fixtureLedger) confirmListedPods(ctx context.Context, access *HTTPAccess, floor fixturePhaseBaseline, phase *fixturePhaseBaseline, observed map[types.UID]runtime.Object) {
	phase.podChanges = maps.Clone(floor.podChanges)
	if access == nil || len(phase.Rows) != len(floor.Rows) {
		return
	}
	for i, row := range phase.Rows {
		old := floor.Rows[i]
		if row == old || row.Key != old.Key || row.UID != old.UID || row.Key.Kind != "Pod" {
			continue
		}
		pod, ok := observed[row.UID].(*corev1.Pod)
		if !ok || !f.confirmRuntimePod(ctx, access, phase, i, old, fixtureGCMetadata(pod)) {
			return
		}
	}
}

// Accept one observed transition per sealed Pod. RV gaps cannot count
// intervening writes. A whole GET must match the changed LIST row or the
// split GC metadata, and restoring just the report must recover the seal.
// Only a complete pass publishes this candidate into the ledger floor.
func (f *fixtureLedger) confirmRuntimePod(ctx context.Context, access *HTTPAccess, phase *fixturePhaseBaseline, index int, sealed fixtureWorldRow, observed metav1.ObjectMeta) bool {
	original, ok := f.podReports[sealed.UID]
	if !ok || access == nil || original.version != sealed.ResourceVersion || !fixtureRV(observed.ResourceVersion) {
		return false
	}
	oldRV, err := strconv.ParseUint(original.version, 10, 64)
	newRV, _ := strconv.ParseUint(observed.ResourceVersion, 10, 64)
	if _, changed := phase.podChanges[sealed.UID]; err != nil || changed || newRV <= oldRV {
		return false
	}
	key := sealed.Key
	object, err := access.Serving().GetPod(ctx, key.Namespace, key.Name)
	var fresh corev1.Pod
	if err != nil || decodeServing(object, &fresh) != nil || fresh.APIVersion != key.APIVersion || fresh.Kind != key.Kind || !reflect.DeepEqual(fixtureGCMetadata(&fresh), observed) {
		return false
	}
	live, err := phaseRow(key, fresh.UID, fresh.ResourceVersion, &fresh)
	if err != nil || (phase.Rows[index] != sealed && phase.Rows[index] != live) || !original.restore(&fresh) {
		return false
	}
	restored, err := phaseRow(key, fresh.UID, fresh.ResourceVersion, &fresh)
	if err != nil || restored != sealed {
		return false
	}
	if phase.podChanges == nil {
		phase.podChanges = make(map[types.UID]phasePodChange)
	}
	phase.podChanges[sealed.UID] = phasePodChange{sealed, live}
	phase.Rows[index] = live
	return true
}
