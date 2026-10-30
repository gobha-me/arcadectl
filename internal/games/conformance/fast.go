// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"

	arcadev1alpha1 "github.com/gobha-me/arcadectl/api/v1alpha1"
	"github.com/gobha-me/arcadectl/internal/platform/game"
	"github.com/gobha-me/arcadectl/internal/platform/kube"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func serverFor(d game.Definition, c Candidate, raw json.RawMessage) *arcadev1alpha1.GameServer {
	return &arcadev1alpha1.GameServer{
		ObjectMeta: metav1.ObjectMeta{Name: "certification", Namespace: "certification", UID: "certification-fixture-uid"},
		Spec: arcadev1alpha1.GameServerSpec{
			Game: d.ID, ImageDigest: c.ImageDigest, DesiredState: arcadev1alpha1.DesiredStateRunning,
			Compute: arcadev1alpha1.ComputeSpec{CPURequest: resource.MustParse("100m"), CPULimit: resource.MustParse("1"), MemoryRequest: resource.MustParse("128Mi"), MemoryLimit: resource.MustParse("1Gi")},
			Storage: arcadev1alpha1.StorageSpec{Size: resource.MustParse("1Gi")}, Settings: runtime.RawExtension{Raw: bytes.Clone(raw)},
		},
	}
}

func runFastChecks(r *Report, d game.Definition, fixtures Fixtures) {
	r.record("settings-fixtures", len(fixtures.Valid) > 0 && len(fixtures.Invalid) > 0)
	if r.State == Rejected {
		return
	}
	for _, raw := range fixtures.Valid {
		server := serverFor(d, r.Candidate, raw)
		before := bytes.Clone(server.Spec.Settings.Raw)
		plan, err := kube.Build(server, d)
		r.record("schema-and-rendering", err == nil && bytes.Equal(before, server.Spec.Settings.Raw))
		if err != nil {
			continue
		}
		repeated, err := kube.Build(server, d)
		r.record("deterministic-resources", err == nil && reflect.DeepEqual(plan, repeated))
		r.record("player-endpoint-isolation", endpointsIsolated(plan, d))
		r.record("persistent-path-isolation", pathsIsolated(plan, d))
		r.record("immutable-restricted-workload", workloadRestricted(plan, d, r.Candidate))
		r.record("fixed-readiness", readinessFixed(plan, d))

		oversized := server.DeepCopy()
		oversized.Spec.Settings.Raw = bytes.Repeat([]byte(" "), 64*1024+1)
		empty, badErr := kube.Build(oversized, d)
		r.record("settings-input-bound", badErr != nil && reflect.DeepEqual(empty, kube.Plan{}))
		mutable := server.DeepCopy()
		mutable.Spec.ImageDigest = "latest"
		empty, badErr = kube.Build(mutable, d)
		r.record("mutable-image-refusal", badErr != nil && reflect.DeepEqual(empty, kube.Plan{}))
		server.Spec.DesiredState = arcadev1alpha1.DesiredStateStopped
		stopped, err := kube.Build(server, d)
		r.record("stopped-resource-retention", err == nil && stopped.Workload == nil && stopped.Configuration == nil && stopped.PlayerService == nil && reflect.DeepEqual(stopped.DataClaims, plan.DataClaims) && stopped.DataIdentity == plan.DataIdentity)
		server.Spec.DesiredState = arcadev1alpha1.DesiredStateRunning
		server.Spec.ImageDigest = "sha256:" + strings.Repeat("b", 64)
		if server.Spec.ImageDigest == r.Candidate.ImageDigest {
			server.Spec.ImageDigest = "sha256:" + strings.Repeat("c", 64)
		}
		updated, err := kube.Build(server, d)
		r.record("update-resource-retention", err == nil && reflect.DeepEqual(updated.DataClaims, plan.DataClaims) && updated.DataIdentity == plan.DataIdentity && updated.Workload != nil && updated.Workload.Spec.Template.Spec.Containers[0].Image != plan.Workload.Spec.Template.Spec.Containers[0].Image)
		invalid := append([]json.RawMessage{unknownFieldsFixture(raw)}, fixtures.Invalid...)
		rejected := true
		for _, bad := range invalid {
			badPlan, badErr := kube.Build(serverFor(d, r.Candidate, bad), d)
			if badErr == nil || !reflect.DeepEqual(badPlan, kube.Plan{}) {
				rejected = false
			}
		}
		r.record("undeclared-and-invalid-settings", rejected)
	}
}

func endpointsIsolated(p kube.Plan, d game.Definition) bool {
	if p.PlayerService == nil || p.Workload == nil || len(p.Workload.Spec.Template.Spec.Containers) != 1 {
		return false
	}
	service := p.PlayerService.Spec.Ports
	ports := p.Workload.Spec.Template.Spec.Containers[0].Ports
	count := 0
	for _, endpoint := range d.Endpoints {
		if endpoint.Scope != game.ScopePlayer {
			continue
		}
		if count >= len(service) || count >= len(ports) {
			return false
		}
		if service[count].Name != endpoint.Name || service[count].Port != int32(endpoint.ContainerPort) || service[count].Protocol != corev1.Protocol(endpoint.Protocol) || service[count].TargetPort != intstr.FromString(endpoint.Name) ||
			ports[count].Name != endpoint.Name || ports[count].ContainerPort != int32(endpoint.ContainerPort) || ports[count].Protocol != corev1.Protocol(endpoint.Protocol) {
			return false
		}
		count++
	}
	return count == len(service) && count == len(ports)
}

func pathsIsolated(p kube.Plan, d game.Definition) bool {
	if p.Workload == nil || len(p.Workload.Spec.Template.Spec.Containers) != 1 || len(p.DataClaims) != len(d.PersistentPaths) {
		return false
	}
	pod := p.Workload.Spec.Template.Spec
	mounts := pod.Containers[0].VolumeMounts
	if len(mounts) != len(d.PersistentPaths) || len(pod.Volumes) != len(d.PersistentPaths)+1 {
		return false
	}
	for i, path := range d.PersistentPaths {
		claim := p.DataClaims[i].Desired
		if claim == nil || len(claim.OwnerReferences) != 0 || claim.Labels[kube.LabelDataPath] != path.Name || claim.Labels[kube.LabelDataIdentity] != p.DataIdentity ||
			mounts[i].Name != path.Name || mounts[i].MountPath != path.MountPath || mounts[i].SubPath != "" || pod.Volumes[i].PersistentVolumeClaim == nil || pod.Volumes[i].PersistentVolumeClaim.ClaimName != claim.Name || pod.Volumes[i].Name != path.Name {
			return false
		}
	}
	return pod.Volumes[len(d.PersistentPaths)].ConfigMap != nil
}

func workloadRestricted(p kube.Plan, d game.Definition, c Candidate) bool {
	if p.Workload == nil {
		return false
	}
	pod := p.Workload.Spec.Template.Spec
	sc := pod.SecurityContext
	if len(pod.Containers) != 1 || len(pod.InitContainers) != 1 || pod.HostNetwork || pod.HostPID || pod.HostIPC || pod.AutomountServiceAccountToken == nil || *pod.AutomountServiceAccountToken || sc == nil || sc.RunAsNonRoot == nil || !*sc.RunAsNonRoot ||
		sc.RunAsUser == nil || *sc.RunAsUser != d.RuntimeIdentity.UserID || sc.RunAsGroup == nil || *sc.RunAsGroup != d.RuntimeIdentity.GroupID || sc.FSGroup == nil || *sc.FSGroup != d.RuntimeIdentity.FSGroup || sc.SeccompProfile == nil || sc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		return false
	}
	if pod.Containers[0].Image != d.ImageRepository+"@"+c.ImageDigest || len(pod.Containers[0].Command) != 0 || len(pod.Containers[0].Args) != 0 {
		return false
	}
	for _, container := range append([]corev1.Container{pod.Containers[0]}, pod.InitContainers...) {
		security := container.SecurityContext
		if !hasDigest(container.Image) || len(container.Env) != 0 || len(container.EnvFrom) != 0 || container.Lifecycle != nil || security == nil || security.AllowPrivilegeEscalation == nil || *security.AllowPrivilegeEscalation || (security.Privileged != nil && *security.Privileged) || security.Capabilities == nil || len(security.Capabilities.Add) != 0 || !reflect.DeepEqual(security.Capabilities.Drop, []corev1.Capability{"ALL"}) {
			return false
		}
	}
	for _, volume := range pod.Volumes {
		if volume.Secret != nil || volume.HostPath != nil || volume.Projected != nil {
			return false
		}
	}
	return true
}

func readinessFixed(p kube.Plan, d game.Definition) bool {
	if p.Workload == nil || len(p.Workload.Spec.Template.Spec.Containers) != 1 {
		return false
	}
	probe := p.Workload.Spec.Template.Spec.Containers[0].ReadinessProbe
	if d.ReadinessEndpoint == "" {
		return probe == nil
	}
	if probe == nil || probe.HTTPGet != nil || probe.GRPC != nil {
		return false
	}
	switch d.ReadinessMode {
	case game.ReadinessTCP:
		return probe.Exec == nil && probe.TCPSocket != nil && probe.TCPSocket.Host == "" && probe.TCPSocket.Port == intstr.FromString(d.ReadinessEndpoint)
	case game.ReadinessPrivateExec:
		return probe.TCPSocket == nil && probe.Exec != nil && reflect.DeepEqual(probe.Exec.Command, []string{"/arcadectl/readiness"})
	default:
		return false
	}
}
