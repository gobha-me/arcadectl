// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package games_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	arcadev1alpha1 "github.com/gobha-me/arcadectl/api/v1alpha1"
	"github.com/gobha-me/arcadectl/internal/games/conformance"
	"github.com/gobha-me/arcadectl/internal/games/factorio"
	"github.com/gobha-me/arcadectl/internal/games/sevendaystodie"
	"github.com/gobha-me/arcadectl/internal/games/synthetic"
	"github.com/gobha-me/arcadectl/internal/platform/game"
	"github.com/gobha-me/arcadectl/internal/platform/kube"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
)

type neutralFixture struct {
	definition game.Definition
	settings   json.RawMessage
}

func neutralityFixtures() []neutralFixture {
	return []neutralFixture{
		{factorio.Definition(), json.RawMessage(`{"name":"test","visibility":"private"}`)},
		{synthetic.Definition(), json.RawMessage(`{}`)},
		{sevendaystodie.Definition(), json.RawMessage(`{"name":"test"}`)},
	}
}

func neutralityServer(f neutralFixture) *arcadev1alpha1.GameServer {
	return &arcadev1alpha1.GameServer{ObjectMeta: metav1.ObjectMeta{Name: "session", Namespace: "games", UID: "same-owner-uid", Generation: 1}, Spec: arcadev1alpha1.GameServerSpec{
		Game: f.definition.ID, ImageDigest: "sha256:" + strings.Repeat("a", 64), DesiredState: arcadev1alpha1.DesiredStateRunning,
		Compute: arcadev1alpha1.ComputeSpec{CPURequest: resource.MustParse("100m"), CPULimit: resource.MustParse("1"), MemoryRequest: resource.MustParse("128Mi"), MemoryLimit: resource.MustParse("1Gi")},
		Storage: arcadev1alpha1.StorageSpec{Size: resource.MustParse("1Gi")}, Settings: runtime.RawExtension{Raw: append([]byte(nil), f.settings...)},
	}}
}

// Normalize ONLY values independently checked against typed adapter data.
// Every other resource field remains in the deep comparison, including owner
// references, RBAC-independent pod authority, strategy and retention settings.
func canonicalPlan(t *testing.T, original kube.Plan, f neutralFixture) kube.Plan {
	t.Helper()
	d := f.definition
	p := original
	p.Configuration = original.Configuration.DeepCopy()
	p.Workload = original.Workload.DeepCopy()
	p.PlayerService = original.PlayerService.DeepCopy()
	p.DataClaims = append([]kube.DataClaimPlan(nil), original.DataClaims...)
	labels := func(values map[string]string) {
		if values[kube.LabelGame] != d.ID {
			t.Fatal("resource lost typed game label")
		}
		values[kube.LabelGame] = "typed-game"
	}
	labels(p.Configuration.Labels)
	labels(p.Workload.Labels)
	labels(p.Workload.Spec.Selector.MatchLabels)
	labels(p.Workload.Spec.Template.Labels)
	labels(p.PlayerService.Labels)
	labels(p.PlayerService.Spec.Selector)
	if len(d.PersistentPaths) != 1 || len(p.DataClaims) != 1 {
		t.Fatal("comparison fixtures must each exercise one distinct retained root")
	}
	p.DataClaims[0].Desired = original.DataClaims[0].Desired.DeepCopy()
	claim := p.DataClaims[0].Desired
	labels(claim.Labels)
	expectedClaimName := "session-" + d.ID + "-" + d.PersistentPaths[0].Name
	if claim.Name != expectedClaimName {
		t.Fatal("claim name differs from typed game/path identity")
	}
	if claim.Labels[kube.LabelDataPath] != d.PersistentPaths[0].Name {
		t.Fatal("claim path label differs from declaration")
	}
	claim.Labels[kube.LabelDataPath] = "data"
	claim.Name = "session-typed-game-data"
	pod := &p.Workload.Spec.Template.Spec
	container := &pod.Containers[0]
	if container.Image != d.ImageRepository+"@"+neutralityServer(f).Spec.ImageDigest {
		t.Fatal("workload image differs from typed repository/digest")
	}
	container.Image = "registry.example/typed-game@" + neutralityServer(f).Spec.ImageDigest
	var expectedPorts []corev1.ContainerPort
	var expectedServicePorts []corev1.ServicePort
	for _, endpoint := range d.Endpoints {
		if endpoint.Scope != game.ScopePlayer {
			continue
		}
		expectedPorts = append(expectedPorts, corev1.ContainerPort{Name: endpoint.Name, ContainerPort: int32(endpoint.ContainerPort), Protocol: corev1.Protocol(endpoint.Protocol)})
		expectedServicePorts = append(expectedServicePorts, corev1.ServicePort{Name: endpoint.Name, Port: int32(endpoint.ContainerPort), Protocol: corev1.Protocol(endpoint.Protocol), TargetPort: intstr.FromString(endpoint.Name)})
	}
	if !reflect.DeepEqual(container.Ports, expectedPorts) || !reflect.DeepEqual(p.PlayerService.Spec.Ports, expectedServicePorts) {
		t.Fatal("resource endpoints differ from typed player declarations")
	}
	container.Ports = nil
	p.PlayerService.Spec.Ports = nil
	for _, mounts := range [][]corev1.VolumeMount{container.VolumeMounts, pod.InitContainers[0].VolumeMounts} {
		if mounts[0].Name != d.PersistentPaths[0].Name || mounts[0].MountPath != d.PersistentPaths[0].MountPath {
			t.Fatal("data mount differs from declaration")
		}
		mounts[0].Name = "data"
		mounts[0].MountPath = "/srv/data"
	}
	if pod.Volumes[0].Name != d.PersistentPaths[0].Name || pod.Volumes[0].PersistentVolumeClaim.ClaimName != expectedClaimName {
		t.Fatal("volume differs from typed claim mapping")
	}
	pod.Volumes[0].Name = "data"
	pod.Volumes[0].PersistentVolumeClaim.ClaimName = claim.Name
	identity := pod.SecurityContext
	if *identity.RunAsUser != d.RuntimeIdentity.UserID || *identity.RunAsGroup != d.RuntimeIdentity.GroupID || *identity.FSGroup != d.RuntimeIdentity.FSGroup {
		t.Fatal("runtime identity differs from declaration")
	}
	identity.RunAsUser = ptr.To[int64](1)
	identity.RunAsGroup = ptr.To[int64](1)
	identity.FSGroup = ptr.To[int64](1)
	files, err := d.RenderSettingsFiles(f.settings)
	if err != nil {
		t.Fatal(err)
	}
	expectedData := map[string][]byte{}
	args := pod.InitContainers[0].Args
	if len(args) != 2+3*len(files) {
		t.Fatal("materializer has undeclared arguments")
	}
	for i, file := range files {
		expectedData[file.Name] = file.Contents
		want := []string{d.PersistentPaths[0].MountPath, "/arcadectl/configuration/" + file.Name, file.MountPath}
		if !reflect.DeepEqual(args[2+3*i:5+3*i], want) {
			t.Fatal("materializer target differs from static artifact")
		}
	}
	if !reflect.DeepEqual(p.Configuration.BinaryData, expectedData) {
		t.Fatal("configuration differs from rendered artifacts")
	}
	p.Configuration.BinaryData = map[string][]byte{"typed-config": []byte("rendered\n")}
	pod.InitContainers[0].Args = append(append([]string(nil), args[:2]...), "/srv/data", "/arcadectl/configuration/typed-config", "/srv/data/config")
	digest, err := d.SettingsDigest(f.settings)
	if err != nil {
		t.Fatal(err)
	}
	if p.Workload.Spec.Template.Annotations[kube.AnnotationConfigurationHash] != strings.TrimPrefix(digest, "sha256:") {
		t.Fatal("configuration hash does not bind typed rendered bytes")
	}
	p.Workload.Spec.Template.Annotations[kube.AnnotationConfigurationHash] = "typed-config-hash"
	var expectedProbe *corev1.Probe
	switch d.ReadinessMode {
	case game.ReadinessTCP:
		expectedProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromString(d.ReadinessEndpoint)}}}
	case game.ReadinessPrivateExec:
		expectedProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: []string{"/arcadectl/readiness"}}}}
	default:
		t.Fatal("comparison fixture has unknown readiness")
	}
	if !reflect.DeepEqual(container.ReadinessProbe, expectedProbe) {
		t.Fatal("readiness differs from fixed contract mode")
	}
	container.ReadinessProbe = nil
	return p
}

func TestGeneratedResourcesAndReportsDifferOnlyByTypedData(t *testing.T) {
	t.Parallel()
	var baseline kube.Plan
	var baselineReport conformance.Report
	for i, f := range neutralityFixtures() {
		server := neutralityServer(f)
		candidate := conformance.Candidate{PlatformRevision: strings.Repeat("a", 40), PlatformVersion: "unknown", GameVersion: "unknown", ImageDigest: server.Spec.ImageDigest}
		report := conformance.Run(f.definition, candidate, conformance.Fixtures{Valid: []json.RawMessage{f.settings}, Invalid: []json.RawMessage{json.RawMessage(`null`)}}, nil)
		if report.State != conformance.Experimental {
			t.Fatalf("%s did not pass the shared kit: %+v", f.definition.ID, report.Checks)
		}
		plan, err := kube.Build(server, f.definition)
		if err != nil {
			t.Fatal(err)
		}
		normalized := canonicalPlan(t, plan, f)
		report.AdapterID = "typed-game"
		report.ImageRepository = "registry.example/typed-game"
		if i == 0 {
			baseline = normalized
			baselineReport = report
			continue
		}
		if !reflect.DeepEqual(normalized, baseline) {
			t.Fatalf("%s has a core resource difference after checked typed-data normalization", f.definition.ID)
		}
		if !reflect.DeepEqual(report, baselineReport) {
			t.Fatalf("%s uses different certification rules", f.definition.ID)
		}
	}
}

func TestComparisonPreservesCoreAuthorityAndRetentionDifferences(t *testing.T) {
	t.Parallel()
	f := neutralityFixtures()[0]
	plan, err := kube.Build(neutralityServer(f), f.definition)
	if err != nil {
		t.Fatal(err)
	}
	baseline := canonicalPlan(t, plan, f)
	for _, mutate := range []func(*kube.Plan){
		func(p *kube.Plan) { p.Workload.Spec.Template.Spec.HostNetwork = true },
		func(p *kube.Plan) { p.Workload.Spec.Strategy.Type = "RollingUpdate" },
		func(p *kube.Plan) {
			p.DataClaims[0].Desired.OwnerReferences = []metav1.OwnerReference{{UID: "foreign-owner"}}
		},
		func(p *kube.Plan) { p.PlayerService.Spec.PublishNotReadyAddresses = true },
	} {
		changed, err := kube.Build(neutralityServer(f), f.definition)
		if err != nil {
			t.Fatal(err)
		}
		mutate(&changed)
		if reflect.DeepEqual(canonicalPlan(t, changed, f), baseline) {
			t.Fatal("normalization erased a core safety difference")
		}
	}
}
