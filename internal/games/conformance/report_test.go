// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/gobha-me/arcadectl/internal/games/factorio"
	"github.com/gobha-me/arcadectl/internal/games/synthetic"
	"github.com/gobha-me/arcadectl/internal/platform/game"
	"github.com/gobha-me/arcadectl/internal/platform/kube"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/utils/ptr"
)

func fixtureCandidate() Candidate {
	// Deliberately synthetic identifiers, not registry/release evidence.
	return Candidate{PlatformRevision: strings.Repeat("a", 40), PlatformVersion: "test-fixture", GameVersion: "test-fixture", ImageDigest: "sha256:" + strings.Repeat("a", 64)}
}
func fixturesFor(d game.Definition) Fixtures {
	raw := json.RawMessage(`{}`)
	if d.ID == "factorio" {
		raw = json.RawMessage(`{"name":"test","visibility":"private"}`)
	}
	return Fixtures{Valid: []json.RawMessage{raw}, Invalid: []json.RawMessage{json.RawMessage(`{"password":"conformance-canary"}`), json.RawMessage(`null`), json.RawMessage(`{} {}`)}}
}
func evidenceFor(d game.Definition) LifecycleEvidence {
	evidence := LifecycleEvidence{Candidate: fixtureCandidate(), AdapterID: d.ID, AdapterContract: d.Contract, KitVersion: KitVersion, RunURL: "https://github.com/gobha-me/arcadectl/actions/runs/1", ArtifactDigest: "sha256:" + strings.Repeat("c", 64)}
	for _, id := range RequiredLifecycleChecks() {
		evidence.Checks = append(evidence.Checks, Check{ID: id, Result: "passed"})
	}
	return evidence
}

func TestSharedKitAndDeterministicReport(t *testing.T) {
	t.Parallel()
	for _, d := range []game.Definition{factorio.Definition(), synthetic.Definition()} {
		t.Run(d.ID, func(t *testing.T) {
			r := Run(d, fixtureCandidate(), fixturesFor(d), nil)
			if r.State != Experimental || r.Lifecycle != nil {
				t.Fatalf("fast checks state=%s checks=%+v", r.State, r.Checks)
			}
			first, err := r.JSON()
			if err != nil {
				t.Fatal(err)
			}
			repeated := Run(d, fixtureCandidate(), fixturesFor(d), nil)
			second, err := repeated.JSON()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(first, second) {
				t.Fatal("reports are not reproducible")
			}
			var decoded Report
			if err := json.Unmarshal(first, &decoded); err != nil || !reflect.DeepEqual(decoded, r) {
				t.Fatalf("report round trip failed: %v", err)
			}
			for _, forbidden := range []string{"conformance-canary", `"settings"`, "/srv/world", "/factorio"} {
				if bytes.Contains(first, []byte(forbidden)) {
					t.Fatal("report reflected fixture data")
				}
			}
			if r.ReportVersion != ReportVersion || r.KitVersion != KitVersion || r.PlatformContract != game.CurrentContractVersion() || r.AdapterContract != d.Contract {
				t.Fatal("report version identity lost")
			}
		})
	}
}

func TestUnsafeDefinitionsAndRenderersRejected(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, check string
		mutate      func(*game.Definition)
	}{
		{"version", "definition-contract", func(d *game.Definition) { d.Contract.Version.Major = 99 }},
		{"scope", "definition-contract", func(d *game.Definition) { d.Endpoints[0].Scope = "public-admin" }},
		{"host-path", "definition-contract", func(d *game.Definition) { d.PersistentPaths[0].MountPath = "/" }},
		{"root", "definition-contract", func(d *game.Definition) { d.RuntimeIdentity.UserID = 0 }},
		{"schema-reference", "definition-contract", func(d *game.Definition) {
			d.SettingsSchema = json.RawMessage(`{"type":"object","$ref":"https://example.invalid"}`)
		}},
		{"extra-rendered-file", "schema-and-rendering", func(d *game.Definition) {
			d.RenderSettings = func(json.RawMessage) (map[string][]byte, error) {
				return map[string][]byte{"undeclared-secret": []byte("conformance-canary")}, nil
			}
		}},
		{"open-schema", "undeclared-and-invalid-settings", func(d *game.Definition) {
			d.SettingsSchema = json.RawMessage(`{"type":"object"}`)
			original := d.RenderSettings
			d.RenderSettings = func(json.RawMessage) (map[string][]byte, error) { return original(json.RawMessage(`{}`)) }
		}},
		{"nondeterministic", "deterministic-resources", func(d *game.Definition) {
			original := d.RenderSettings
			count := 0
			d.RenderSettings = func(raw json.RawMessage) (map[string][]byte, error) {
				files, err := original(raw)
				count++
				files["motd"] = bytes.Repeat([]byte("x"), count)
				return files, err
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := synthetic.Definition()
			tc.mutate(&d)
			r := Run(d, fixtureCandidate(), fixturesFor(d), nil)
			if r.State != Rejected {
				t.Fatalf("unsafe adapter accepted: %+v", r)
			}
			found := false
			for _, check := range r.Checks {
				if check.ID == tc.check && check.Result == "failed" {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing expected failure %s: %+v", tc.check, r.Checks)
			}
			contents, err := r.JSON()
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(contents, []byte("conformance-canary")) {
				t.Fatal("failure reflected secret canary")
			}
		})
	}
	d := synthetic.Definition()
	for _, fixtures := range []Fixtures{{}, {Valid: []json.RawMessage{json.RawMessage(`{}`)}}} {
		if r := Run(d, fixtureCandidate(), fixtures, nil); r.State != Rejected {
			t.Fatal("empty fixture coverage accepted")
		}
	}
}

func TestLifecycleEvidenceBindsEntireCandidate(t *testing.T) {
	t.Parallel()
	d := synthetic.Definition()
	good := evidenceFor(d)
	r := Run(d, fixtureCandidate(), fixturesFor(d), &good)
	if r.State != Supported || r.Lifecycle == nil {
		t.Fatalf("complete fixture evidence rejected: %+v", r.Checks)
	}
	good.Checks[0].Result = "failed"
	if r.Lifecycle.Checks[0].Result != "passed" {
		t.Fatal("report aliases evidence")
	}
	mutations := []func(*LifecycleEvidence){
		func(e *LifecycleEvidence) { e.Candidate.PlatformRevision = strings.Repeat("b", 40) },
		func(e *LifecycleEvidence) { e.Candidate.PlatformVersion = "different" },
		func(e *LifecycleEvidence) { e.Candidate.GameVersion = "different" },
		func(e *LifecycleEvidence) { e.Candidate.ImageDigest = "sha256:" + strings.Repeat("b", 64) },
		func(e *LifecycleEvidence) { e.AdapterID = "different" },
		func(e *LifecycleEvidence) { e.AdapterContract.Revision++ },
		func(e *LifecycleEvidence) { e.AdapterContract.Version.Minor++ },
		func(e *LifecycleEvidence) { e.KitVersion = "0.0.0" },
		func(e *LifecycleEvidence) { e.RunURL = "http://example.invalid" },
		func(e *LifecycleEvidence) { e.ArtifactDigest = "latest" },
		func(e *LifecycleEvidence) { e.Checks = e.Checks[:len(e.Checks)-1] },
		func(e *LifecycleEvidence) { e.Checks[1] = e.Checks[0] },
		func(e *LifecycleEvidence) { e.Checks[0].Result = "not-run" },
	}
	for i, mutate := range mutations {
		e := evidenceFor(d)
		mutate(&e)
		result := Run(d, fixtureCandidate(), fixturesFor(d), &e)
		if result.State != Rejected || result.Lifecycle != nil {
			t.Fatalf("mismatched evidence %d accepted", i)
		}
	}
	candidate := fixtureCandidate()
	candidate.GameVersion = "unknown"
	e := evidenceFor(d)
	e.Candidate = candidate
	if result := Run(d, candidate, fixturesFor(d), &e); result.State != Rejected {
		t.Fatal("unknown game version certified")
	}
	e = evidenceFor(d)
	badFixtures := Fixtures{Valid: []json.RawMessage{json.RawMessage(`{"password":"conformance-canary"}`)}, Invalid: []json.RawMessage{json.RawMessage(`null`)}}
	if result := Run(d, fixtureCandidate(), badFixtures, &e); result.State != Rejected || result.Lifecycle != nil {
		t.Fatal("evidence overrode failed contract check")
	}
}

func TestInvalidIdentityNeverCallsRenderer(t *testing.T) {
	t.Parallel()
	for _, mutate := range []func(*Candidate){
		func(c *Candidate) { c.PlatformRevision = "not-a-sha" }, func(c *Candidate) { c.ImageDigest = "latest" }, func(c *Candidate) { c.GameVersion = "invalid\nvalue" }, func(c *Candidate) { c.PlatformVersion = "" },
	} {
		d := synthetic.Definition()
		called := false
		d.RenderSettings = func(json.RawMessage) (map[string][]byte, error) { called = true; return nil, nil }
		c := fixtureCandidate()
		mutate(&c)
		if r := Run(d, c, fixturesFor(d), nil); r.State != Rejected || called {
			t.Fatal("invalid candidate reached renderer")
		}
	}
	d := synthetic.Definition()
	d.Contract.Version.Major = 99
	d.RenderSettings = func(json.RawMessage) (map[string][]byte, error) {
		t.Fatal("incompatible renderer called")
		return nil, nil
	}
	Run(d, fixtureCandidate(), fixturesFor(d), nil)
}

// Exercise the kit's resource inspection against independently corrupted real
// planner output. The planner and the kit are both real; neither is mocked.
func TestResourceChecksDetectInjectedAuthority(t *testing.T) {
	t.Parallel()
	d := synthetic.Definition()
	c := fixtureCandidate()
	plan, err := kube.Build(serverFor(d, c, json.RawMessage(`{}`)), d)
	if err != nil {
		t.Fatal(err)
	}
	if !endpointsIsolated(plan, d) || !pathsIsolated(plan, d) || !workloadRestricted(plan, d, c) || !readinessFixed(plan, d) {
		t.Fatal("clean plan rejected")
	}
	p := plan
	p.PlayerService = plan.PlayerService.DeepCopy()
	p.PlayerService.Spec.Ports = append(p.PlayerService.Spec.Ports, corev1.ServicePort{Name: "admin", Port: 9999})
	if endpointsIsolated(p, d) {
		t.Fatal("extra service endpoint accepted")
	}
	p = plan
	p.Workload = plan.Workload.DeepCopy()
	p.Workload.Spec.Template.Spec.Containers[0].Ports = append(p.Workload.Spec.Template.Spec.Containers[0].Ports, corev1.ContainerPort{Name: "admin", ContainerPort: 9999})
	if endpointsIsolated(p, d) {
		t.Fatal("extra pod endpoint accepted")
	}
	p = plan
	p.Workload = plan.Workload.DeepCopy()
	p.Workload.Spec.Template.Spec.Containers[0].VolumeMounts[0].MountPath = "/other"
	if pathsIsolated(p, d) {
		t.Fatal("undeclared mount accepted")
	}
	for _, mutate := range []func(*corev1.PodSpec){
		func(p *corev1.PodSpec) { p.HostNetwork = true },
		func(p *corev1.PodSpec) {
			p.Volumes = append(p.Volumes, corev1.Volume{VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "private"}}})
		},
		func(p *corev1.PodSpec) {
			p.Containers[0].Env = []corev1.EnvVar{{Name: "PASSWORD", Value: "conformance-canary"}}
		},
		func(p *corev1.PodSpec) { p.Containers[0].SecurityContext.AllowPrivilegeEscalation = ptr.To(true) },
		func(p *corev1.PodSpec) { p.Containers[0].Image = "registry.example/game:latest" },
		func(p *corev1.PodSpec) { p.SecurityContext.RunAsUser = ptr.To[int64](0) },
	} {
		p = plan
		p.Workload = plan.Workload.DeepCopy()
		mutate(&p.Workload.Spec.Template.Spec)
		if workloadRestricted(p, d, c) {
			t.Fatal("unsafe workload accepted")
		}
	}
	p = plan
	p.Workload = plan.Workload.DeepCopy()
	p.Workload.Spec.Template.Spec.Containers[0].ReadinessProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: []string{"sh", "-c", "arbitrary"}}}}
	if readinessFixed(p, d) {
		t.Fatal("arbitrary readiness command accepted")
	}
}

func TestDigestPinsAcceptOfficialShortNamesButNeverTags(t *testing.T) {
	t.Parallel()
	digest := "sha256:" + strings.Repeat("a", 64)
	for _, image := range []string{"busybox@" + digest, "registry.example/team/game@" + digest} {
		if !hasDigest(image) {
			t.Fatalf("immutable image %q rejected", image)
		}
	}
	for _, image := range []string{"busybox", "busybox:latest", "busybox:latest@" + digest, "@" + digest, "busybox@latest", "busybox@" + digest + "@" + digest} {
		if hasDigest(image) {
			t.Fatalf("invalid immutable image %q accepted", image)
		}
	}
}
