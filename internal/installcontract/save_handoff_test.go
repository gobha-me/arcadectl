// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package installcontract

import (
	"slices"
	"testing"

	"github.com/gobha-me/arcadectl/internal/installrender"
	"github.com/gobha-me/arcadectl/internal/savehandoff"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
)

func TestSignedSaveHandoffNetworkContract(t *testing.T) {
	current := testContract(t, false)
	namespace := current.plan.Namespace()
	name := "arcadectl-save-handoff"
	controller := map[string]string{"app.kubernetes.io/name": "arcadectl-controller"}
	api := map[string]string{"app.kubernetes.io/name": "arcadectl-api"}
	service := mustTemplate(t, current, "Service", name, false)
	policy := mustTemplate(t, current, "NetworkPolicy", name, false)
	for _, template := range []*Template{service, policy} {
		if template.Key().Namespace != namespace || template.Retained() || template.Phase() != installrender.Controllers {
			t.Fatalf("unexpected ownership for %s", template.Key().Kind)
		}
	}
	spec := service.expected.(*corev1.Service).Spec
	if spec.Type != corev1.ServiceTypeClusterIP || spec.ClusterIP != "" || len(spec.ExternalIPs) != 0 ||
		!apiequality.Semantic.DeepEqual(spec.Selector, controller) ||
		len(spec.Ports) != 1 || spec.Ports[0] != (corev1.ServicePort{Name: "save-handoff", Port: 9444, TargetPort: intstr.FromInt32(9444), Protocol: corev1.ProtocolTCP}) {
		t.Fatal("handoff Service differs from the dedicated internal port")
	}
	if dns, err := savehandoff.ServiceDNSName(namespace); err != nil || dns != name+"."+namespace+".svc" || savehandoff.Port != "9444" {
		t.Fatal("signed Service address differs from the transport address")
	}
	tcp := corev1.ProtocolTCP
	want := networkingv1.NetworkPolicySpec{
		PodSelector: metav1.LabelSelector{MatchLabels: controller},
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		Ingress: []networkingv1.NetworkPolicyIngressRule{
			{
				From:  []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: api}}},
				Ports: []networkingv1.NetworkPolicyPort{{Protocol: &tcp, Port: ptr.To(intstr.FromInt32(9444))}},
			},
			{Ports: []networkingv1.NetworkPolicyPort{{Protocol: &tcp, Port: ptr.To(intstr.FromInt32(8081))}}},
		},
	}
	got := policy.expected.(*networkingv1.NetworkPolicy)
	if !apiequality.Semantic.DeepEqual(want, got.Spec) {
		t.Fatal("handoff ingress must select only same-namespace API pods on TCP 9444 and preserve TCP 8081")
	}
	live := liveObject(t, policy)
	live.Object["spec"].(map[string]any)["ingress"].([]any)[0].(map[string]any)["from"] = []any{}
	if policy.MatchLive(live, "original-uid") == nil {
		t.Fatal("admitted all-source handoff ingress drift")
	}
}

func TestSignedSaveHandoffOptionalLeafMountsPreserveProbes(t *testing.T) {
	current, legacy := testContract(t, false), testContract(t, true)
	for _, workload := range []struct{ name, leaf string }{
		{"arcadectl-controller", "arcadectl-save-handoff-controller"},
		{"arcadectl-api", "arcadectl-save-handoff-api"},
		{"arcadectl-destroy-controller", ""},
	} {
		t.Run(workload.name, func(t *testing.T) {
			pod, err := mustTemplate(t, current, "Deployment", workload.name, false).PodTemplate()
			if err != nil {
				t.Fatal(err)
			}
			old, err := mustTemplate(t, legacy, "Deployment", workload.name, false).PodTemplate()
			if err != nil {
				t.Fatal(err)
			}
			c, previous := pod.Spec.Containers[0], old.Spec.Containers[0]
			if !apiequality.Semantic.DeepEqual(c.ReadinessProbe, previous.ReadinessProbe) ||
				!apiequality.Semantic.DeepEqual(c.LivenessProbe, previous.LivenessProbe) ||
				!apiequality.Semantic.DeepEqual(c.Ports, previous.Ports) {
				t.Fatal("existing probes or workload ports changed")
			}
			if workload.leaf == "" {
				if !apiequality.Semantic.DeepEqual(pod.Spec.Volumes, old.Spec.Volumes) ||
					!apiequality.Semantic.DeepEqual(c.VolumeMounts, previous.VolumeMounts) {
					t.Fatal("unrelated controller acquired a handoff mount")
				}
				return
			}
			items := []corev1.KeyToPath{
				{Key: "tls.crt", Path: "tls.crt"}, {Key: "tls.key", Path: "tls.key"}, {Key: "ca.crt", Path: "ca.crt"},
			}
			wantMount := corev1.VolumeMount{Name: "save-handoff", MountPath: "/var/run/arcadectl/save-handoff", ReadOnly: true}
			wantVolume := corev1.Volume{Name: wantMount.Name, VolumeSource: corev1.VolumeSource{
				Secret: &corev1.SecretVolumeSource{SecretName: workload.leaf, Items: items, DefaultMode: ptr.To[int32](0440), Optional: ptr.To(true)},
			}}
			if !apiequality.Semantic.DeepEqual(pod.Spec.Volumes, append(old.Spec.Volumes, wantVolume)) ||
				!apiequality.Semantic.DeepEqual(c.VolumeMounts, append(previous.VolumeMounts, wantMount)) ||
				pod.Spec.SecurityContext == nil || !ptr.Equal(pod.Spec.SecurityContext.FSGroup, ptr.To[int64](65532)) {
				t.Fatal("expected only the optional workload leaf and trust, plus the existing volumes")
			}
			if workload.name == "arcadectl-controller" && !slices.Equal(c.Args, previous.Args) {
				t.Fatal("controller args changed when the optional projection was added")
			}
		})
	}
}
