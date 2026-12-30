// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

// Package installcontract checks whole live/admitted objects against sealed
// signed templates and reviewed Kubernetes defaults. Admission output does not
// define the contract: dry-run and actual readbacks are checked independently.
// Original identity, mutation ordering, policy behavior and quiescence remain
// responsibilities of the installer engine.
package installcontract

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/gobha-me/arcadectl/internal/installbaseline"
	"github.com/gobha-me/arcadectl/internal/installrender"
	"github.com/gobha-me/arcadectl/internal/installstate"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	crdv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
)

const maxObjectBytes = 1024 * 1024

var (
	ErrInvalid  = errors.New("invalid installation template contract")
	ErrIdentity = errors.New("installation resource original identity is unproved")
	ErrDrift    = errors.New("installation resource differs from the signed contract")
	ErrCRD      = errors.New("installation CRD storage, conversion or establishment is unsafe")
	nonceID     = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

type Contract struct {
	plan      *installrender.Plan
	baseline  *installbaseline.Plan
	resources map[installstate.Key]installrender.Resource
	templates map[templateKey]*Template
}

type templateKey struct {
	key    installstate.Key
	paused bool
}

// Template is a sealed signed desired state. Paused variants exist only for the
// two controller Deployments, never for the API admission Deployment.
type Template struct {
	contract *Contract
	resource installrender.Resource
	key      installstate.Key
	expected runtime.Object
	hash     string
	paused   bool
	// Private normalized signed-side bytes only. Every live comparison still
	// normalizes its freshly observed spec; no live match or identity is cached.
	crdSpec []byte
	// Immutable optimization hint from the private signed spec, not a live
	// match verdict. Fresh observations still require complete normalization.
	crdShallow bool
	// Pure strict conversion only, keyed by complete bounded JSON bytes or an
	// exactly bound owned whole JSON operand. Every match still checks fresh
	// identity, journal, whole shape and raw CRD fields.
	decoded observedDecodeMemo
}

func New(plan *installrender.Plan) (*Contract, error) {
	if !plan.IsTrusted() {
		return nil, ErrInvalid
	}
	c := &Contract{plan: plan, resources: map[installstate.Key]installrender.Resource{}, templates: map[templateKey]*Template{}}
	for _, r := range plan.Resources() {
		o := r.Object
		key := installstate.Key{APIVersion: o.GetAPIVersion(), Kind: o.GetKind(), Namespace: o.GetNamespace(), Name: o.GetName()}
		if _, duplicate := c.resources[key]; duplicate {
			return nil, ErrInvalid
		}
		c.resources[key] = r
		for _, paused := range []bool{false, true} {
			if paused && (key.Kind != "Deployment" || r.Phase != installrender.Controllers) {
				continue
			}
			template, err := c.compileTemplate(key, paused)
			if err != nil {
				return nil, err
			}
			c.templates[templateKey{key, paused}] = template
		}
	}
	return c, nil
}

func (c *Contract) Template(key installstate.Key, paused bool) (*Template, error) {
	if c == nil || !c.plan.IsTrusted() && !c.baseline.IsTrusted() {
		return nil, ErrInvalid
	}
	t := c.templates[templateKey{key, paused}]
	if t == nil {
		return nil, ErrInvalid
	}
	// Signed compilation is immutable and public object accessors are defensive.
	// Only pure conversion of identical complete bytes may be memoized; no live
	// identity, observation, shape-match verdict or effect authority is reused.
	return t, nil
}

func (c *Contract) compileTemplate(key installstate.Key, paused bool) (*Template, error) {
	r, exists := c.resources[key]
	if !exists || paused && (key.Kind != "Deployment" || r.Phase != installrender.Controllers) {
		return nil, ErrInvalid
	}
	r.Object = r.Object.DeepCopy()
	if paused {
		if err := unstructured.SetNestedField(r.Object.Object, int64(0), "spec", "replicas"); err != nil {
			return nil, ErrInvalid
		}
	}
	body, err := json.Marshal(r.Object.Object)
	if err != nil {
		return nil, ErrInvalid
	}
	sum := sha256.Sum256(body)
	expected, err := decode(r.Object)
	if err != nil {
		return nil, err
	}
	defaults(expected)
	t := &Template{contract: c, resource: r, key: key, expected: expected, hash: hex.EncodeToString(sum[:]), paused: paused}
	if key.Kind == "CustomResourceDefinition" {
		t.crdSpec = normalizedCRDSpec(r.Object)
		raw, _, _ := unstructured.NestedFieldNoCopy(r.Object.Object, "spec")
		spec, ok := raw.(map[string]any)
		t.crdShallow = ok && spec != nil && sameObservedJSON(spec, spec)
	}
	return t, nil
}

func (t *Template) Hash() string {
	if t == nil {
		return ""
	}
	return t.hash
}
func (t *Template) Key() installstate.Key {
	if t == nil {
		return installstate.Key{}
	}
	return t.key
}
func (t *Template) Retained() bool { return t != nil && t.resource.Retained }
func (t *Template) Phase() installrender.Phase {
	if t == nil {
		return ""
	}
	return t.resource.Phase
}

// PodTemplate returns a defensive copy of the signed, independently defaulted
// Deployment template. It grants no Pod mutation or live ownership authority.
func (t *Template) PodTemplate() (*corev1.PodTemplateSpec, error) {
	if t == nil {
		return nil, ErrInvalid
	}
	d, ok := t.expected.(*appsv1.Deployment)
	if !ok || d == nil {
		return nil, ErrInvalid
	}
	return d.Spec.Template.DeepCopy(), nil
}

// Candidate produces only reviewed raw desired fields plus a public mutation
// nonce. The engine must journal that exact nonce BEFORE sending this object.
// Namespace creation belongs exclusively to the durable bootstrap workflow.
func (t *Template) Candidate(nonce string) (*unstructured.Unstructured, error) {
	if t == nil || t.expected == nil || t.key.Kind == "Namespace" || !nonceID.MatchString(nonce) {
		return nil, ErrInvalid
	}
	o := t.resource.Object.DeepCopy()
	a := o.GetAnnotations()
	if a == nil {
		a = map[string]string{}
	}
	a[installstate.MutationAnnotation] = nonce
	o.SetAnnotations(a)
	return o, nil
}

// MatchLive's UID must be durable original inventory, never a freshly looked-up
// name. Status is evaluated separately by readiness/storage checks. Unknown
// fields are refused before typed conversion can discard them.
func (t *Template) MatchLive(object *unstructured.Unstructured, originalUID types.UID) error {
	if object == nil || originalUID == "" || object.GetUID() != originalUID || !identity(object.GetResourceVersion()) {
		if t != nil {
			t.decoded.clear()
		}
		return ErrIdentity
	}
	return t.match(object, nil)
}

// MatchLiveAdmissionObject returns a defensive, unnormalized typed policy or
// binding ONLY after the same complete original-identity and signed-shape match.
// The exact fresh bytes use case-sensitive strict admission decoding even when
// the ordinary decoder memo is warm. Status, health and relationships are still
// fresh caller checks, never a cached match verdict or authorization capability.
func (t *Template) MatchLiveAdmissionObject(object *unstructured.Unstructured, originalUID types.UID) (runtime.Object, error) {
	if t == nil || t.key.APIVersion != "admissionregistration.k8s.io/v1" || (t.key.Kind != "ValidatingAdmissionPolicy" && t.key.Kind != "ValidatingAdmissionPolicyBinding") {
		if t != nil {
			t.decoded.clear()
		}
		return nil, ErrInvalid
	}
	if object == nil || originalUID == "" || object.GetUID() != originalUID || !identity(object.GetResourceVersion()) {
		t.decoded.clear()
		return nil, ErrIdentity
	}
	var observed runtime.Object
	if err := t.matchWithAdmissionResult(object, nil, &observed); err != nil {
		return nil, err
	}
	return observed, nil
}

// MatchAdmitted checks shape only. It grants no ownership and does not prove
// that the actual write took effect. The engine checks actual readback again.
func (t *Template) MatchAdmitted(object *unstructured.Unstructured) error {
	return t.match(object, nil)
}

// MatchNamespace additionally binds dynamic journal annotations to the sealed
// original Namespace observation; arbitrary annotation exemptions are forbidden.
func (t *Template) MatchNamespace(object *unstructured.Unstructured, journal *installstate.Snapshot) error {
	if object == nil || journal == nil || t == nil || t.key.Kind != "Namespace" || journal.Anchor().Namespace != t.key.Name || journal.Anchor().UID != object.GetUID() || journal.ResourceVersion() != object.GetResourceVersion() {
		if t != nil {
			t.decoded.clear()
		}
		return ErrIdentity
	}
	return t.match(object, journal)
}

func (t *Template) match(object *unstructured.Unstructured, journal *installstate.Snapshot) error {
	return t.matchWithAdmissionResult(object, journal, nil)
}

func (t *Template) matchWithAdmissionResult(object *unstructured.Unstructured, journal *installstate.Snapshot, admissionResult *runtime.Object) (resultErr error) {
	if t == nil || t.expected == nil || object == nil || object.GetAPIVersion() != t.key.APIVersion || object.GetKind() != t.key.Kind || object.GetName() != t.key.Name || object.GetNamespace() != t.key.Namespace {
		if t != nil {
			t.decoded.clear()
		}
		return ErrInvalid
	}
	// A refused whole shape must not retain even its pure successful conversion.
	// Clearing a concurrent newer conversion is harmless: this memo is never
	// evidence or authority, only bounded optional local work reuse.
	defer func() {
		if resultErr != nil {
			t.decoded.clear()
		}
	}()
	if object.GetDeletionTimestamp() != nil || len(object.GetOwnerReferences()) != 0 || len(object.GetFinalizers()) != 0 {
		return ErrDrift
	}
	var actual runtime.Object
	var err error
	if t.key.Kind == "CustomResourceDefinition" && admissionResult == nil {
		actual, err = t.decodeObservedCRDForCheck(object)
	} else {
		actual, err = t.decodeObservedMode(object, admissionResult != nil)
	}
	if err != nil {
		return err
	}
	var unnormalized runtime.Object
	if admissionResult != nil {
		unnormalized = copyObservedOwning(actual)
	}
	m, err := meta.Accessor(actual)
	if err != nil {
		return ErrInvalid
	}
	if m.GetUID() != "" && !identity(string(m.GetUID())) || m.GetResourceVersion() != "" && !identity(m.GetResourceVersion()) || m.GetGeneration() < 0 {
		return ErrIdentity
	}
	m.SetUID("")
	m.SetResourceVersion("")
	m.SetGeneration(0)
	m.SetCreationTimestamp(metav1.Time{})
	m.SetManagedFields(nil)
	m.SetOwnerReferences(nil)
	m.SetFinalizers(nil)
	if m.GetSelfLink() != "" || m.GetGenerateName() != "" || m.GetDeletionGracePeriodSeconds() != nil {
		return ErrDrift
	}
	a := m.GetAnnotations()
	if nonce, exists := a[installstate.MutationAnnotation]; exists {
		if !nonceID.MatchString(nonce) {
			return ErrDrift
		}
		delete(a, installstate.MutationAnnotation)
	}
	if t.key.Kind == "Deployment" {
		if revision, exists := a["deployment.kubernetes.io/revision"]; exists {
			v, err := strconv.ParseUint(revision, 10, 64)
			if err != nil || v == 0 || len(revision) > 20 || strconv.FormatUint(v, 10) != revision {
				return ErrDrift
			}
			delete(a, "deployment.kubernetes.io/revision")
		}
	}
	if t.key.Kind == "Namespace" {
		if journal == nil || a[installstate.BootstrapAnnotation] != journal.Anchor().InstallationID || !bytes.Equal([]byte(a[installstate.Annotation]), journal.Bytes()) {
			return ErrIdentity
		}
		delete(a, installstate.BootstrapAnnotation)
		delete(a, installstate.Annotation)
	}
	if len(a) == 0 {
		a = nil
	}
	m.SetAnnotations(a)
	switch o := actual.(type) {
	case *appsv1.Deployment:
		o.Status = appsv1.DeploymentStatus{}
		if o.Spec.Template.Spec.DeprecatedServiceAccount != "" && o.Spec.Template.Spec.DeprecatedServiceAccount != o.Spec.Template.Spec.ServiceAccountName {
			return ErrDrift
		}
		o.Spec.Template.Spec.DeprecatedServiceAccount = ""
	case *corev1.Service:
		if !validAllocation(o) {
			return ErrDrift
		}
		o.Spec.ClusterIP = ""
		o.Spec.ClusterIPs = nil
		o.Spec.IPFamilies = nil
		o.Status = corev1.ServiceStatus{}
	case *corev1.Namespace:
		labels := o.Labels
		if labels["kubernetes.io/metadata.name"] != t.key.Name {
			return ErrDrift
		}
		delete(labels, "kubernetes.io/metadata.name")
		o.Status = corev1.NamespaceStatus{}
	case *crdv1.CustomResourceDefinition:
		// Nested schema unions have custom JSON decoders. Compare their raw
		// signed shape too, so unknown schema fields cannot disappear there.
		if !t.matchCRDSpec(object) {
			return ErrDrift
		}
		o.Status = crdv1.CustomResourceDefinitionStatus{}
	case *admissionv1.ValidatingAdmissionPolicy:
		o.Status = admissionv1.ValidatingAdmissionPolicyStatus{}
	}
	// Strict decoding and the raw CRD comparison have already rejected unknown
	// fields. Kubernetes semantic equality additionally compares quantities by
	// numeric value, including different formats (64Mi == 67108864 bytes).
	// The privately compiled expected graph is immutable, and the pinned
	// semantic comparison reads both operands without mutating them. Only the
	// actual copy is normalized (CRD Spec is read-only); do not allocate
	// another whole signed object merely to read it during this comparison.
	if !apiequality.Semantic.DeepEqual(t.expected, actual) {
		return ErrDrift
	}
	if admissionResult != nil {
		*admissionResult = unnormalized
	}
	return nil
}

// UpdateCandidate preserves only original UID/RV, validated server revision,
// and validated Service allocation. It does not copy unknown live fields.
// The previous template must independently match before construction.
func (t *Template) UpdateCandidate(previous *Template, live *unstructured.Unstructured, originalUID types.UID, nonce string) (*unstructured.Unstructured, error) {
	if t == nil || previous == nil || t.contract == nil || previous.contract == nil || t.contract.baseline != nil || previous.contract.baseline != nil || t.key != previous.key || t.contract.plan.Namespace() != previous.contract.plan.Namespace() || t.contract.plan.Profile().ID != previous.contract.plan.Profile().ID || previous.MatchLive(live, originalUID) != nil {
		return nil, ErrDrift
	}
	if t.key.Kind == "CustomResourceDefinition" && !previous.sameSignedCRDSpec(t) {
		return nil, ErrCRD
	}
	o, err := t.Candidate(nonce)
	if err != nil {
		return nil, err
	}
	o.SetUID(originalUID)
	o.SetResourceVersion(live.GetResourceVersion())
	if t.key.Kind == "Service" {
		for _, name := range []string{"clusterIP", "clusterIPs", "ipFamilies", "ipFamilyPolicy"} {
			value, exists, err := unstructured.NestedFieldCopy(live.Object, "spec", name)
			if err != nil || !exists {
				return nil, ErrDrift
			}
			if err := unstructured.SetNestedField(o.Object, value, "spec", name); err != nil {
				return nil, ErrInvalid
			}
		}
	}
	if t.key.Kind == "Deployment" {
		if revision := live.GetAnnotations()["deployment.kubernetes.io/revision"]; revision != "" {
			a := o.GetAnnotations()
			a["deployment.kubernetes.io/revision"] = revision
			o.SetAnnotations(a)
		}
	}
	return o, nil
}

func identity(value string) bool {
	return value != "" && len(value) <= 128 && !strings.ContainsAny(value, "\r\n\x00")
}

func decode(object *unstructured.Unstructured) (runtime.Object, error) {
	body, err := json.Marshal(object.Object)
	if err != nil || len(body) > maxObjectBytes {
		return nil, ErrInvalid
	}
	return decodeBody(object.GetAPIVersion()+"/"+object.GetKind(), body)
}

func decodeBody(kind string, body []byte) (runtime.Object, error) {
	var result runtime.Object
	switch kind {
	case "v1/Namespace":
		result = &corev1.Namespace{}
	case "v1/ServiceAccount":
		result = &corev1.ServiceAccount{}
	case "v1/Service":
		result = &corev1.Service{}
	case "networking.k8s.io/v1/NetworkPolicy":
		result = &networkingv1.NetworkPolicy{}
	case "apps/v1/Deployment":
		result = &appsv1.Deployment{}
	case "rbac.authorization.k8s.io/v1/Role":
		result = &rbacv1.Role{}
	case "rbac.authorization.k8s.io/v1/RoleBinding":
		result = &rbacv1.RoleBinding{}
	case "rbac.authorization.k8s.io/v1/ClusterRole":
		result = &rbacv1.ClusterRole{}
	case "rbac.authorization.k8s.io/v1/ClusterRoleBinding":
		result = &rbacv1.ClusterRoleBinding{}
	case "admissionregistration.k8s.io/v1/ValidatingAdmissionPolicy":
		result = &admissionv1.ValidatingAdmissionPolicy{}
	case "admissionregistration.k8s.io/v1/ValidatingAdmissionPolicyBinding":
		result = &admissionv1.ValidatingAdmissionPolicyBinding{}
	case "apiextensions.k8s.io/v1/CustomResourceDefinition":
		result = &crdv1.CustomResourceDefinition{}
	default:
		return nil, ErrInvalid
	}
	if len(body) > maxObjectBytes {
		return nil, ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(result); err != nil {
		return nil, ErrDrift
	}
	if err := d.Decode(&struct{}{}); err != io.EOF {
		return nil, ErrDrift
	}
	return result, nil
}

func validAllocation(o *corev1.Service) bool {
	if len(o.Spec.ClusterIPs) != 1 || len(o.Spec.IPFamilies) != 1 || o.Spec.ClusterIP != o.Spec.ClusterIPs[0] || o.Spec.IPFamilyPolicy == nil || *o.Spec.IPFamilyPolicy != corev1.IPFamilyPolicySingleStack {
		return false
	}
	ip, err := netip.ParseAddr(o.Spec.ClusterIP)
	return err == nil && ip.IsGlobalUnicast() && ip.Zone() == "" && !ip.Is4In6() && (ip.Is4() && o.Spec.IPFamilies[0] == corev1.IPv4Protocol || ip.Is6() && o.Spec.IPFamilies[0] == corev1.IPv6Protocol)
}

func sameCRDSpec(a, b *unstructured.Unstructured) bool {
	aa, bb := normalizedCRDSpec(a), normalizedCRDSpec(b)
	return aa != nil && bb != nil && bytes.Equal(aa, bb)
}

func normalizedCRDSpec(o *unstructured.Unstructured) []byte {
	if o == nil {
		return nil
	}
	spec, exists, err := unstructured.NestedMap(o.Object, "spec")
	if err != nil || !exists || spec == nil {
		return nil
	}
	if _, exists := spec["conversion"]; !exists {
		spec["conversion"] = map[string]any{"strategy": "None"}
	}
	// An absent deprecated false field is equivalent to explicitly false.
	if value, exists := spec["preserveUnknownFields"]; exists && value == false {
		delete(spec, "preserveUnknownFields")
	}
	body, err := json.Marshal(spec)
	if err != nil {
		return nil
	}
	// Integral int64/float64 values compare by encoded JSON shape, with every
	// unknown nested key retained. The private copy never aliases the input.
	return body
}

func (t *Template) matchCRDSpec(live *unstructured.Unstructured) bool {
	if t == nil || t.crdSpec == nil {
		return false
	}
	var got []byte
	if t.crdShallow {
		got = normalizedCRDSpecShallow(live)
	} else {
		got = normalizedCRDSpec(live)
	}
	return got != nil && bytes.Equal(t.crdSpec, got)
}

func (t *Template) sameSignedCRDSpec(target *Template) bool {
	return t != nil && target != nil && t.crdSpec != nil && target.crdSpec != nil && bytes.Equal(t.crdSpec, target.crdSpec)
}
