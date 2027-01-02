// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package installengine

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/gobha-me/arcadectl/internal/canonicaljson"
	"github.com/gobha-me/arcadectl/internal/installpackage"
	"github.com/gobha-me/arcadectl/internal/installrender"
	"github.com/gobha-me/arcadectl/internal/installstate"
	"github.com/gobha-me/arcadectl/internal/privatefs"
	"github.com/gobha-me/arcadectl/internal/savehandoff"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	saveHandoffCandidateMaxBytes = 16 * 1024
	saveHandoffTrustKey          = "ca.crt"
)

type saveHandoffLeaf struct {
	Nonce       string `json:"nonce"`
	Certificate []byte `json:"certificate"`
	Key         []byte `json:"key"`
}

type saveHandoffCandidateDocument struct {
	Version       string              `json:"version"`
	Anchor        installstate.Anchor `json:"anchor"`
	TargetPackage string              `json:"targetPackage"`
	Trust         []byte              `json:"trust"`
	API           saveHandoffLeaf     `json:"api"`
	Controller    saveHandoffLeaf     `json:"controller"`
}

// saveHandoffCandidate is a private, pre-effect pair for a fresh installation.
// Only the protected file codec serializes the document. The candidate supplies
// no authority to create or adopt a Secret.
type saveHandoffCandidate struct {
	engine       *Engine
	document     saveHandoffCandidateDocument
	body         []byte
	fileIdentity privatefs.FileIdentity
}

func (saveHandoffCandidate) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "private save handoff credentials")
}

func saveHandoffCandidateName(anchor installstate.Anchor) string {
	return "save-handoff-credentials-" + anchor.InstallationID + ".json"
}

func saveHandoffPhase(name string) installrender.Phase {
	switch name {
	case installrender.SaveHandoffAPISecret:
		return installrender.API
	case installrender.SaveHandoffControllerSecret:
		return installrender.Controllers
	default:
		return ""
	}
}

func saveHandoffRoleRecorded(d installstate.Document, name string) bool {
	return slices.ContainsFunc(d.Resources, func(r installstate.Resource) bool { return r.Key == secretKey(d.Namespace, name) })
}

func (e *Engine) saveHandoffCandidateSnapshot(ctx context.Context, s *installstate.Snapshot) (*installstate.Snapshot, error) {
	fresh, err := e.current(ctx, s)
	if err != nil {
		return nil, err
	}
	d := fresh.Document()
	plan := e.plans[d.TargetPackage]
	if d.Mode != installstate.Install || d.Stage != installstate.Applying || d.ActivePackage != "" ||
		!plan.IsTrusted() || plan.Manifest().SourceSHA == installrender.LegacySourceSHA {
		return nil, ErrInvalid
	}
	if p := d.Pending; p != nil && (d.Version != installpackage.JournalVersionV2 || plan.JournalVersion() != d.Version ||
		p.Action != installstate.Create || p.Key != secretKey(d.Namespace, p.Key.Name) || saveHandoffPhase(p.Key.Name) == "") {
		return nil, ErrInvalid
	}
	if saveHandoffRoleRecorded(d, installrender.SaveHandoffAPISecret) && saveHandoffRoleRecorded(d, installrender.SaveHandoffControllerSecret) {
		return nil, ErrInvalid
	}
	return fresh, nil
}

// prepareSaveHandoffCandidate stores both leaves and their common public root
// in one exclusive private file. Resume is always an explicit load.
func (e *Engine) prepareSaveHandoffCandidate(ctx context.Context, s *installstate.Snapshot, now, expiry time.Time) (*saveHandoffCandidate, error) {
	fresh, err := e.saveHandoffCandidateSnapshot(ctx, s)
	if err != nil {
		return nil, err
	}
	d := fresh.Document()
	if d.Pending != nil || saveHandoffRoleRecorded(d, installrender.SaveHandoffAPISecret) || saveHandoffRoleRecorded(d, installrender.SaveHandoffControllerSecret) {
		return nil, ErrInvalid
	}
	name := saveHandoffCandidateName(fresh.Anchor())
	if _, _, err := e.files.Read(name, saveHandoffCandidateMaxBytes); !errors.Is(err, privatefs.ErrNotFound) {
		return nil, ErrCredentials
	}
	api, controller, err := savehandoff.IssueIdentities(fresh.Anchor().Namespace, now, expiry)
	if err != nil || !bytes.Equal(api.TrustPEM, controller.TrustPEM) {
		return nil, ErrCredentials
	}
	apiNonce, err := installstate.NewID()
	if err != nil {
		return nil, ErrCredentials
	}
	controllerNonce, err := installstate.NewID()
	if err != nil {
		return nil, ErrCredentials
	}
	doc := saveHandoffCandidateDocument{
		Version: "v1", Anchor: fresh.Anchor(), TargetPackage: d.TargetPackage,
		Trust:      api.TrustPEM,
		API:        saveHandoffLeaf{Nonce: apiNonce, Certificate: api.CertificatePEM, Key: api.PrivateKeyPEM},
		Controller: saveHandoffLeaf{Nonce: controllerNonce, Certificate: controller.CertificatePEM, Key: controller.PrivateKeyPEM},
	}
	body, err := encodeSaveHandoffCandidate(doc, now)
	if err != nil {
		return nil, err
	}
	if _, err := e.current(ctx, fresh); err != nil {
		return nil, err
	}
	identity, err := e.files.CreateExclusive(name, body)
	if err != nil || e.files.MatchOriginal(name, saveHandoffCandidateMaxBytes, body, identity) != nil {
		return nil, ErrCredentials
	}
	return &saveHandoffCandidate{engine: e, document: doc, body: body, fileIdentity: identity}, nil
}

func (e *Engine) loadSaveHandoffCandidate(ctx context.Context, s *installstate.Snapshot, now time.Time) (*saveHandoffCandidate, error) {
	fresh, err := e.saveHandoffCandidateSnapshot(ctx, s)
	if err != nil {
		return nil, err
	}
	name := saveHandoffCandidateName(fresh.Anchor())
	body, identity, err := e.files.Read(name, saveHandoffCandidateMaxBytes)
	if err != nil {
		return nil, ErrCredentials
	}
	var doc saveHandoffCandidateDocument
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&doc) != nil || !matchesSaveHandoffCandidate(doc, fresh) {
		return nil, ErrCredentials
	}
	want, err := encodeSaveHandoffCandidate(doc, now)
	if err != nil || !bytes.Equal(want, body) {
		return nil, ErrCredentials
	}
	if _, err := e.current(ctx, fresh); err != nil {
		return nil, err
	}
	if e.files.ConfirmDurableComparing(name, identity, body) != nil {
		return nil, ErrCredentials
	}
	return &saveHandoffCandidate{engine: e, document: doc, body: body, fileIdentity: identity}, nil
}

func matchesSaveHandoffCandidate(doc saveHandoffCandidateDocument, s *installstate.Snapshot) bool {
	d := s.Document()
	if doc.Anchor != s.Anchor() || doc.TargetPackage != d.TargetPackage {
		return false
	}
	if p := d.Pending; p != nil {
		switch p.Key.Name {
		case installrender.SaveHandoffAPISecret:
			return p.CreateNonce == doc.API.Nonce
		case installrender.SaveHandoffControllerSecret:
			return p.CreateNonce == doc.Controller.Nonce
		default:
			return false
		}
	}
	return true
}

// recheckSaveHandoffCandidate compares the original seal against the current
// journal and the protected file after external admission or observation.
func (e *Engine) recheckSaveHandoffCandidate(ctx context.Context, s *installstate.Snapshot, c *saveHandoffCandidate, now time.Time) error {
	fresh, err := e.saveHandoffCandidateSnapshot(ctx, s)
	if err != nil {
		return err
	}
	if c == nil || c.engine != e || !matchesSaveHandoffCandidate(c.document, fresh) {
		return ErrCredentials
	}
	body, err := encodeSaveHandoffCandidate(c.document, now)
	if err != nil || !bytes.Equal(body, c.body) ||
		e.files.MatchOriginal(saveHandoffCandidateName(fresh.Anchor()), saveHandoffCandidateMaxBytes, c.body, c.fileIdentity) != nil {
		return ErrCredentials
	}
	return nil
}

func encodeSaveHandoffCandidate(doc saveHandoffCandidateDocument, now time.Time) ([]byte, error) {
	if doc.Version != "v1" || !nonceID.MatchString(doc.API.Nonce) || !nonceID.MatchString(doc.Controller.Nonce) ||
		doc.API.Nonce == doc.Controller.Nonce || validateSaveHandoffPair(doc, now) != nil {
		return nil, ErrCredentials
	}
	body, err := json.Marshal(doc)
	if err != nil || len(body) > saveHandoffCandidateMaxBytes {
		return nil, ErrCredentials
	}
	body, err = canonicaljson.CanonicalJSON(body)
	if err != nil {
		return nil, ErrCredentials
	}
	return body, nil
}

func validateSaveHandoffPair(doc saveHandoffCandidateDocument, now time.Time) error {
	roots, err := parseCertificates(doc.Trust)
	if now.IsZero() || err != nil || len(roots) != 1 {
		return ErrCredentials
	}
	root := roots[0]
	if !bytes.Equal(doc.Trust, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})) ||
		!root.IsCA || !root.MaxPathLenZero || root.KeyUsage != x509.KeyUsageCertSign ||
		!bytes.Equal(root.RawIssuer, root.RawSubject) || root.CheckSignatureFrom(root) != nil {
		return ErrCredentials
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	api, err := validateSaveHandoffLeaf(doc.API, root, pool, now, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return ErrCredentials
	}
	controller, err := validateSaveHandoffLeaf(doc.Controller, root, pool, now, x509.ExtKeyUsageServerAuth)
	if err != nil || bytes.Equal(api.RawSubjectPublicKeyInfo, controller.RawSubjectPublicKeyInfo) {
		return ErrCredentials
	}
	identity, err := savehandoff.APIIdentity(doc.Anchor.Namespace)
	if err != nil || len(api.URIs) != 1 || api.URIs[0].String() != identity || len(api.DNSNames) != 0 {
		return ErrCredentials
	}
	service, err := savehandoff.ServiceDNSName(doc.Anchor.Namespace)
	if err != nil || len(controller.DNSNames) != 1 || controller.DNSNames[0] != service || len(controller.URIs) != 0 {
		return ErrCredentials
	}
	return nil
}

func validateSaveHandoffLeaf(leaf saveHandoffLeaf, root *x509.Certificate, roots *x509.CertPool, now time.Time, usage x509.ExtKeyUsage) (*x509.Certificate, error) {
	key, _ := pem.Decode(leaf.Key)
	if key == nil || key.Type != "PRIVATE KEY" || len(key.Headers) != 0 || !bytes.Equal(leaf.Key, pem.EncodeToMemory(key)) {
		return nil, ErrCredentials
	}
	pair, err := tls.X509KeyPair(leaf.Certificate, leaf.Key)
	if err != nil || len(pair.Certificate) != 1 || !bytes.Equal(leaf.Certificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})) {
		return nil, ErrCredentials
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || cert.IsCA || cert.KeyUsage != x509.KeyUsageDigitalSignature || len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != usage ||
		len(cert.UnknownExtKeyUsage) != 0 || len(cert.IPAddresses) != 0 || len(cert.EmailAddresses) != 0 ||
		!cert.NotBefore.Equal(root.NotBefore) || !cert.NotAfter.Equal(root.NotAfter) || !cert.NotAfter.After(now) ||
		bytes.Equal(cert.RawSubjectPublicKeyInfo, root.RawSubjectPublicKeyInfo) {
		return nil, ErrCredentials
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
		return nil, ErrCredentials
	}
	return cert, nil
}

// projection materializes only the named role for use by a private Secret
// workflow. The returned Secret contains key bytes and must stay in that path.
func (c *saveHandoffCandidate) projection(name string) (*corev1.Secret, error) {
	if c == nil || c.document.Version != "v1" {
		return nil, ErrCredentials
	}
	var leaf saveHandoffLeaf
	switch name {
	case installrender.SaveHandoffAPISecret:
		leaf = c.document.API
	case installrender.SaveHandoffControllerSecret:
		leaf = c.document.Controller
	default:
		return nil, ErrInvalid
	}
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: c.document.Anchor.Namespace,
			Annotations: map[string]string{installstate.MutationAnnotation: leaf.Nonce},
		},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       bytes.Clone(leaf.Certificate),
			corev1.TLSPrivateKeyKey: bytes.Clone(leaf.Key),
			saveHandoffTrustKey:     bytes.Clone(c.document.Trust),
		},
	}, nil
}
