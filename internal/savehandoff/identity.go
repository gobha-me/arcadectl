// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package savehandoff

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"time"
)

// IdentityBundle is the material the installer projects into one workload.
type IdentityBundle struct {
	CertificatePEM []byte
	PrivateKeyPEM  []byte
	TrustPEM       []byte
}

// Format keeps installation material out of ordinary diagnostic formatting.
func (IdentityBundle) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, "private save handoff identity")
}

// IssueIdentities generates separate API and controller identities for one installation.
// The CA key is only used for this issuance and is never returned or encoded.
func IssueIdentities(namespace string, notBefore, notAfter time.Time) (api, controller IdentityBundle, err error) {
	name, err := ServiceDNSName(namespace)
	if err != nil {
		return api, controller, err
	}
	identity, err := APIIdentity(namespace)
	if err != nil {
		return api, controller, err
	}
	uri, err := url.Parse(identity)
	if err != nil {
		return api, controller, errors.New("invalid save handoff API identity")
	}
	if notBefore.IsZero() || !notAfter.After(notBefore) {
		return api, controller, errors.New("invalid save handoff certificate validity")
	}
	public, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return api, controller, errors.New("could not generate handoff authority key")
	}
	authority, err := certificateTemplate(notBefore, notAfter)
	if err != nil {
		return api, controller, err
	}
	authority.IsCA = true
	authority.BasicConstraintsValid = true
	authority.MaxPathLenZero = true
	authority.KeyUsage = x509.KeyUsageCertSign
	authorityDER, err := x509.CreateCertificate(rand.Reader, authority, authority, public, signer)
	if err != nil {
		return api, controller, errors.New("could not create handoff trust certificate")
	}

	clientCertificate, err := certificateTemplate(notBefore, notAfter)
	if err != nil {
		return api, controller, err
	}
	clientCertificate.URIs = []*url.URL{uri}
	clientCertificate.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	api, err = issuePeer(clientCertificate, authority, signer, authorityDER)
	if err != nil {
		return IdentityBundle{}, IdentityBundle{}, err
	}

	serviceCertificate, err := certificateTemplate(notBefore, notAfter)
	if err != nil {
		return IdentityBundle{}, IdentityBundle{}, err
	}
	serviceCertificate.DNSNames = []string{name}
	serviceCertificate.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	controller, err = issuePeer(serviceCertificate, authority, signer, authorityDER)
	if err != nil {
		return IdentityBundle{}, IdentityBundle{}, err
	}
	return api, controller, nil
}

func certificateTemplate(notBefore, notAfter time.Time) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, errors.New("could not generate save handoff certificate serial")
	}
	return &x509.Certificate{
		SerialNumber: serial.Add(serial, big.NewInt(1)),
		NotBefore:    notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature,
	}, nil
}

func issuePeer(leaf, authority *x509.Certificate, signer ed25519.PrivateKey, authorityDER []byte) (IdentityBundle, error) {
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return IdentityBundle{}, errors.New("could not generate save handoff peer key")
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, authority, public, signer)
	if err != nil {
		return IdentityBundle{}, errors.New("could not issue save handoff peer certificate")
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return IdentityBundle{}, errors.New("could not encode save handoff peer key")
	}
	return IdentityBundle{
		CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		PrivateKeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		TrustPEM:       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authorityDER}),
	}, nil
}
