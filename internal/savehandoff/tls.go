// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

// Package savehandoff defines the authenticated transport for the private save service.
package savehandoff

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"slices"

	"k8s.io/apimachinery/pkg/util/validation"
)

const service = "arcadectl-save-handoff"

// ServiceDNSName is the installation-scoped name used for dialing and certificate verification.
func ServiceDNSName(namespace string) (string, error) {
	if len(validation.IsDNS1123Label(namespace)) != 0 {
		return "", errors.New("invalid save handoff namespace")
	}
	return service + "." + namespace + ".svc", nil
}

// APIIdentity is the identity URI on the installer-issued API client certificate.
func APIIdentity(namespace string) (string, error) {
	if _, err := ServiceDNSName(namespace); err != nil {
		return "", err
	}
	return "urn:arcadectl:save-handoff:" + namespace + ":api", nil
}

// ServerTLS verifies both the client's certificate chain and its exact API identity.
func ServerTLS(namespace string, certificate tls.Certificate, trustPEM []byte) (*tls.Config, error) {
	identity, err := APIIdentity(namespace)
	if err != nil {
		return nil, err
	}
	config, roots, err := peerTLS(certificate, trustPEM)
	if err != nil {
		return nil, err
	}
	config.ClientAuth = tls.RequireAndVerifyClientCert
	config.ClientCAs = roots
	config.VerifyConnection = func(connection tls.ConnectionState) error {
		if !verifiedPeerUsage(connection, x509.ExtKeyUsageClientAuth) {
			return errors.New("verified save handoff client certificate with client authentication required")
		}
		uris := connection.PeerCertificates[0].URIs
		if len(uris) != 1 || uris[0].String() != identity {
			return errors.New("unexpected save handoff client identity")
		}
		return nil
	}
	return config, nil
}

// ClientTLS verifies the controller certificate against the handoff trust bundle and service DNS name.
func ClientTLS(namespace string, certificate tls.Certificate, trustPEM []byte) (*tls.Config, error) {
	name, err := ServiceDNSName(namespace)
	if err != nil {
		return nil, err
	}
	config, roots, err := peerTLS(certificate, trustPEM)
	if err != nil {
		return nil, err
	}
	config.ServerName = name
	config.RootCAs = roots
	config.VerifyConnection = func(connection tls.ConnectionState) error {
		if !verifiedPeerUsage(connection, x509.ExtKeyUsageServerAuth) {
			return errors.New("verified save handoff controller certificate with server authentication required")
		}
		if !slices.Contains(connection.PeerCertificates[0].DNSNames, name) {
			return errors.New("unexpected save handoff controller identity")
		}
		return nil
	}
	return config, nil
}

func verifiedPeerUsage(connection tls.ConnectionState, want x509.ExtKeyUsage) bool {
	if len(connection.VerifiedChains) == 0 || len(connection.PeerCertificates) == 0 {
		return false
	}
	usages := connection.PeerCertificates[0].ExtKeyUsage
	return len(usages) == 1 && usages[0] == want
}

func peerTLS(certificate tls.Certificate, trustPEM []byte) (*tls.Config, *x509.CertPool, error) {
	roots := x509.NewCertPool()
	if len(certificate.Certificate) == 0 || certificate.PrivateKey == nil || !roots.AppendCertsFromPEM(trustPEM) {
		return nil, nil, errors.New("save handoff TLS material unavailable")
	}
	config := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{certificate},
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
	}
	return config, roots, nil
}
