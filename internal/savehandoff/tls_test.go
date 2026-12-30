// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package savehandoff

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"
)

func TestMutualTLSChecksExactPeers(t *testing.T) {
	const namespace = "arcadectl-system"
	trust, authority, sign := testAuthority(t)
	otherTrust, _, _ := testAuthority(t)
	serviceName, err := ServiceDNSName(namespace)
	if err != nil {
		t.Fatal(err)
	}
	apiName, err := APIIdentity(namespace)
	if err != nil {
		t.Fatal(err)
	}
	otherAPI, err := APIIdentity("other-install")
	if err != nil {
		t.Fatal(err)
	}
	controller := testPeer(t, authority, sign, serviceName, "", x509.ExtKeyUsageServerAuth)
	api := testPeer(t, authority, sign, "", apiName, x509.ExtKeyUsageClientAuth)
	wrongAPI := testPeer(t, authority, sign, "", otherAPI, x509.ExtKeyUsageClientAuth)
	wrongService := testPeer(t, authority, sign, "different.arcadectl-system.svc", "", x509.ExtKeyUsageServerAuth)
	wrongUsage := testPeer(t, authority, sign, "", apiName, x509.ExtKeyUsageServerAuth)
	unscopedAPI := testPeer(t, authority, sign, "", apiName)
	unscopedController := testPeer(t, authority, sign, serviceName, "", x509.ExtKeyUsageAny)
	expiredValidity := *authority
	expiredValidity.NotBefore = time.Now().Add(-2 * time.Hour)
	expiredValidity.NotAfter = time.Now().Add(-time.Hour)
	expiredAPI := testPeer(t, &expiredValidity, sign, "", apiName, x509.ExtKeyUsageClientAuth)
	expiredController := testPeer(t, &expiredValidity, sign, serviceName, "", x509.ExtKeyUsageServerAuth)

	for _, check := range []struct {
		name       string
		api        tls.Certificate
		controller tls.Certificate
		apiTrust   []byte
		want       bool
	}{
		{name: "exact peers", api: api, controller: controller, apiTrust: trust, want: true},
		{name: "different API identity", api: wrongAPI, controller: controller, apiTrust: trust},
		{name: "API certificate without client use", api: wrongUsage, controller: controller, apiTrust: trust},
		{name: "API certificate with unrestricted usage", api: unscopedAPI, controller: controller, apiTrust: trust},
		{name: "controller certificate with unrestricted usage", api: api, controller: unscopedController, apiTrust: trust},
		{name: "expired API certificate", api: expiredAPI, controller: controller, apiTrust: trust},
		{name: "expired controller certificate", api: api, controller: expiredController, apiTrust: trust},
		{name: "different service DNS", api: api, controller: wrongService, apiTrust: trust},
		{name: "different trust root", api: api, controller: controller, apiTrust: otherTrust},
	} {
		t.Run(check.name, func(t *testing.T) {
			server, err := ServerTLS(namespace, check.controller, trust)
			if err != nil {
				t.Fatal(err)
			}
			client, err := ClientTLS(namespace, check.api, check.apiTrust)
			if err != nil {
				t.Fatal(err)
			}
			checkHandshake(t, server, client, check.want)
		})
	}

	t.Run("no API certificate", func(t *testing.T) {
		server, err := ServerTLS(namespace, controller, trust)
		if err != nil {
			t.Fatal(err)
		}
		client, err := ClientTLS(namespace, api, trust)
		if err != nil {
			t.Fatal(err)
		}
		client.Certificates = nil
		checkHandshake(t, server, client, false)
	})

	t.Run("TLS material required", func(t *testing.T) {
		if _, err := ServerTLS(namespace, controller, nil); err == nil {
			t.Fatal("accepted a missing handoff trust bundle")
		}
		if _, err := ClientTLS(namespace, tls.Certificate{}, trust); err == nil {
			t.Fatal("accepted a missing client keypair")
		}
		if _, err := ClientTLS("untrusted.namespace", api, trust); err == nil {
			t.Fatal("accepted an invalid installation namespace")
		}
	})
}

func checkHandshake(t *testing.T, serverConfig, clientConfig *tls.Config, want bool) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	clientConn, err := net.DialTimeout("tcp4", listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()
	serverConn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer serverConn.Close()
	deadline := time.Now().Add(2 * time.Second)
	if err := serverConn.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := clientConn.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	server := tls.Server(serverConn, serverConfig)
	client := tls.Client(clientConn, clientConfig)
	serverResult := make(chan error, 1)
	go func() { serverResult <- server.Handshake() }()
	clientErr := client.Handshake()
	serverErr := <-serverResult
	if got := clientErr == nil && serverErr == nil; got != want {
		t.Fatalf("handshake success = %v, want %v (server: %v, client: %v)", got, want, serverErr, clientErr)
	}
	if want && client.ConnectionState().NegotiatedProtocol != "http/1.1" {
		t.Fatalf("unexpected negotiated protocol %q", client.ConnectionState().NegotiatedProtocol)
	}
}

func testAuthority(t *testing.T) ([]byte, *x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	authority := &x509.Certificate{
		SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
	}
	encoded, err := x509.CreateCertificate(rand.Reader, authority, authority, public, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: encoded}), parsed, key
}

func testPeer(t *testing.T, authority *x509.Certificate, sign ed25519.PrivateKey, dns, identity string, usage ...x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{
		SerialNumber: serial, NotBefore: authority.NotBefore, NotAfter: authority.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usage,
	}
	if dns != "" {
		certificate.DNSNames = []string{dns}
	}
	if identity != "" {
		uri, err := url.Parse(identity)
		if err != nil {
			t.Fatal(err)
		}
		certificate.URIs = []*url.URL{uri}
	}
	encoded, err := x509.CreateCertificate(rand.Reader, certificate, authority, public, sign)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{encoded}, PrivateKey: key}
}
