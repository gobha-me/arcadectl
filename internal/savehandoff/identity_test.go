// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package savehandoff

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestIssuedIdentitiesAuthenticateOnlyTheirInstallation(t *testing.T) {
	const namespace = "arcadectl-system"
	now := time.Now()
	api, controller, err := IssueIdentities(namespace, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(api.PrivateKeyPEM, controller.PrivateKeyPEM) || !bytes.Equal(api.TrustPEM, controller.TrustPEM) {
		t.Fatal("expected separate leaves under the installation trust root")
	}
	for _, format := range []string{"%s", "%v", "%+v", "%#v"} {
		if got := fmt.Sprintf(format, api); got != "private save handoff identity" || strings.Contains(got, "PRIVATE KEY") {
			t.Fatal("identity diagnostic was not redacted")
		}
	}
	apiPair, err := tls.X509KeyPair(api.CertificatePEM, api.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	controllerPair, err := tls.X509KeyPair(controller.CertificatePEM, controller.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	server, err := ServerTLS(namespace, controllerPair, controller.TrustPEM)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ClientTLS(namespace, apiPair, api.TrustPEM)
	if err != nil {
		t.Fatal(err)
	}
	checkHandshake(t, server, client, true)

	foreignAPI, _, err := IssueIdentities(namespace, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	foreignPair, err := tls.X509KeyPair(foreignAPI.CertificatePEM, foreignAPI.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	foreignClient, err := ClientTLS(namespace, foreignPair, controller.TrustPEM)
	if err != nil {
		t.Fatal(err)
	}
	checkHandshake(t, server, foreignClient, false)

	if _, _, err := IssueIdentities(namespace, now, now); err == nil {
		t.Fatal("accepted an empty certificate validity interval")
	}
}
