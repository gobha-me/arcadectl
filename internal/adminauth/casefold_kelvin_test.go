// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package adminauth

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Keep the independently reviewed Argus judge unchanged. Pin the Kelvin fold
// separately through the real public parsers, including escaped keys and both
// orders, so restoring the judge cannot silently remove this regression proof.
func TestParsersRejectKelvinDuplicateKeys(t *testing.T) {
	credential, err := GenerateCredential(time.Now().UTC(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	other, err := GenerateCredential(time.Now().UTC(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := MarshalVerifierBundle(credential.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	client, err := MarshalClientCredential(ClientCredential{
		Version: "v1", CredentialID: credential.Bundle.CredentialID, Serial: 1,
		ExpiresAt: credential.Bundle.ExpiresAt, Token: credential.Token,
	})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		body    []byte
		aliases []string
		values  []string
		parse   func([]byte) error
	}{
		{"verifier", bundle, []string{"toKenSha256", `to\u212aenSha256`}, []string{credential.Bundle.TokenSHA256, other.Bundle.TokenSHA256}, func(b []byte) error { _, err := ParseVerifierBundle(b); return err }},
		{"client", client, []string{"toKen", `to\u212aen`}, []string{credential.Token, other.Token}, func(b []byte) error { _, err := ParseClientCredential(b); return err }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if err := test.parse(test.body); err != nil {
				t.Fatalf("canonical control rejected: %v", err)
			}
			canonical := strings.TrimSpace(string(test.body))
			for aliasIndex, alias := range test.aliases {
				for valueIndex, value := range test.values {
					member := fmt.Sprintf(`"%s":"%s"`, alias, value)
					inputs := []string{
						"{" + member + "," + strings.TrimPrefix(canonical, "{"),
						strings.TrimSuffix(canonical, "}") + "," + member + "}",
					}
					for order, input := range inputs {
						t.Run(fmt.Sprintf("alias%d/value%d/order%d", aliasIndex, valueIndex, order), func(t *testing.T) {
							if err := test.parse([]byte(input)); err == nil {
								t.Fatal("accepted a Kelvin-sign duplicate key")
							}
						})
					}
				}
			}
		})
	}
}
