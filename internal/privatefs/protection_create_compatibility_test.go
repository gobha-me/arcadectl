// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package privatefs

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// A rejected publication leaves the existing record unchanged. The additional
// protection observation must preserve its identity across independent Stores.
func TestProtectionIdentitySurvivesRejectedPublications(t *testing.T) {
	publishers := []struct {
		name   string
		create func(*Store, string, []byte) (FileIdentity, error)
	}{
		{"ordinary", (*Store).CreateExclusive},
		{"evidence", (*Store).CreateEvidenceExclusive},
	}
	for _, publisher := range publishers {
		t.Run(publisher.name, func(t *testing.T) {
			writer, dir := openProtectionFixture(t)
			peer := openProtectionFixtureAt(t, dir)
			name := strings.Repeat("r", 128)
			body := []byte("original record")
			opening, err := publisher.create(writer, name, body)
			if err != nil || opening == (FileIdentity{}) {
				t.Fatalf("publish record at maximum name length: identity missing = %t, error = %v", opening == (FileIdentity{}), err)
			}

			for _, contender := range publishers {
				t.Run(contender.name, func(t *testing.T) {
					for _, attempt := range []struct {
						name string
						want error
					}{
						{name, ErrExists},
						{name + "x", ErrUnsafe},
					} {
						rejected, err := contender.create(peer, attempt.name, []byte("different record"))
						if !errors.Is(err, attempt.want) || rejected != (FileIdentity{}) {
							t.Fatalf("create with name length %d: zero identity = %t, error = %v; want %v",
								len(attempt.name), rejected == (FileIdentity{}), err, attempt.want)
						}
						for _, method := range protectionConfirmationMethods {
							if err := method.confirm(writer, name, opening, body); err != nil {
								t.Errorf("%s confirmation after rejected publication: %v", method.name, err)
							}
						}
						for _, read := range []func(string, int64) ([]byte, FileIdentity, error){peer.Read, peer.ReadEvidence} {
							got, current, err := read(name, int64(len(body)))
							if err != nil || current != opening || !bytes.Equal(got, body) {
								t.Errorf("read after rejected publication: same identity = %t, bytes match = %t, error = %v",
									current == opening, bytes.Equal(got, body), err)
							}
						}
					}
				})
			}
		})
	}
}
