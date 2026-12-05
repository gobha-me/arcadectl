// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package privatefs

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestUnchangedProtectionObservationAcrossReadPolicies(t *testing.T) {
	for _, tc := range []struct {
		name        string
		first, next Protection
	}{
		{"private-first", Private, TrustedPublic},
		{"trusted-public-first", TrustedPublic, Private},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, dir := openProtectionFixture(t)
			peer := openProtectionFixtureAt(t, dir)
			const name = "record"
			body := []byte("unchanged fixture content")
			limit := int64(len(body))
			// The file is permanently private and satisfies both read policies.
			// Neither policy should create a separate identity for the same
			// unchanged file, including on the initial observation.
			if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
				t.Fatal(err)
			}
			got, opening, err := readAt(store.fd, name, limit, tc.first)
			if err != nil || opening == (FileIdentity{}) || !bytes.Equal(got, body) {
				t.Fatalf("first policy read: bytes match = %t, empty identity = %t, error = %v",
					bytes.Equal(got, body), opening == (FileIdentity{}), err)
			}
			observed := map[FileIdentity]bool{opening: true}
			for _, policy := range []Protection{tc.next, tc.first} {
				got, rejected, err := readAt(peer.fd, name, limit-1, policy)
				if !errors.Is(err, ErrUnsafe) || got != nil || rejected != (FileIdentity{}) {
					t.Errorf("policy %d short-bound read: bytes = %d, zero identity = %t, error = %v",
						policy, len(got), rejected == (FileIdentity{}), err)
				}
				got, current, err := readAt(peer.fd, name, limit, policy)
				if err != nil || !observed[current] || !bytes.Equal(got, body) {
					t.Fatalf("policy %d exact-bound read: bytes match = %t, same identity = %t, error = %v",
						policy, bytes.Equal(got, body), observed[current], err)
				}
				// Read buffers remain caller-owned even when observations share
				// the same identity. Changing one buffer must not affect another.
				clear(got)
			}
			for _, match := range []func(string, int64, []byte, FileIdentity) error{peer.MatchOriginal, peer.MatchEvidenceOriginal} {
				if err := match(name, limit, body, opening); err != nil {
					t.Errorf("match retained observation: %v", err)
				}
			}
			for _, method := range protectionConfirmationMethods {
				if err := method.confirm(peer, name, opening, body); err != nil {
					t.Errorf("%s confirmation with retained observation: %v", method.name, err)
				}
			}
			got, current, err := peer.Read(name, limit)
			if err != nil || !observed[current] || !bytes.Equal(got, body) {
				t.Errorf("final store read: bytes match = %t, same identity = %t, error = %v",
					bytes.Equal(got, body), observed[current], err)
			}
		})
	}
}
