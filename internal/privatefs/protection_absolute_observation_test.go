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

func TestProtectionObservationAcrossAbsoluteAndStoreAPIs(t *testing.T) {
	// Absolute and Store-based callers can legitimately observe the same
	// immutable record. The extra generation signal must not depend on which
	// API establishes the observation or on the caller's read bound.
	for _, firstPolicy := range []Protection{Private, TrustedPublic} {
		name := "private-first"
		if firstPolicy == TrustedPublic {
			name = "trusted-public-first"
		}
		t.Run(name, func(t *testing.T) {
			dir := privateTemp(t)
			store, err := Open(dir, false)
			if err != nil {
				t.Fatalf("open fixture: %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })
			const record = "record"
			path := filepath.Join(dir, record)
			body := []byte("unchanged private record")
			if err := os.WriteFile(path, body, 0o600); err != nil {
				t.Fatalf("write fixture: %v", err)
			}
			limit := int64(len(body))
			got, opening, err := ReadAbsolute(path, limit, firstPolicy)
			if err != nil || opening == (FileIdentity{}) || !bytes.Equal(got, body) {
				t.Fatalf("absolute read: bytes match = %t, zero identity = %t, error = %v", bytes.Equal(got, body), opening == (FileIdentity{}), err)
			}

			for _, policy := range []Protection{Private, TrustedPublic} {
				got, observed, pin, err := PinAbsolute(path, limit, policy)
				if pin != nil {
					t.Cleanup(func() { _ = pin.Close() })
				}
				if err != nil || pin == nil || observed != opening || !bytes.Equal(got, body) {
					t.Fatalf("absolute pin (policy %d): bytes match = %t, identity matches = %t, error = %v", policy, bytes.Equal(got, body), observed == opening, err)
				}
				for _, bound := range []int64{0, limit - 1, MaxFileBytes + 1} {
					got, rejected, err := ReadAbsolute(path, bound, policy)
					if !errors.Is(err, ErrUnsafe) || got != nil || rejected != (FileIdentity{}) {
						t.Errorf("absolute read (policy %d, bound %d): bytes = %d, zero identity = %t, error = %v", policy, bound, len(got), rejected == (FileIdentity{}), err)
					}
					got, rejected, rejectedPin, err := PinAbsolute(path, bound, policy)
					if rejectedPin != nil {
						_ = rejectedPin.Close()
					}
					if !errors.Is(err, ErrUnsafe) || got != nil || rejected != (FileIdentity{}) || rejectedPin != nil {
						t.Errorf("absolute pin (policy %d, bound %d): bytes = %d, zero identity = %t, pin present = %t, error = %v", policy, bound, len(got), rejected == (FileIdentity{}), rejectedPin != nil, err)
					}
				}
				if err := pin.Confirm(); err != nil {
					t.Errorf("confirm absolute pin after rejected requests: %v", err)
				}
				if err := pin.Close(); err != nil {
					t.Fatalf("close absolute pin: %v", err)
				}
			}

			got, observed, err := store.Read(record, limit)
			if err != nil || observed != opening || !bytes.Equal(got, body) {
				t.Fatalf("store read after absolute pins close: bytes match = %t, identity matches = %t, error = %v", bytes.Equal(got, body), observed == opening, err)
			}
			for _, match := range []func(string, int64, []byte, FileIdentity) error{store.MatchOriginal, store.MatchEvidenceOriginal} {
				if err := match(record, limit, body, opening); err != nil {
					t.Errorf("match retained absolute observation: %v", err)
				}
			}
			for _, method := range protectionConfirmationMethods {
				if err := method.confirm(store, record, opening, body); err != nil {
					t.Errorf("%s confirmation using absolute observation: %v", method.name, err)
				}
			}
		})
	}
}
