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

func TestConcurrentProtectionObservationsShareUnchangedIdentity(t *testing.T) {
	store, dir := openProtectionFixture(t)
	const name = "record"
	body := bytes.Repeat([]byte{'r'}, 32*1024+1)
	limit := int64(len(body))
	// Publish the fixture without first observing its identity, so the readers
	// below can exercise initial watch registration from separate Stores.
	if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
		t.Fatal(err)
	}

	modes := []struct {
		name  string
		read  func(*Store, string, int64) ([]byte, FileIdentity, error)
		pin   func(*Store, string, int64) ([]byte, FileIdentity, *FilePin, error)
		match func(*Store, string, int64, []byte, FileIdentity) error
	}{
		{"ordinary", (*Store).Read, (*Store).Pin, (*Store).MatchOriginal},
		{"evidence", (*Store).ReadEvidence, (*Store).PinEvidence, (*Store).MatchEvidenceOriginal},
	}
	identities := make([]FileIdentity, len(modes))
	t.Run("observers", func(t *testing.T) {
		for i, mode := range modes {
			t.Run(mode.name, func(t *testing.T) {
				t.Parallel()
				reader := openProtectionFixtureAt(t, dir)
				got, opening, err := mode.read(reader, name, limit)
				if err != nil || !bytes.Equal(got, body) || opening.protection.watch == nil {
					t.Fatalf("initial observation: bytes match = %t, watch present = %t, error = %v",
						bytes.Equal(got, body), opening.protection.watch != nil, err)
				}
				identities[i] = opening

				got, pinned, pin, err := mode.pin(reader, name, limit)
				if pin != nil {
					t.Cleanup(func() { _ = pin.Close() })
				}
				if err != nil || pin == nil || pinned != opening || !bytes.Equal(got, body) {
					t.Fatalf("pin unchanged record: same identity = %t, bytes match = %t, error = %v",
						pinned == opening, bytes.Equal(got, body), err)
				}

				// A caller's insufficient read bound is not a change to the
				// file; none of the rejected observations may disturb the
				// valid identity or release the original pin.
				got, rejected, err := mode.read(reader, name, limit-1)
				if !errors.Is(err, ErrUnsafe) || got != nil || rejected != (FileIdentity{}) {
					t.Errorf("short-bound read: bytes = %d, zero identity = %t, error = %v",
						len(got), rejected == (FileIdentity{}), err)
				}
				got, rejected, rejectedPin, err := mode.pin(reader, name, limit-1)
				if rejectedPin != nil {
					_ = rejectedPin.Close()
				}
				if !errors.Is(err, ErrUnsafe) || got != nil || rejected != (FileIdentity{}) || rejectedPin != nil {
					t.Errorf("short-bound pin: bytes = %d, zero identity = %t, pin present = %t, error = %v",
						len(got), rejected == (FileIdentity{}), rejectedPin != nil, err)
				}
				if err := pin.Confirm(); err != nil {
					t.Errorf("confirm original pin after rejected observations: %v", err)
				}
				if err := mode.match(reader, name, limit, body, opening); err != nil {
					t.Errorf("match original identity after rejected observations: %v", err)
				}
			})
		}
	})

	// All observers and pins have closed. The retained identities still own a
	// common observation of the unchanged inode and work in a different Store.
	for i, identity := range identities {
		if identity == (FileIdentity{}) || identity != identities[0] {
			t.Fatalf("%s reader did not retain the same protection observation as its peers", modes[i].name)
		}
		for _, method := range protectionConfirmationMethods {
			if err := method.confirm(store, name, identity, body); err != nil {
				t.Errorf("%s identity, %s confirmation: %v", modes[i].name, method.name, err)
			}
		}
	}
}
