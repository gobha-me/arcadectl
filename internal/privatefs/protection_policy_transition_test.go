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

func TestConfirmRequiresFreshIdentityAcrossProtectionPolicies(t *testing.T) {
	store, dir := openProtectionFixture(t)
	const name = "record"
	body := []byte("unchanged fixture bytes")
	limit := int64(len(body))
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}

	readPrivate := func() FileIdentity {
		t.Helper()
		got, id, err := store.Read(name, limit)
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("read private fixture: bytes = %q, error = %v", got, err)
		}
		return id
	}
	opening := readPrivate()
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if got, id, err := store.Read(name, limit); !errors.Is(err, ErrUnsafe) || got != nil || id != (FileIdentity{}) {
		t.Fatalf("read while exposed: bytes = %q, error = %v, zero identity = %t, want only ErrUnsafe", got, err, id == (FileIdentity{}))
	}
	got, exposed, err := readAt(store.fd, name, limit, TrustedPublic)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("read exposed fixture under trusted-public policy: bytes = %q, error = %v", got, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	fresh := readPrivate()

	observations := []struct {
		name string
		id   FileIdentity
	}{
		{"before-exposure", opening},
		{"during-exposure", exposed},
	}
	for _, prior := range observations {
		if prior.id.device != fresh.device || prior.id.inode != fresh.inode || prior.id.digest != fresh.digest {
			t.Fatalf("%s observation has a different device, inode or digest", prior.name)
		}
	}
	if opening.changeTime == exposed.changeTime && exposed.changeTime == fresh.changeTime {
		t.Log("opening, exposed and restored ctime are equal")
	} else {
		t.Log("modeling equal ctime while keeping the original protection observations")
	}
	for _, method := range protectionConfirmationMethods {
		t.Run(method.name, func(t *testing.T) {
			for _, prior := range observations {
				// Isolate the protection signal even on filesystems whose ctime advanced.
				stale := prior.id
				stale.changeTime = fresh.changeTime
				if err := method.confirm(store, name, stale, body); !errors.Is(err, ErrChanged) {
					t.Errorf("confirm %s observation with equal ctime = %v, want %v", prior.name, err, ErrChanged)
				}
			}
			if err := method.confirm(store, name, fresh, body); err != nil {
				t.Errorf("confirm fresh private observation: %v", err)
			}
		})
	}
}
