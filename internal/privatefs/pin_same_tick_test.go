// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package privatefs

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestPinnedIdentityRejectsRestoredProtectionWithinSameCTimeTick(t *testing.T) {
	for _, method := range []struct {
		name    string
		pin     func(*Store, string, int64) ([]byte, FileIdentity, *FilePin, error)
		confirm func(*Store, string, FileIdentity) error
		compare func(*Store, string, FileIdentity, []byte) error
	}{
		{"ordinary", (*Store).Pin, (*Store).ConfirmDurable, (*Store).ConfirmDurableComparing},
		{"evidence", (*Store).PinEvidence, (*Store).ConfirmEvidenceDurable, (*Store).ConfirmEvidenceDurableComparing},
	} {
		for _, fixture := range []struct {
			name string
			body []byte
		}{
			{"empty", nil},
			{"nonempty", []byte("private fixture")},
		} {
			t.Run(method.name+"/"+fixture.name, func(t *testing.T) {
				store, dir := openProtectionFixture(t)
				limit := max(1, int64(len(fixture.body)))
				pinRecord := func(name string) (FileIdentity, *FilePin) {
					observed, identity, pin, err := method.pin(store, name, limit)
					if err != nil || !bytes.Equal(observed, fixture.body) {
						t.Fatalf("pin private record: bytes = %q, error = %v", observed, err)
					}
					t.Cleanup(func() {
						if err := pin.Close(); err != nil {
							t.Error(err)
						}
					})
					return identity, pin
				}

				const attempts = 16
				for attempt := range attempts {
					name := "record-" + strconv.Itoa(attempt)
					path := filepath.Join(dir, name)
					// Leave syncing to confirmation to keep setup within one tick.
					if err := os.WriteFile(path, fixture.body, 0o600); err != nil {
						t.Fatal(err)
					}
					if err := os.Chmod(path, 0o600); err != nil {
						t.Fatal(err)
					}
					opening, pin := pinRecord(name)
					before, after, sameTick := restoreFixtureProtection(t, path)
					if opening.changeTime != before.Ctim {
						t.Fatal("pin and opening stat observed different ctime values")
					}
					if !sameTick {
						continue
					}
					t.Log("fixture observed equal ctime before, during and after the mode change")

					if err := pin.Confirm(); !errors.Is(err, ErrChanged) {
						t.Errorf("original pin confirmed after same-tick mode restoration: error = %v, want ErrChanged", err)
					}
					if err := method.confirm(store, name, opening); !errors.Is(err, ErrChanged) {
						t.Errorf("durable confirmation with original pin identity = %v, want ErrChanged", err)
					}
					if err := method.compare(store, name, opening, fixture.body); !errors.Is(err, ErrChanged) {
						t.Errorf("comparing confirmation with original pin identity = %v, want ErrChanged", err)
					}

					fresh, freshPin := pinRecord(name)
					if fresh.device != opening.device || fresh.inode != opening.inode || fresh.changeTime != after.Ctim || fresh.digest != opening.digest {
						t.Fatal("fresh pin observed different file metadata or content")
					}
					if err := freshPin.Confirm(); err != nil {
						t.Errorf("fresh pin could not confirm restored record: %v", err)
					}
					if err := pin.Confirm(); !errors.Is(err, ErrChanged) {
						t.Errorf("original pin after fresh confirmation = %v, want ErrChanged", err)
					}
					return
				}
				t.Skipf("filesystem did not produce equal opening, exposed and restored ctime in %d attempts", attempts)
			})
		}
	}
}
