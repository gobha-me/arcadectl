// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package privatefs

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestReplacementIdentityRejectsRestoredProtectionWithEqualCTime(t *testing.T) {
	const name = "record"
	store, dir := openProtectionFixture(t)
	body := []byte("unchanged replacement bytes")
	original, err := store.CreateExclusive(name, body)
	if err != nil {
		t.Fatalf("create original: %v", err)
	}
	replacement, err := store.AtomicWrite(name, body, &original)
	if err != nil {
		t.Fatalf("publish same-byte replacement: %v", err)
	}
	if replacement.inode == original.inode {
		t.Fatal("replacement did not publish a new inode")
	}
	if err := store.ConfirmDurable(name, replacement); err != nil {
		t.Fatalf("confirm identity returned by replacement: %v", err)
	}

	path := filepath.Join(dir, name)
	before, after, sameTick := restoreFixtureProtection(t, path)
	if before.Ctim != replacement.changeTime {
		t.Fatal("replacement identity and opening stat disagree on ctime")
	}
	if !sameTick {
		// Keep the kernel notifications and model equal ctime independently.
		replacement.changeTime = after.Ctim
	}
	got, fresh, err := store.Read(name, int64(len(body)))
	if err != nil || !bytes.Equal(got, body) || fresh.inode != replacement.inode || fresh.changeTime != after.Ctim {
		t.Fatalf("read restored replacement: bytes = %q, error = %v, want same inode, bytes and ctime", got, err)
	}
	for _, method := range protectionConfirmationMethods {
		t.Run(method.name, func(t *testing.T) {
			checkRestoredProtectionConfirmation(t, method.confirm, store, name, body, replacement, fresh)
		})
	}
}

func TestWriteReportsUncertaintyWhenProtectionObservationFailsAfterPublish(t *testing.T) {
	const name = "record"
	payload := []byte("published private data")
	for _, write := range []struct {
		name    string
		publish func(*Store, string, []byte, FileIdentity) (FileIdentity, error)
		replace bool
		read    func(*Store, string, int64) ([]byte, FileIdentity, error)
		confirm func(*Store, string, FileIdentity, []byte) error
	}{
		{
			name: "exclusive", read: (*Store).Read, confirm: (*Store).ConfirmDurableComparing,
			publish: func(s *Store, name string, body []byte, _ FileIdentity) (FileIdentity, error) {
				return s.CreateExclusive(name, body)
			},
		},
		{
			name: "evidence", read: (*Store).ReadEvidence, confirm: (*Store).ConfirmEvidenceDurableComparing,
			publish: func(s *Store, name string, body []byte, _ FileIdentity) (FileIdentity, error) {
				return s.CreateEvidenceExclusive(name, body)
			},
		},
		{
			name: "replacement", replace: true, read: (*Store).Read, confirm: (*Store).ConfirmDurableComparing,
			publish: func(s *Store, name string, body []byte, old FileIdentity) (FileIdentity, error) {
				return s.AtomicWrite(name, body, &old)
			},
		},
	} {
		t.Run(write.name, func(t *testing.T) {
			store, _ := openProtectionFixture(t)
			var old FileIdentity
			if write.replace {
				var err error
				old, err = store.CreateExclusive(name, []byte("original"))
				if err != nil {
					t.Fatalf("create original: %v", err)
				}
			}

			t.Run("watch-unavailable-after-directory-sync", func(t *testing.T) {
				syncDir := store.syncDir
				t.Cleanup(func() { store.syncDir = syncDir })
				var directorySynced bool
				store.syncDir = func(fd int) error {
					if err := syncDir(fd); err != nil {
						return err
					}
					refuseFixtureWatchRegistration(t)
					directorySynced = true
					return nil
				}

				id, err := write.publish(store, name, payload, old)
				if !directorySynced || id != (FileIdentity{}) || !errors.Is(err, ErrDurability) {
					t.Errorf("write returned %v (directory synced: %t, identity present: %t), want ErrDurability and no identity after publication",
						err, directorySynced, id != (FileIdentity{}))
				}
			})

			got, fresh, err := write.read(store, name, int64(len(payload)))
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("read after restoring watch registration = %q, %v, want published data", got, err)
			}
			if err := write.confirm(store, name, fresh, payload); err != nil {
				t.Errorf("confirm publication with a fresh observation: %v", err)
			}
			wantRetry := ErrExists
			if write.replace {
				wantRetry = ErrChanged
			}
			if _, err := write.publish(store, name, []byte("retry"), old); !errors.Is(err, wantRetry) {
				t.Errorf("retry against the original publication precondition = %v, want %v", err, wantRetry)
			}
			if err := write.confirm(store, name, fresh, payload); err != nil {
				t.Errorf("confirm the same publication after retry was refused: %v", err)
			}
		})
	}
}

func TestReplacementRefusesUnavailableProtectionBeforePublish(t *testing.T) {
	const name = "record"
	store, _ := openProtectionFixture(t)
	original := []byte("original private data")
	opening, err := store.CreateExclusive(name, original)
	if err != nil {
		t.Fatalf("create original: %v", err)
	}

	t.Run("watch-unavailable-at-identity-check", func(t *testing.T) {
		refuseFixtureWatchRegistration(t)
		syncFile, syncDir := store.syncFile, store.syncDir
		t.Cleanup(func() { store.syncFile, store.syncDir = syncFile, syncDir })
		store.syncFile = func(*os.File) error {
			t.Error("replacement attempted file sync without a protection observation")
			return unix.EIO
		}
		store.syncDir = func(int) error {
			t.Error("replacement attempted directory sync without a protection observation")
			return unix.EIO
		}

		id, err := store.AtomicWrite(name, []byte("replacement"), &opening)
		if id != (FileIdentity{}) || !errors.Is(err, ErrChanged) {
			t.Errorf("replacement without a protection observation = %v (identity present: %t), want ErrChanged and no identity",
				err, id != (FileIdentity{}))
		}
	})

	if err := store.ConfirmDurableComparing(name, opening, original); err != nil {
		t.Errorf("confirm original after restoring watch registration: %v", err)
	}
}
