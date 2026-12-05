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

func TestTrustedPublicReadRefreshesIdentityAfterMetadataNotification(t *testing.T) {
	store, dir := openProtectionFixture(t)
	const name = "trust-input"
	path := filepath.Join(dir, name)
	body := []byte("public trust fixture")
	limit := int64(len(body))
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readAt(store.fd, name, limit, Private); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("read public fixture with private policy = %v, want ErrUnsafe", err)
	}

	readPublic := func() FileIdentity {
		t.Helper()
		got, id, err := readAt(store.fd, name, limit, TrustedPublic)
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("read trusted-public fixture: bytes = %q, error = %v", got, err)
		}
		return id
	}
	opening := readPublic()
	if again := readPublic(); again != opening {
		t.Fatal("repeat read changed the trusted-public identity without a notification")
	}
	if opening.protection.watch == nil {
		t.Fatal("trusted-public observation is missing a protection watch")
	}

	// Model a metadata notification with the ctime and bytes still unchanged.
	func() {
		protectionEvents.Lock()
		defer protectionEvents.Unlock()
		applyFixtureMetadataNotification(t, opening.protection.watch.descriptor)
	}()
	fresh := readPublic()
	if fresh == opening {
		t.Error("trusted-public read reused the identity from before the metadata notification")
	}
	priorFile := opening
	priorFile.protection = fresh.protection
	if fresh != priorFile {
		t.Error("trusted-public fixture changed the stat identity or digest")
	}
	if again := readPublic(); again != fresh {
		t.Error("repeat read changed the refreshed trusted-public identity")
	}
}

func TestProtectionWatchRegistrationFailureRefusesObservation(t *testing.T) {
	store, _ := openProtectionFixture(t)
	const name = "record"
	body := []byte("private fixture")
	limit := int64(len(body))
	opening, err := store.CreateExclusive(name, body)
	if err != nil {
		t.Fatalf("create record: %v", err)
	}

	t.Run("registration-unavailable", func(t *testing.T) {
		stream := refuseFixtureWatchRegistration(t)

		syncFile, syncDir := store.syncFile, store.syncDir
		store.syncFile = func(*os.File) error {
			t.Error("file sync attempted without a protection observation")
			return unix.EIO
		}
		store.syncDir = func(int) error {
			t.Error("directory sync attempted without a protection observation")
			return unix.EIO
		}
		t.Cleanup(func() { store.syncFile, store.syncDir = syncFile, syncDir })

		for _, mode := range []struct {
			name string
			read func(*Store, string, int64) ([]byte, FileIdentity, error)
			pin  func(*Store, string, int64) ([]byte, FileIdentity, *FilePin, error)
		}{
			{"ordinary", (*Store).Read, (*Store).Pin},
			{"evidence", (*Store).ReadEvidence, (*Store).PinEvidence},
		} {
			got, id, err := mode.read(store, name, limit)
			if !errors.Is(err, ErrUnsafe) || got != nil || id != (FileIdentity{}) {
				t.Errorf("%s read = %d bytes, nonzero identity %t, error %v, want no observation and ErrUnsafe",
					mode.name, len(got), id != (FileIdentity{}), err)
			}
			got, id, pin, err := mode.pin(store, name, limit)
			if pin != nil {
				defer pin.Close()
			}
			if !errors.Is(err, ErrUnsafe) || got != nil || id != (FileIdentity{}) || pin != nil {
				t.Errorf("%s pin = %d bytes, nonzero identity %t, pin present %t, error %v, want no observation and ErrUnsafe",
					mode.name, len(got), id != (FileIdentity{}), pin != nil, err)
			}
		}
		for _, method := range protectionConfirmationMethods {
			if err := method.confirm(store, name, opening, body); !errors.Is(err, ErrUnsafe) {
				t.Errorf("%s confirmation without registration = %v, want ErrUnsafe", method.name, err)
			}
		}
		protectionEvents.Lock()
		activeFD := protectionEvents.fd
		protectionEvents.Unlock()
		if activeFD != stream {
			t.Error("registration failure discarded the open fixture stream")
		}
	})

	got, fresh, err := store.Read(name, limit)
	if err != nil || !bytes.Equal(got, body) || fresh != opening {
		t.Fatalf("read after registration becomes available: bytes = %q, same identity = %t, error = %v", got, fresh == opening, err)
	}
	for _, method := range protectionConfirmationMethods {
		if err := method.confirm(store, name, opening, body); err != nil {
			t.Errorf("%s confirmation after registration becomes available: %v", method.name, err)
		}
	}
}

func TestConfirmRefusesWatchRegistrationFailureAfterDirectorySync(t *testing.T) {
	const name = "record"
	body := []byte("private fixture")
	for _, method := range protectionConfirmationMethods {
		t.Run(method.name, func(t *testing.T) {
			store, _ := openProtectionFixture(t)
			opening, err := store.CreateExclusive(name, body)
			if err != nil {
				t.Fatalf("create record: %v", err)
			}

			t.Run("registration-unavailable", func(t *testing.T) {
				syncFile, syncDir := store.syncFile, store.syncDir
				t.Cleanup(func() { store.syncFile, store.syncDir = syncFile, syncDir })
				var fileSynced, dirSynced bool
				store.syncFile = func(file *os.File) error {
					if err := syncFile(file); err != nil {
						return err
					}
					fileSynced = true
					return nil
				}
				store.syncDir = func(fd int) error {
					if err := syncDir(fd); err != nil {
						return err
					}
					dirSynced = true
					refuseFixtureWatchRegistration(t)
					return nil
				}

				err := method.confirm(store, name, opening, body)
				if !fileSynced || !dirSynced || !errors.Is(err, ErrUnsafe) {
					t.Errorf("confirmation = %v (file synced: %t, directory synced: %t), want ErrUnsafe after both syncs", err, fileSynced, dirSynced)
				}
			})

			if err := method.confirm(store, name, opening, body); err != nil {
				t.Errorf("retry with the original observation after registration recovers: %v", err)
			}
		})
	}
}

func refuseFixtureWatchRegistration(t *testing.T) int {
	t.Helper()
	// An empty nonblocking eventfd drains to EAGAIN and refuses watch
	// registration. Keep the real inotify stream open for the retry.
	stream, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		t.Fatalf("create registration failure fixture: %v", err)
	}
	protectionEvents.Lock()
	savedFD, savedWatches := protectionEvents.fd, protectionEvents.watches
	protectionEvents.fd, protectionEvents.watches = stream, nil
	protectionEvents.Unlock()
	t.Cleanup(func() {
		protectionEvents.Lock()
		defer protectionEvents.Unlock()
		if protectionEvents.fd >= 0 && protectionEvents.fd != savedFD {
			_ = unix.Close(protectionEvents.fd)
		}
		protectionEvents.fd, protectionEvents.watches = savedFD, savedWatches
	})
	return stream
}
