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

	"golang.org/x/sys/unix"
)

func TestRestoredProtectionWithinSameCTimeTickInvalidatesIdentity(t *testing.T) {
	for _, method := range []struct {
		name    string
		confirm func(*Store, string, FileIdentity, []byte) error
	}{
		{"ordinary", func(s *Store, name string, id FileIdentity, _ []byte) error {
			return s.ConfirmDurable(name, id)
		}},
		{"evidence", func(s *Store, name string, id FileIdentity, _ []byte) error {
			return s.ConfirmEvidenceDurable(name, id)
		}},
		{"ordinary-comparing", (*Store).ConfirmDurableComparing},
		{"evidence-comparing", (*Store).ConfirmEvidenceDurableComparing},
	} {
		for _, phase := range []string{"before-confirm", "after-file-sync", "after-directory-sync"} {
			t.Run(method.name+"/"+phase, func(t *testing.T) {
				testSameTickRestoration(t, method.confirm, phase)
			})
		}
	}
}

func testSameTickRestoration(t *testing.T, confirm func(*Store, string, FileIdentity, []byte) error, phase string) {
	t.Helper()
	dir := privateTemp(t)
	// Start at the private directory descriptor so the fixture can use the
	// runner's filesystem even when its workspace ancestors are shared.
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := &Store{fd: fd, syncFile: (*os.File).Sync, syncDir: unix.Fsync}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})

	body := []byte("unchanged private evidence")
	const attempts = 16
	for attempt := range attempts {
		name := "record-" + strconv.Itoa(attempt)
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		observed, opening, err := store.Read(name, int64(len(body)))
		if err != nil || !bytes.Equal(observed, body) {
			t.Fatalf("read protected fixture: bytes = %q, error = %v", observed, err)
		}

		var sameTick, injected bool
		restore := func() {
			sameTick = restoreModeAndCheckCTime(t, path, opening.changeTime)
			injected = true
		}
		switch phase {
		case "before-confirm":
			restore()
			if !sameTick {
				continue
			}
		case "after-file-sync":
			store.syncFile = func(file *os.File) error {
				if err := file.Sync(); err != nil {
					return err
				}
				restore()
				return nil
			}
		case "after-directory-sync":
			store.syncDir = func(fd int) error {
				if err := unix.Fsync(fd); err != nil {
					return err
				}
				restore()
				return nil
			}
		}
		err = confirm(store, name, opening, body)
		store.syncFile, store.syncDir = (*os.File).Sync, unix.Fsync
		if !injected {
			t.Fatalf("confirmation returned %v before the fixture could restore the mode at %s", err, phase)
		}
		if !sameTick {
			continue
		}
		t.Log("opening, exposed and restored ctime are equal")
		if !errors.Is(err, ErrChanged) {
			t.Errorf("bug #174: confirmation with the pre-change identity = %v, want %v", err, ErrChanged)
		}

		observed, fresh, err := store.Read(name, int64(len(body)))
		if err != nil || !bytes.Equal(observed, body) {
			t.Fatalf("read restored fixture: bytes = %q, error = %v", observed, err)
		}
		if err := confirm(store, name, fresh, body); err != nil {
			t.Errorf("confirmation with a fresh identity: %v", err)
		}
		if err := confirm(store, name, opening, body); !errors.Is(err, ErrChanged) {
			t.Errorf("confirmation with the pre-change identity after fresh confirmation = %v, want %v", err, ErrChanged)
		}
		return
	}
	t.Skipf("filesystem did not report equal opening, exposed and restored ctime in %d fresh fixtures", attempts)
}

func restoreModeAndCheckCTime(t *testing.T, path string, opening unix.Timespec) bool {
	t.Helper()
	var before, exposed, restored unix.Stat_t
	if err := unix.Stat(path, &before); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := unix.Stat(path, &exposed); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := unix.Stat(path, &restored); err != nil {
		t.Fatal(err)
	}
	if before.Mode&0o777 != 0o600 || exposed.Mode&0o777 != 0o644 || restored.Mode&0o777 != 0o600 {
		t.Fatal("fixture did not change the mode from 0600 to 0644 and back to 0600")
	}
	for _, stat := range []unix.Stat_t{exposed, restored} {
		if stat.Dev != before.Dev || stat.Ino != before.Ino || stat.Size != before.Size || stat.Nlink != 1 {
			t.Fatal("fixture changed device, inode, size or link count")
		}
	}
	return opening == before.Ctim && opening == exposed.Ctim && opening == restored.Ctim
}
