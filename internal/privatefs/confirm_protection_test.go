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

var protectionConfirmationMethods = []struct {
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
}

func openProtectionFixture(t *testing.T) (*Store, string) {
	t.Helper()
	dir := privateTemp(t)
	return openProtectionFixtureAt(t, dir), dir
}

func openProtectionFixtureAt(t *testing.T, dir string) *Store {
	t.Helper()
	// Confirmation starts at a private directory descriptor. The test runner
	// controls the ancestors of the temporary directory.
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
	return store
}

func TestConfirmDurabilityChecksFileProtection(t *testing.T) {
	scenarios := []struct {
		name       string
		changeMode os.FileMode
		changeDir  bool
		addLink    bool
		want       error
	}{
		{name: "unchanged"},
		{name: "stale-ctime", want: ErrChanged},
		{name: "stale-ctime-nanosecond", want: ErrChanged},
		{name: "owner-read-removed", changeMode: 0o200, want: ErrUnsafe},
		{name: "owner-write-removed", changeMode: 0o400, want: ErrUnsafe},
		{name: "owner-execute-added", changeMode: 0o700, want: ErrUnsafe},
		{name: "group-read-added", changeMode: 0o640, want: ErrUnsafe},
		{name: "group-write-added", changeMode: 0o620, want: ErrUnsafe},
		{name: "group-execute-added", changeMode: 0o610, want: ErrUnsafe},
		{name: "other-read-added", changeMode: 0o604, want: ErrUnsafe},
		{name: "other-write-added", changeMode: 0o602, want: ErrUnsafe},
		{name: "other-execute-added", changeMode: 0o601, want: ErrUnsafe},
		{name: "group-and-other-read-added", changeMode: 0o644, want: ErrUnsafe},
		{name: "additional-hard-link", addLink: true, want: ErrUnsafe},
		{name: "directory-group-read-added", changeMode: 0o740, changeDir: true, want: ErrUnsafe},
		{name: "after-file-sync", changeMode: 0o640, want: ErrUnsafe},
		{name: "after-directory-sync", changeMode: 0o640, want: ErrUnsafe},
		{name: "hard-link-after-file-sync", addLink: true, want: ErrUnsafe},
		{name: "hard-link-after-directory-sync", addLink: true, want: ErrUnsafe},
		{name: "directory-mode-after-file-sync", changeMode: 0o740, changeDir: true, want: ErrUnsafe},
		{name: "directory-mode-after-directory-sync", changeMode: 0o740, changeDir: true, want: ErrUnsafe},
		{name: "file-sync-failure", want: ErrDurability},
		{name: "directory-sync-failure", want: ErrDurability},
	}

	for _, method := range protectionConfirmationMethods {
		for _, scenario := range scenarios {
			t.Run(method.name+"/"+scenario.name, func(t *testing.T) {
				store, dir := openProtectionFixture(t)

				const name = "record"
				body := []byte("private fixture")
				id, err := store.CreateExclusive(name, body)
				if err != nil {
					t.Fatal(err)
				}
				// Recheck the same observation after an initial successful confirmation.
				if err := method.confirm(store, name, id, body); err != nil {
					t.Fatalf("confirm the original protected file: %v", err)
				}
				faultInjected := false
				changeProtection := func() {
					faultInjected = true
					path := filepath.Join(dir, name)
					if scenario.addLink {
						if err := os.Link(path, filepath.Join(dir, "alias")); err != nil {
							t.Fatalf("add fixture hard link: %v", err)
						}
						return
					}
					if scenario.changeDir {
						path = dir
					}
					if err := os.Chmod(path, scenario.changeMode); err != nil {
						t.Fatalf("set fixture mode to %#o: %v", scenario.changeMode, err)
					}
				}
				wantRefusalBeforeSync := false
				switch scenario.name {
				case "unchanged":
				case "stale-ctime":
					id.changeTime.Sec--
					wantRefusalBeforeSync = true
				case "stale-ctime-nanosecond":
					// Shift one nanosecond while keeping the seconds field and
					// the valid nanosecond range intact.
					id.changeTime.Nsec ^= 1
					wantRefusalBeforeSync = true
				case "after-file-sync", "directory-mode-after-file-sync", "hard-link-after-file-sync":
					store.syncFile = func(file *os.File) error {
						if err := file.Sync(); err != nil {
							return err
						}
						changeProtection()
						return nil
					}
				case "after-directory-sync", "directory-mode-after-directory-sync", "hard-link-after-directory-sync":
					store.syncDir = func(fd int) error {
						if err := unix.Fsync(fd); err != nil {
							return err
						}
						changeProtection()
						return nil
					}
				case "file-sync-failure":
					store.syncFile = func(*os.File) error {
						faultInjected = true
						return unix.EIO
					}
					store.syncDir = func(int) error {
						t.Error("directory sync attempted after file sync failed")
						return nil
					}
				case "directory-sync-failure":
					store.syncDir = func(int) error {
						faultInjected = true
						return unix.EIO
					}
				default:
					changeProtection()
					wantRefusalBeforeSync = true
				}
				if wantRefusalBeforeSync {
					store.syncFile = func(*os.File) error {
						t.Error("file sync attempted despite an invalid opening observation")
						return unix.EIO
					}
					store.syncDir = func(int) error {
						t.Error("directory sync attempted despite an invalid opening observation")
						return unix.EIO
					}
				}

				err = method.confirm(store, name, id, body)
				if (scenario.changeMode != 0 || scenario.addLink || scenario.want == ErrDurability) && !faultInjected {
					t.Fatalf("confirmation returned %v before the fixture fault occurred", err)
				}
				if !errors.Is(err, scenario.want) {
					t.Fatalf("confirmation error = %v, want %v", err, scenario.want)
				}
			})
		}
	}
}

func TestConfirmRejectsRestoredProtectionWithEqualCTime(t *testing.T) {
	for _, method := range protectionConfirmationMethods {
		for _, fixture := range []struct {
			name string
			body []byte
		}{
			{name: "nonempty", body: []byte("private fixture")},
			{name: "empty"},
		} {
			t.Run(method.name+"/"+fixture.name, func(t *testing.T) {
				store, dir := openProtectionFixture(t)
				body := fixture.body
				const control = "unchanged"
				controlIdentity, err := store.CreateExclusive(control, body)
				if err != nil {
					t.Fatal(err)
				}
				if err := method.confirm(store, control, controlIdentity, body); err != nil {
					t.Fatalf("confirm unchanged protected file: %v", err)
				}

				const name = "record"
				opening, restored, sameTick := observeRestoredProtection(t, store, filepath.Join(dir, name), body)
				if sameTick {
					t.Log("opening, exposed and restored ctime are equal")
				} else {
					// Model a coarse clock by equating only ctime. Keep the
					// opening observation for every other identity signal.
					opening.changeTime = restored.changeTime
					t.Log("modeled equal ctime for the original observation")
				}
				checkRestoredProtectionConfirmation(t, method.confirm, store, name, body, opening, restored)
			})
		}
	}
}

func TestConfirmRejectsRestoredProtectionWithinSameCTimeTick(t *testing.T) {
	store, dir := openProtectionFixture(t)
	body := []byte("private fixture")
	const attempts = 16
	// Try fresh fixtures to account for a tick boundary between syscalls.
	for attempt := 0; attempt < attempts; attempt++ {
		name := "record-" + strconv.Itoa(attempt)
		opening, restored, sameTick := observeRestoredProtection(t, store, filepath.Join(dir, name), body)
		if !sameTick {
			continue
		}
		for _, method := range protectionConfirmationMethods {
			t.Run(method.name, func(t *testing.T) {
				checkRestoredProtectionConfirmation(t, method.confirm, store, name, body, opening, restored)
			})
		}
		return
	}
	t.Skipf("fixture did not observe equal opening, exposed and restored ctime in %d attempts", attempts)
}

func observeRestoredProtection(t *testing.T, store *Store, path string, body []byte) (opening, restored FileIdentity, sameTick bool) {
	t.Helper()
	// A setup fsync can delay the chmod calls past the opening tick.
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	name := filepath.Base(path)
	limit := max(1, int64(len(body)))
	original, opening, err := store.Read(name, limit)
	if err != nil || !bytes.Equal(original, body) {
		t.Fatalf("read original protected file: bytes = %q, error = %v", original, err)
	}

	before, after, sameTick := restoreFixtureProtection(t, path)
	observed, restored, err := store.Read(name, limit)
	if err != nil || !bytes.Equal(observed, body) {
		t.Fatalf("read restored protected file: bytes = %q, error = %v", observed, err)
	}
	if opening.changeTime != before.Ctim || restored.changeTime != after.Ctim {
		t.Fatal("identity observations do not match the fixture timestamps")
	}
	return opening, restored, sameTick
}

func restoreFixtureProtection(t *testing.T, path string) (before, after unix.Stat_t, sameTick bool) {
	t.Helper()
	var exposed unix.Stat_t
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
	if err := unix.Stat(path, &after); err != nil {
		t.Fatal(err)
	}
	if before.Mode&0o777 != 0o600 || exposed.Mode&0o777 != 0o644 || after.Mode&0o777 != 0o600 {
		t.Fatal("fixture did not expose and restore the original file's permissions")
	}
	for _, stat := range []unix.Stat_t{exposed, after} {
		if stat.Dev != before.Dev || stat.Ino != before.Ino || stat.Size != before.Size || stat.Nlink != 1 {
			t.Fatal("fixture changed the file's device, inode, size or link count")
		}
	}
	return before, after, before.Ctim == exposed.Ctim && before.Ctim == after.Ctim
}

func checkRestoredProtectionConfirmation(t *testing.T, confirm func(*Store, string, FileIdentity, []byte) error, store *Store, name string, body []byte, opening, restored FileIdentity) {
	t.Helper()
	syncFile, syncDir := store.syncFile, store.syncDir
	var syncAttempts int
	store.syncFile = func(file *os.File) error {
		syncAttempts++
		return syncFile(file)
	}
	store.syncDir = func(fd int) error {
		syncAttempts++
		return syncDir(fd)
	}
	err := confirm(store, name, opening, body)
	store.syncFile, store.syncDir = syncFile, syncDir
	if !errors.Is(err, ErrChanged) || syncAttempts != 0 {
		t.Errorf("bug #174: confirmation of pre-change identity = %v with %d sync attempts, want %v before syncing", err, syncAttempts, ErrChanged)
	}
	if err := confirm(store, name, restored, body); err != nil {
		t.Errorf("confirm fresh identity of restored file: %v", err)
	}
}
