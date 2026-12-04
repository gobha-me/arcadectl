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
	testSameTickRestorations(t, restoreModeAndCheckCTime, true)
}

func TestRestoredLinkCountWithinSameCTimeTickInvalidatesIdentity(t *testing.T) {
	// Stub the sync calls for the stale observation so a slow disk flush
	// cannot move the real link and unlink operations into another tick.
	testSameTickRestorations(t, restoreLinkCountAndCheckCTime, false)
}

func testSameTickRestorations(t *testing.T, changeProtection func(*testing.T, string, unix.Timespec) bool, syncToDisk bool) {
	t.Helper()
	for _, method := range protectionConfirmationMethods {
		for _, phase := range []string{"before-confirm", "at-file-sync", "after-file-sync", "after-directory-sync"} {
			t.Run(method.name+"/"+phase, func(t *testing.T) {
				testSameTickRestoration(t, method.confirm, phase, changeProtection, syncToDisk)
			})
		}
	}
}

func testSameTickRestoration(t *testing.T, confirm func(*Store, string, FileIdentity, []byte) error, phase string, changeProtection func(*testing.T, string, unix.Timespec) bool, syncToDisk bool) {
	t.Helper()
	store, dir := openProtectionFixture(t)
	fileSyncToDisk, dirSyncToDisk := store.syncFile, store.syncDir
	if !syncToDisk {
		store.syncFile = func(*os.File) error { return nil }
		store.syncDir = func(int) error { return nil }
	}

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
		var syncAttempts int
		syncFile, syncDir := store.syncFile, store.syncDir
		restore := func() {
			sameTick = changeProtection(t, path, opening.changeTime)
			injected = true
		}
		switch phase {
		case "before-confirm":
			restore()
			if !sameTick {
				continue
			}
			store.syncFile = func(file *os.File) error {
				syncAttempts++
				return syncFile(file)
			}
			store.syncDir = func(fd int) error {
				syncAttempts++
				return syncDir(fd)
			}
		case "at-file-sync":
			store.syncFile = func(file *os.File) error {
				restore()
				return syncFile(file)
			}
		case "after-file-sync":
			store.syncFile = func(file *os.File) error {
				if err := syncFile(file); err != nil {
					return err
				}
				restore()
				return nil
			}
		case "after-directory-sync":
			store.syncDir = func(fd int) error {
				if err := syncDir(fd); err != nil {
					return err
				}
				restore()
				return nil
			}
		}
		err = confirm(store, name, opening, body)
		store.syncFile, store.syncDir = syncFile, syncDir
		if !injected {
			t.Fatalf("confirmation returned %v before the fixture could restore protection at %s", err, phase)
		}
		if !sameTick {
			continue
		}
		t.Log("opening, exposed and restored ctime are equal")
		if !errors.Is(err, ErrChanged) {
			t.Errorf("bug #174: confirmation with the pre-change identity = %v, want %v", err, ErrChanged)
		}
		if syncAttempts != 0 {
			t.Errorf("confirmation attempted %d syncs with an already stale identity", syncAttempts)
		}

		store.syncFile, store.syncDir = fileSyncToDisk, dirSyncToDisk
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
	before, _, sameTick := restoreFixtureProtection(t, path)
	return opening == before.Ctim && sameTick
}

func restoreLinkCountAndCheckCTime(t *testing.T, path string, opening unix.Timespec) bool {
	t.Helper()
	var before, exposed, restored unix.Stat_t
	link := path + "-link"
	if err := unix.Stat(path, &before); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, link); err != nil {
		t.Fatal(err)
	}
	if err := unix.Stat(link, &exposed); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := unix.Stat(path, &restored); err != nil {
		t.Fatal(err)
	}
	if before.Nlink != 1 || exposed.Nlink != 2 || restored.Nlink != 1 {
		t.Fatalf("fixture link counts = %d, %d, %d, want 1, 2, 1", before.Nlink, exposed.Nlink, restored.Nlink)
	}
	for _, stat := range []unix.Stat_t{exposed, restored} {
		if stat.Dev != before.Dev || stat.Ino != before.Ino || stat.Size != before.Size || stat.Mode != before.Mode {
			t.Fatal("fixture changed device, inode, size or mode")
		}
	}
	return opening == before.Ctim && opening == exposed.Ctim && opening == restored.Ctim
}
