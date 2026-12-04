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

func TestConfirmRetryRejectsProtectionRestoredDuringFailedSync(t *testing.T) {
	for _, method := range protectionConfirmationMethods {
		t.Run(method.name+"/file-sync", func(t *testing.T) {
			testConfirmRetryAfterFailedSync(t, method.confirm, true)
		})
		t.Run(method.name+"/directory-sync", func(t *testing.T) {
			testConfirmRetryAfterFailedSync(t, method.confirm, false)
		})
	}
}

func testConfirmRetryAfterFailedSync(t *testing.T, confirm func(*Store, string, FileIdentity, []byte) error, failFileSync bool) {
	t.Helper()
	const name = "record"
	body := []byte("private fixture")
	store, dir := openProtectionFixture(t)
	opening, err := store.CreateExclusive(name, body)
	if err != nil {
		t.Fatalf("create record: %v", err)
	}

	path := filepath.Join(dir, name)
	var restoredCTime unix.Timespec
	syncFailed := false
	failSync := func() error {
		before, restored, _ := restoreFixtureProtection(t, path)
		if before.Ctim != opening.changeTime {
			t.Fatal("fixture ctime changed before the sync failure")
		}
		restoredCTime = restored.Ctim
		syncFailed = true
		return unix.EIO
	}
	syncFile, syncDir := store.syncFile, store.syncDir
	if failFileSync {
		store.syncFile = func(*os.File) error { return failSync() }
		store.syncDir = func(int) error {
			t.Error("directory sync attempted after failed file sync")
			return unix.EIO
		}
	} else {
		store.syncDir = func(int) error { return failSync() }
	}
	err = confirm(store, name, opening, body)
	if !errors.Is(err, ErrDurability) || !syncFailed {
		t.Fatalf("initial confirmation = %v, want ErrDurability after injected sync failure (injected = %t)", err, syncFailed)
	}

	// Isolate the protection observation when the mode change advances ctime.
	// The retry is the first privatefs operation to encounter its notifications.
	stale := opening
	stale.changeTime = restoredCTime
	store.syncFile = func(*os.File) error {
		t.Error("retried file sync with a stale identity")
		return unix.EIO
	}
	store.syncDir = func(int) error {
		t.Error("retried directory sync with a stale identity")
		return unix.EIO
	}
	if err := confirm(store, name, stale, body); !errors.Is(err, ErrChanged) {
		t.Errorf("retry with opening protection observation = %v, want ErrChanged", err)
	}
	store.syncFile, store.syncDir = syncFile, syncDir

	observed, fresh, err := store.Read(name, int64(len(body)))
	if err != nil || !bytes.Equal(observed, body) || fresh.device != stale.device ||
		fresh.inode != stale.inode || fresh.digest != stale.digest || fresh.changeTime != stale.changeTime {
		t.Fatalf("re-read restored fixture: bytes = %q, error = %v, want original file and restored ctime", observed, err)
	}
	if err := confirm(store, name, fresh, body); err != nil {
		t.Errorf("retry with fresh identity: %v", err)
	}
}
