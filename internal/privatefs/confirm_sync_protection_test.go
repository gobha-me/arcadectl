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
	const name = "record"
	body := []byte("private fixture")
	for _, method := range protectionConfirmationMethods {
		t.Run(method.name, func(t *testing.T) {
			store, dir := openProtectionFixture(t)
			opening, err := store.CreateExclusive(name, body)
			if err != nil {
				t.Fatalf("create record: %v", err)
			}

			path := filepath.Join(dir, name)
			var restored unix.Stat_t
			directorySyncFailed := false
			syncFile, syncDir := store.syncFile, store.syncDir
			store.syncDir = func(int) error {
				for _, mode := range []os.FileMode{0o400, 0o600} {
					if err := os.Chmod(path, mode); err != nil {
						t.Fatalf("set fixture mode %04o: %v", mode, err)
					}
				}
				if err := unix.Stat(path, &restored); err != nil {
					t.Fatalf("stat restored fixture: %v", err)
				}
				directorySyncFailed = true
				return unix.EIO
			}
			if err := method.confirm(store, name, opening, body); !errors.Is(err, ErrDurability) || !directorySyncFailed {
				t.Fatalf("initial confirm = %v, want ErrDurability after injected sync failure (injected = %t)", err, directorySyncFailed)
			}

			// Model equal opening and restored ctime. The retry is the first
			// privatefs operation to encounter notifications from the failed sync.
			stale := opening
			stale.changeTime = restored.Ctim
			store.syncFile = func(*os.File) error {
				t.Error("retried file sync with a stale identity")
				return unix.EIO
			}
			store.syncDir = func(int) error {
				t.Error("retried directory sync with a stale identity")
				return unix.EIO
			}
			if err := method.confirm(store, name, stale, body); !errors.Is(err, ErrChanged) {
				t.Errorf("retry with opening protection observation = %v, want ErrChanged", err)
			}
			store.syncFile, store.syncDir = syncFile, syncDir

			observed, fresh, err := store.Read(name, int64(len(body)))
			if err != nil || !bytes.Equal(observed, body) || fresh.device != stale.device ||
				fresh.inode != stale.inode || fresh.digest != stale.digest || fresh.changeTime != stale.changeTime {
				t.Fatalf("re-read restored fixture: bytes = %q, error = %v, want original file and restored ctime", observed, err)
			}
			if err := method.confirm(store, name, fresh, body); err != nil {
				t.Errorf("retry with fresh identity: %v", err)
			}
		})
	}
}
