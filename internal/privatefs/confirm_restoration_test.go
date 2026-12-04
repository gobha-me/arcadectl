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

func TestConfirmRequiresFreshIdentityAfterRestoration(t *testing.T) {
	for _, method := range protectionConfirmationMethods {
		t.Run(method.name+"/path", func(t *testing.T) {
			checkConfirmationAfterRestoration(t, method.confirm, ErrNotFound, func(t *testing.T, path string) func() error {
				t.Helper()
				moved := path + "-moved"
				if err := os.Rename(path, moved); err != nil {
					t.Fatalf("move record aside: %v", err)
				}
				return func() error { return os.Rename(moved, path) }
			})
		})
		t.Run(method.name+"/mode-through-descriptor", func(t *testing.T) {
			checkConfirmationAfterRestoration(t, method.confirm, ErrUnsafe, func(t *testing.T, path string) func() error {
				t.Helper()
				file, err := os.Open(path)
				if err != nil {
					t.Fatalf("open record: %v", err)
				}
				t.Cleanup(func() {
					if err := file.Close(); err != nil {
						t.Errorf("close record: %v", err)
					}
				})
				if err := file.Chmod(0o400); err != nil {
					t.Fatalf("set record read-only: %v", err)
				}
				return func() error { return file.Chmod(0o600) }
			})
		})
	}
}

func checkConfirmationAfterRestoration(t *testing.T, confirm func(*Store, string, FileIdentity, []byte) error, wantDuringChange error, change func(*testing.T, string) func() error) {
	t.Helper()
	const name = "record"
	body := []byte("private fixture")
	store, dir := openProtectionFixture(t)
	opening, err := store.CreateExclusive(name, body)
	if err != nil {
		t.Fatalf("create record: %v", err)
	}
	path := filepath.Join(dir, name)
	restore := change(t, path)

	syncFile, syncDir := store.syncFile, store.syncDir
	var syncs int
	store.syncFile = func(file *os.File) error {
		syncs++
		return syncFile(file)
	}
	store.syncDir = func(fd int) error {
		syncs++
		return syncDir(fd)
	}
	if err := confirm(store, name, opening, body); !errors.Is(err, wantDuringChange) || syncs != 0 {
		t.Errorf("confirm during change = %v with %d syncs, want %v without syncing", err, syncs, wantDuringChange)
	}
	if err := restore(); err != nil {
		t.Fatalf("restore record: %v", err)
	}
	var restored unix.Stat_t
	if err := unix.Stat(path, &restored); err != nil {
		t.Fatalf("stat restored record: %v", err)
	}
	if uint64(restored.Dev) != opening.device || restored.Ino != opening.inode || !privateStat(&restored) {
		t.Fatal("restoration did not preserve the original private inode")
	}

	// Model a shared ctime tick so the metadata notification
	// is the only identity signal that can distinguish the observations.
	stale := opening
	stale.changeTime = restored.Ctim
	syncs = 0
	if err := confirm(store, name, stale, body); !errors.Is(err, ErrChanged) || syncs != 0 {
		t.Errorf("confirm original observation after restoration = %v with %d syncs, want ErrChanged without syncing", err, syncs)
	}
	store.syncFile, store.syncDir = syncFile, syncDir

	observed, fresh, err := store.Read(name, int64(len(body)))
	if err != nil || !bytes.Equal(observed, body) || fresh.changeTime != restored.Ctim {
		t.Fatalf("read restored record = %q, %v, want original bytes and restored ctime", observed, err)
	}
	if err := confirm(store, name, fresh, body); err != nil {
		t.Errorf("confirm fresh observation after restoration: %v", err)
	}
}
