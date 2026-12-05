// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package privatefs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestConfirmProtectionRechecksObservedPath(t *testing.T) {
	for _, method := range protectionConfirmationMethods {
		for _, phase := range []string{"before-sync", "after-file-sync", "after-directory-sync"} {
			for _, fault := range []struct {
				name string
				want error
			}{
				{name: "missing", want: ErrNotFound},
				{name: "symlink", want: ErrUnsafe},
				{name: "directory", want: ErrUnsafe},
				{name: "fifo", want: ErrUnsafe},
			} {
				t.Run(method.name+"/"+phase+"/"+fault.name, func(t *testing.T) {
					store, dir := openProtectionFixture(t)
					const name, moved = "record", "moved"
					body := []byte("original protected bytes")
					id, err := store.CreateExclusive(name, body)
					if err != nil {
						t.Fatal(err)
					}
					if err := method.confirm(store, name, id, body); err != nil {
						t.Fatalf("confirm original path: %v", err)
					}

					injected := false
					changePath := func() {
						path := filepath.Join(dir, name)
						if err := os.Rename(path, filepath.Join(dir, moved)); err != nil {
							t.Fatalf("move observed file: %v", err)
						}
						switch fault.name {
						case "symlink":
							// The target still has the original inode and bytes.
							if err := os.Symlink(moved, path); err != nil {
								t.Fatalf("install fixture symlink: %v", err)
							}
						case "directory":
							if err := os.Mkdir(path, 0o700); err != nil {
								t.Fatalf("install fixture directory: %v", err)
							}
						case "fifo":
							if err := unix.Mkfifo(path, 0o600); err != nil {
								t.Fatalf("install fixture FIFO: %v", err)
							}
							if err := os.Chmod(path, 0o600); err != nil {
								t.Fatalf("set fixture FIFO permissions: %v", err)
							}
							// Keep a peer open so the assertion isolates file type.
							peer, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
							if err != nil {
								t.Fatalf("open fixture FIFO peer: %v", err)
							}
							t.Cleanup(func() {
								if err := unix.Close(peer); err != nil {
									t.Errorf("close fixture FIFO peer: %v", err)
								}
							})
						}
						injected = true
					}
					switch phase {
					case "before-sync":
						changePath()
						store.syncFile = func(*os.File) error {
							t.Error("file sync attempted with an invalid opening path")
							return unix.EIO
						}
						store.syncDir = func(int) error {
							t.Error("directory sync attempted with an invalid opening path")
							return unix.EIO
						}
					case "after-file-sync":
						store.syncFile = func(file *os.File) error {
							if err := file.Sync(); err != nil {
								return err
							}
							changePath()
							return nil
						}
					case "after-directory-sync":
						store.syncDir = func(fd int) error {
							if err := unix.Fsync(fd); err != nil {
								return err
							}
							changePath()
							return nil
						}
					}

					err = method.confirm(store, name, id, body)
					if !injected || !errors.Is(err, fault.want) {
						t.Fatalf("confirmation error = %v, want %v after path change (injected = %t)", err, fault.want, injected)
					}
				})
			}
		}
	}
}
