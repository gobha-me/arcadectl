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

func TestConfirmDurabilityChecksFileProtection(t *testing.T) {
	type confirmFunc func(*Store, string, FileIdentity, []byte) error
	methods := []struct {
		name    string
		confirm confirmFunc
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
	scenarios := []struct {
		name       string
		changeMode os.FileMode
		changeDir  bool
		want       error
	}{
		{name: "unchanged"},
		{name: "stale-ctime", want: ErrChanged},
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
		{name: "directory-group-read-added", changeMode: 0o740, changeDir: true, want: ErrUnsafe},
		{name: "after-file-sync", changeMode: 0o640, want: ErrUnsafe},
		{name: "after-directory-sync", changeMode: 0o640, want: ErrUnsafe},
		{name: "directory-mode-after-file-sync", changeMode: 0o740, changeDir: true, want: ErrUnsafe},
		{name: "directory-mode-after-directory-sync", changeMode: 0o740, changeDir: true, want: ErrUnsafe},
		{name: "file-sync-failure", want: ErrDurability},
		{name: "directory-sync-failure", want: ErrDurability},
	}

	for _, method := range methods {
		for _, scenario := range scenarios {
			t.Run(method.name+"/"+scenario.name, func(t *testing.T) {
				dir := privateTemp(t)
				store, err := Open(dir, false)
				if err != nil {
					t.Fatal(err)
				}
				defer store.Close()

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
				changeMode := func() {
					path := filepath.Join(dir, name)
					if scenario.changeDir {
						path = dir
					}
					if err := os.Chmod(path, scenario.changeMode); err != nil {
						t.Fatalf("set fixture mode to %#o: %v", scenario.changeMode, err)
					}
					faultInjected = true
				}
				wantRefusalBeforeSync := false
				switch scenario.name {
				case "unchanged":
				case "stale-ctime":
					id.changeTime.Sec--
					wantRefusalBeforeSync = true
				case "after-file-sync", "directory-mode-after-file-sync":
					store.syncFile = func(file *os.File) error {
						if err := file.Sync(); err != nil {
							return err
						}
						changeMode()
						return nil
					}
				case "after-directory-sync", "directory-mode-after-directory-sync":
					store.syncDir = func(fd int) error {
						if err := unix.Fsync(fd); err != nil {
							return err
						}
						changeMode()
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
					changeMode()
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
				if (scenario.changeMode != 0 || scenario.want == ErrDurability) && !faultInjected {
					t.Fatalf("confirmation returned %v before the fixture fault occurred", err)
				}
				if !errors.Is(err, scenario.want) {
					t.Fatalf("confirmation error = %v, want %v", err, scenario.want)
				}
			})
		}
	}
}
