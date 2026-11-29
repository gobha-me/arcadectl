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
		want       error
	}{
		{name: "unchanged"},
		{name: "stale-ctime", want: ErrChanged},
		{name: "owner-write-removed", changeMode: 0o400, want: ErrUnsafe},
		{name: "group-read-added", changeMode: 0o640, want: ErrUnsafe},
		{name: "other-read-added", changeMode: 0o604, want: ErrUnsafe},
		{name: "after-file-sync", changeMode: 0o640, want: ErrUnsafe},
		{name: "after-directory-sync", changeMode: 0o640, want: ErrUnsafe},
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
				changed := false
				changeMode := func() {
					if err := os.Chmod(filepath.Join(dir, name), scenario.changeMode); err != nil {
						t.Fatalf("set fixture mode to %#o: %v", scenario.changeMode, err)
					}
					changed = true
				}
				switch scenario.name {
				case "unchanged":
				case "stale-ctime":
					id.changeTime.Sec--
				case "after-file-sync":
					store.syncFile = func(file *os.File) error {
						if err := file.Sync(); err != nil {
							return err
						}
						changeMode()
						return nil
					}
				case "after-directory-sync":
					store.syncDir = func(fd int) error {
						if err := unix.Fsync(fd); err != nil {
							return err
						}
						changeMode()
						return nil
					}
				default:
					changeMode()
				}

				err = method.confirm(store, name, id, body)
				if scenario.changeMode != 0 && !changed {
					t.Fatalf("confirmation returned %v before the fixture mode changed", err)
				}
				if !errors.Is(err, scenario.want) {
					t.Fatalf("confirmation error = %v, want %v", err, scenario.want)
				}
			})
		}
	}
}
