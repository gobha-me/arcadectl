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
)

func TestConfirmDetectsSameTickRestorationAfterObserverCloses(t *testing.T) {
	body := []byte("private fixture")
	limit := int64(len(body))
	for _, method := range protectionConfirmationMethods {
		t.Run(method.name, func(t *testing.T) {
			store, dir := openProtectionFixture(t)
			const attempts = 16
			for attempt := range attempts {
				name := "record-" + strconv.Itoa(attempt)
				path := filepath.Join(dir, name)
				// Leave the fixture's first sync to the confirmation API.
				if err := os.WriteFile(path, body, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, 0o600); err != nil {
					t.Fatal(err)
				}
				observer := openProtectionFixtureAt(t, dir)
				observed, opening, err := observer.Read(name, limit)
				if err != nil || !bytes.Equal(observed, body) {
					t.Fatalf("read original record: bytes = %q, error = %v", observed, err)
				}
				if err := observer.Close(); err != nil {
					t.Fatalf("close observing store: %v", err)
				}

				before, after, sameTick := restoreFixtureProtection(t, path)
				if opening.changeTime != before.Ctim {
					t.Fatal("opening observation and fixture have different ctime values")
				}
				if !sameTick {
					continue
				}
				t.Log("opening, exposed and restored ctime are equal")

				// Confirmation is the first privatefs operation to observe the change.
				if err := method.confirm(store, name, opening, body); !errors.Is(err, ErrChanged) {
					t.Errorf("confirm opening identity after same-tick mode restoration = %v, want %v", err, ErrChanged)
				}
				observed, fresh, err := store.Read(name, limit)
				if err != nil || !bytes.Equal(observed, body) {
					t.Fatalf("read restored record: bytes = %q, error = %v", observed, err)
				}
				if fresh.device != opening.device || fresh.inode != opening.inode || fresh.digest != opening.digest || fresh.changeTime != after.Ctim {
					t.Fatal("restored record has different stat identity or content")
				}
				if err := method.confirm(store, name, fresh, body); err != nil {
					t.Errorf("confirm fresh identity of restored record: %v", err)
				}
				return
			}
			t.Skipf("filesystem did not report equal opening, exposed and restored ctime in %d attempts", attempts)
		})
	}
}
