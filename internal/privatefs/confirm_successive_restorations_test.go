// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package privatefs

import (
	"bytes"
	"errors"
	"path/filepath"
	"strconv"
	"testing"
)

func TestSuccessiveSameTickRestorationsInvalidateEachIdentity(t *testing.T) {
	store, dir := openProtectionFixture(t)
	body := []byte("private fixture")
	const sibling = "sibling"
	unchanged, err := store.CreateExclusive(sibling, body)
	if err != nil {
		t.Fatalf("create unchanged sibling: %v", err)
	}

	const attempts = 16
	for attempt := range attempts {
		name := "record-" + strconv.Itoa(attempt)
		path := filepath.Join(dir, name)
		opening, intermediate, sameTick := observeRestoredProtection(t, store, path, body)
		if !sameTick {
			continue
		}
		before, restored, sameTick := restoreFixtureProtection(t, path)
		if !sameTick || before.Ctim != opening.changeTime {
			continue
		}
		if uint64(restored.Dev) != opening.device || restored.Ino != opening.inode {
			t.Fatal("the restorations changed the file's device or inode")
		}
		t.Log("opening and both exposed and restored observations have equal ctime")
		if intermediate == opening {
			t.Error("the first restoration did not advance the observed identity")
		}

		// Let confirmation consume the second restoration's pending notification.
		for _, method := range protectionConfirmationMethods {
			t.Run(method.name+"/stale", func(t *testing.T) {
				if err := method.confirm(store, name, intermediate, body); !errors.Is(err, ErrChanged) {
					t.Errorf("confirm identity between restorations = %v, want ErrChanged", err)
				}
				if err := method.confirm(store, name, opening, body); !errors.Is(err, ErrChanged) {
					t.Errorf("confirm identity before both restorations = %v, want ErrChanged", err)
				}
			})
		}
		observed, fresh, err := store.Read(name, int64(len(body)))
		if err != nil || !bytes.Equal(observed, body) {
			t.Fatalf("read restored record: bytes = %q, error = %v", observed, err)
		}
		for _, method := range protectionConfirmationMethods {
			t.Run(method.name+"/current", func(t *testing.T) {
				if err := method.confirm(store, name, fresh, body); err != nil {
					t.Errorf("confirm fresh identity after both restorations: %v", err)
				}
				if err := method.confirm(store, sibling, unchanged, body); err != nil {
					t.Errorf("confirm original identity of unchanged sibling: %v", err)
				}
			})
		}
		return
	}
	t.Skipf("filesystem did not report a shared ctime across two mode restorations in %d fresh fixtures", attempts)
}
