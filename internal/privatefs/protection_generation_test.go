// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package privatefs

import (
	"bytes"
	"errors"
	"testing"
	"weak"

	"golang.org/x/sys/unix"
)

func TestProtectionIdentityTracksSuccessiveNotifications(t *testing.T) {
	observer, dir := openProtectionFixture(t)
	confirmer := openProtectionFixtureAt(t, dir)
	const name, sibling = "record", "sibling"
	body := []byte("private fixture")
	opening, err := observer.CreateExclusive(name, body)
	if err != nil {
		t.Fatalf("create record: %v", err)
	}
	unaffected, err := observer.CreateExclusive(sibling, body)
	if err != nil {
		t.Fatalf("create sibling: %v", err)
	}

	current := opening
	var stale []FileIdentity
	for generation := range 3 {
		if generation > 0 {
			// Deliver another notification with the same ctime, inode, and bytes.
			stale = append(stale, current)
			watch := current.protection.watch
			if watch == nil {
				t.Fatal("current identity has no protection watch")
			}
			func() {
				protectionEvents.Lock()
				defer protectionEvents.Unlock()
				applyFixtureMetadataNotification(t, watch.descriptor)
			}()
		}

		observed, identity, err := observer.Read(name, int64(len(body)))
		if err != nil || !bytes.Equal(observed, body) {
			t.Fatalf("read generation %d: bytes = %q, error = %v", generation, observed, err)
		}
		unchangedFile := opening
		unchangedFile.protection = identity.protection
		if identity != unchangedFile {
			t.Fatalf("generation %d observed different file metadata or content", generation)
		}
		if generation == 0 && identity != opening {
			t.Fatal("another read changed the identity before any notification")
		}
		current = identity
		for _, method := range protectionConfirmationMethods {
			for previous, expired := range stale {
				if err := method.confirm(confirmer, name, expired, body); !errors.Is(err, ErrChanged) {
					t.Errorf("%s: confirm generation %d at generation %d = %v, want ErrChanged", method.name, previous, generation, err)
				}
			}
			if err := method.confirm(confirmer, name, current, body); err != nil {
				t.Errorf("%s: confirm current generation %d: %v", method.name, generation, err)
			}
			if err := method.confirm(confirmer, sibling, unaffected, body); err != nil {
				t.Errorf("%s: confirm unaffected sibling at generation %d: %v", method.name, generation, err)
			}
		}
	}
}

func TestProtectionCleanupPreservesReusedWatchDescriptor(t *testing.T) {
	store, _ := openProtectionFixture(t)
	const name = "record"
	body := []byte("private fixture")
	opening, err := store.CreateExclusive(name, body)
	if err != nil {
		t.Fatalf("create record: %v", err)
	}

	endFixtureProtectionStream(t, opening.protection.watch)
	if _, _, err := store.Read(name, int64(len(body))); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("read on closed notification stream = %v, want ErrUnsafe", err)
	}
	observed, current, err := store.Read(name, int64(len(body)))
	if err != nil || !bytes.Equal(observed, body) {
		t.Fatalf("read after stream recovery: bytes = %q, error = %v", observed, err)
	}
	if current.protection.watch == nil || current.protection.watch == opening.protection.watch {
		t.Fatal("stream recovery did not install a new watch")
	}

	// Model a delayed cleanup for a descriptor reused by the recovered stream.
	// The descriptor matches, but the original registration owns another watch.
	removeProtectionWatch(watchRegistration{
		descriptor: current.protection.watch.descriptor,
		watch:      weak.Make(opening.protection.watch),
	})
	if err := store.ConfirmDurable(name, current); err != nil {
		t.Errorf("confirm current identity after delayed cleanup: %v", err)
	}
	if err := store.ConfirmDurable(name, opening); !errors.Is(err, ErrChanged) {
		t.Errorf("confirm original identity after stream recovery = %v, want ErrChanged", err)
	}
}

func TestProtectionCleanupRemovesOnlyItsRegisteredWatch(t *testing.T) {
	store, _ := openProtectionFixture(t)
	const name, sibling = "record", "sibling"
	body := []byte("private fixture")
	opening, err := store.CreateExclusive(name, body)
	if err != nil {
		t.Fatalf("create record: %v", err)
	}
	unaffected, err := store.CreateExclusive(sibling, body)
	if err != nil {
		t.Fatalf("create sibling: %v", err)
	}
	watch := opening.protection.watch
	if watch == nil {
		t.Fatal("record has no protection watch")
	}

	// Invoke the cleanup directly to keep its timing independent of GC.
	removeProtectionWatch(watchRegistration{descriptor: watch.descriptor, watch: weak.Make(watch)})
	protectionEvents.Lock()
	_, registered := protectionEvents.watches[watch.descriptor]
	_, removeErr := unix.InotifyRmWatch(protectionEvents.fd, uint32(watch.descriptor))
	protectionEvents.Unlock()
	if registered || !errors.Is(removeErr, unix.EINVAL) {
		t.Fatalf("cleanup left a watch behind: registered = %t, second kernel removal = %v", registered, removeErr)
	}

	observed, fresh, err := store.Read(name, int64(len(body)))
	if err != nil || !bytes.Equal(observed, body) {
		t.Fatalf("read after watch cleanup: bytes = %q, error = %v", observed, err)
	}
	priorFile := opening
	priorFile.protection = fresh.protection
	if priorFile != fresh {
		t.Fatal("watch cleanup changed the file's stat identity or digest")
	}
	for _, method := range protectionConfirmationMethods {
		t.Run(method.name, func(t *testing.T) {
			checkRestoredProtectionConfirmation(t, method.confirm, store, name, body, opening, fresh)
			if err := method.confirm(store, sibling, unaffected, body); err != nil {
				t.Errorf("confirm sibling with its original identity after cleanup: %v", err)
			}
		})
	}
}
