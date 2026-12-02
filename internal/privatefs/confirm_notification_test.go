// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package privatefs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

func TestConfirmRechecksProtectionNotificationsAfterSync(t *testing.T) {
	faults := []struct {
		name   string
		inject func(*testing.T, int)
	}{
		{"metadata-notification", func(t *testing.T, descriptor int) {
			// Model a notification for a change within one ctime tick. Leave
			// the fixture itself untouched so all stat and digest checks agree.
			var event [unix.SizeofInotifyEvent]byte
			binary.NativeEndian.PutUint32(event[0:4], uint32(descriptor))
			binary.NativeEndian.PutUint32(event[4:8], unix.IN_ATTRIB)
			if !applyProtectionEvents(event[:]) {
				t.Fatal("fixture metadata notification was rejected")
			}
		}},
		{"watch-removed", func(t *testing.T, descriptor int) {
			// The kernel queues IN_IGNORED for this watch alone.
			if _, err := unix.InotifyRmWatch(protectionEvents.fd, uint32(descriptor)); err != nil {
				t.Fatalf("remove fixture watch: %v", err)
			}
		}},
	}

	for _, method := range protectionConfirmationMethods {
		for _, fault := range faults {
			t.Run(method.name+"/"+fault.name, func(t *testing.T) {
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
				if opening.protection.watch == nil {
					t.Fatal("record has no protection observation")
				}

				syncDir := store.syncDir
				injected := false
				store.syncDir = func(fd int) error {
					if err := syncDir(fd); err != nil {
						return err
					}
					protectionEvents.Lock()
					defer protectionEvents.Unlock()
					fault.inject(t, opening.protection.watch.descriptor)
					injected = true
					return nil
				}
				err = method.confirm(store, name, opening, body)
				store.syncDir = syncDir
				if !injected || !errors.Is(err, ErrChanged) {
					t.Fatalf("confirmation = %v (fault injected: %t), want ErrChanged after directory sync", err, injected)
				}

				if err := method.confirm(store, sibling, unaffected, body); err != nil {
					t.Errorf("confirm sibling with its original observation: %v", err)
				}
				observed, fresh, err := store.Read(name, int64(len(body)))
				if err != nil {
					t.Fatalf("read record after notification: %v", err)
				}
				// Only the protection observation should differ.
				priorFile := opening
				priorFile.protection = fresh.protection
				if fresh != priorFile || !bytes.Equal(observed, body) {
					t.Fatal("fixture changed the file's stat identity or content")
				}
				if err := method.confirm(store, name, opening, body); !errors.Is(err, ErrChanged) {
					t.Errorf("retry with original observation = %v, want ErrChanged", err)
				}
				if err := method.confirm(store, name, fresh, body); err != nil {
					t.Errorf("confirm with fresh observation: %v", err)
				}
			})
		}
	}
}
