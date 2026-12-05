// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package privatefs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestConfirmRechecksProtectionNotificationsAfterSync(t *testing.T) {
	faults := []struct {
		name          string
		afterFileSync bool
		inject        func(*testing.T, int)
	}{
		{"metadata-notification-after-file-sync", true, applyFixtureMetadataNotification},
		{"metadata-notification", false, applyFixtureMetadataNotification},
		{"watch-removed", false, func(t *testing.T, descriptor int) {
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

				syncFile, syncDir := store.syncFile, store.syncDir
				injected := false
				inject := func() {
					protectionEvents.Lock()
					defer protectionEvents.Unlock()
					fault.inject(t, opening.protection.watch.descriptor)
					injected = true
				}
				if fault.afterFileSync {
					store.syncFile = func(file *os.File) error {
						if err := syncFile(file); err != nil {
							return err
						}
						inject()
						return nil
					}
				} else {
					store.syncDir = func(fd int) error {
						if err := syncDir(fd); err != nil {
							return err
						}
						inject()
						return nil
					}
				}
				err = method.confirm(store, name, opening, body)
				store.syncFile, store.syncDir = syncFile, syncDir
				if !injected || !errors.Is(err, ErrChanged) {
					t.Fatalf("confirmation = %v (fault injected: %t), want ErrChanged", err, injected)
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

func TestConfirmRejectsBatchedProtectionNotifications(t *testing.T) {
	store, _ := openProtectionFixture(t)
	body := []byte("private fixture")
	files := []struct {
		name    string
		changed bool
		opening FileIdentity
	}{
		{name: "first", changed: true},
		{name: "sibling"},
		{name: "last", changed: true},
	}
	var batch []byte
	for i := range files {
		fixture := &files[i]
		opening, err := store.CreateExclusive(fixture.name, body)
		if err != nil {
			t.Fatalf("create %s: %v", fixture.name, err)
		}
		fixture.opening = opening
		if fixture.changed {
			watch := opening.protection.watch
			if watch == nil {
				t.Fatalf("%s has no protection observation", fixture.name)
			}
			event := fixtureProtectionEvent(watch.descriptor, unix.IN_ATTRIB)
			batch = append(batch, event[:]...)
		}
	}

	// Model two metadata notifications in one read while keeping the files,
	// their ctimes and their contents unchanged.
	func() {
		protectionEvents.Lock()
		defer protectionEvents.Unlock()
		if !applyProtectionEvents(batch) {
			t.Fatal("protection stream rejected a batch of complete notifications")
		}
	}()

	for _, fixture := range files {
		t.Run(fixture.name, func(t *testing.T) {
			observed, fresh, err := store.Read(fixture.name, int64(len(body)))
			if err != nil || !bytes.Equal(observed, body) {
				t.Fatalf("read after notifications: bytes = %q, error = %v", observed, err)
			}
			priorFile := fixture.opening
			priorFile.protection = fresh.protection
			if priorFile != fresh {
				t.Fatal("fixture changed the stat identity or digest")
			}
			for _, method := range protectionConfirmationMethods {
				t.Run(method.name, func(t *testing.T) {
					if fixture.changed {
						checkRestoredProtectionConfirmation(t, method.confirm, store, fixture.name, body, fixture.opening, fresh)
					} else if err := method.confirm(store, fixture.name, fixture.opening, body); err != nil {
						t.Errorf("confirm unrelated file with its original identity: %v", err)
					}
				})
			}
		})
	}
}

// The caller holds protectionEvents. Leave the fixture untouched so all stat
// and digest checks agree, as they can after a same-tick restoration.
func applyFixtureMetadataNotification(t *testing.T, descriptor int) {
	t.Helper()
	event := fixtureProtectionEvent(descriptor, unix.IN_ATTRIB)
	if !applyProtectionEvents(event[:]) {
		t.Fatal("fixture metadata notification was rejected")
	}
}

func fixtureProtectionEvent(descriptor int, mask uint32) [unix.SizeofInotifyEvent]byte {
	var event [unix.SizeofInotifyEvent]byte
	binary.NativeEndian.PutUint32(event[0:4], uint32(descriptor))
	binary.NativeEndian.PutUint32(event[4:8], mask)
	return event
}

func TestConfirmLargeEvidenceRejectsStaleProtectionWithEqualCTime(t *testing.T) {
	store, _ := openProtectionFixture(t)
	const name = "record"
	body := bytes.Repeat([]byte{'a'}, int(MaxFileBytes+1))
	opening, err := store.CreateEvidenceExclusive(name, body)
	if err != nil {
		t.Fatalf("create evidence above the ordinary limit: %v", err)
	}
	if opening.protection.watch == nil {
		t.Fatal("evidence has no protection observation")
	}
	func() {
		protectionEvents.Lock()
		defer protectionEvents.Unlock()
		applyFixtureMetadataNotification(t, opening.protection.watch.descriptor)
	}()

	observed, fresh, err := store.ReadEvidence(name, int64(len(body)))
	if err != nil || !bytes.Equal(observed, body) {
		t.Fatalf("read evidence after notification: bytes = %d, error = %v", len(observed), err)
	}
	priorFile := opening
	priorFile.protection = fresh.protection
	if priorFile != fresh {
		t.Fatal("notification changed the evidence's stat identity or digest")
	}

	for _, check := range []struct {
		name    string
		confirm func(*Store, string, FileIdentity, []byte) error
	}{
		{"evidence", func(s *Store, name string, id FileIdentity, _ []byte) error {
			return s.ConfirmEvidenceDurable(name, id)
		}},
		{"evidence-comparing", (*Store).ConfirmEvidenceDurableComparing},
	} {
		t.Run(check.name, func(t *testing.T) {
			checkRestoredProtectionConfirmation(t, check.confirm, store, name, body, opening, fresh)
		})
	}
}

func TestConfirmRefusesClosedProtectionStreamAndRecovers(t *testing.T) {
	for _, method := range protectionConfirmationMethods {
		t.Run(method.name, func(t *testing.T) {
			store, _ := openProtectionFixture(t)
			const name = "record"
			body := []byte("private fixture")
			opening, err := store.CreateExclusive(name, body)
			if err != nil {
				t.Fatalf("create record: %v", err)
			}
			if err := method.confirm(store, name, opening, body); err != nil {
				t.Fatalf("confirm before notification stream closes: %v", err)
			}

			endFixtureProtectionStream(t, opening.protection.watch)
			syncFile, syncDir := store.syncFile, store.syncDir
			store.syncFile = func(*os.File) error {
				t.Error("file sync attempted after the protection stream closed")
				return unix.EIO
			}
			store.syncDir = func(int) error {
				t.Error("directory sync attempted after the protection stream closed")
				return unix.EIO
			}
			err = method.confirm(store, name, opening, body)
			store.syncFile, store.syncDir = syncFile, syncDir
			if !errors.Is(err, ErrUnsafe) {
				t.Fatalf("confirm when the protection stream closes = %v, want ErrUnsafe", err)
			}

			observed, fresh, err := store.Read(name, int64(len(body)))
			if err != nil || !bytes.Equal(observed, body) {
				t.Fatalf("read after the protection stream is restored: bytes = %q, error = %v", observed, err)
			}
			priorFile := opening
			priorFile.protection = fresh.protection
			if priorFile != fresh {
				t.Fatal("stream failure changed the record's stat identity or digest")
			}
			checkRestoredProtectionConfirmation(t, method.confirm, store, name, body, opening, fresh)
		})
	}
}

func TestConfirmRefusesProtectionStreamLossAfterDirectorySync(t *testing.T) {
	const name = "record"
	body := []byte("private fixture")
	for _, method := range protectionConfirmationMethods {
		t.Run(method.name, func(t *testing.T) {
			store, _ := openProtectionFixture(t)
			peer, _ := openProtectionFixture(t)
			records := []struct {
				label   string
				store   *Store
				opening FileIdentity
			}{
				{label: "confirming-store", store: store},
				{label: "independent-store", store: peer},
			}
			for i := range records {
				record := &records[i]
				var err error
				record.opening, err = record.store.CreateExclusive(name, body)
				if err != nil {
					t.Fatalf("create record in %s: %v", record.label, err)
				}
				if err := method.confirm(record.store, name, record.opening, body); err != nil {
					t.Fatalf("confirm record in %s before stream loss: %v", record.label, err)
				}
			}

			opening := records[0].opening
			syncDir := store.syncDir
			streamClosed := false
			store.syncDir = func(fd int) error {
				if err := syncDir(fd); err != nil {
					return err
				}
				endFixtureProtectionStream(t, opening.protection.watch)
				streamClosed = true
				return nil
			}
			err := method.confirm(store, name, opening, body)
			store.syncDir = syncDir
			if !streamClosed || !errors.Is(err, ErrUnsafe) {
				t.Fatalf("confirm after directory sync = %v (stream closed: %t), want ErrUnsafe", err, streamClosed)
			}

			for _, record := range records {
				t.Run(record.label, func(t *testing.T) {
					observed, fresh, err := record.store.Read(name, int64(len(body)))
					if err != nil || !bytes.Equal(observed, body) {
						t.Fatalf("read after stream recovery: bytes = %q, error = %v", observed, err)
					}
					priorFile := record.opening
					priorFile.protection = fresh.protection
					if fresh != priorFile {
						t.Fatal("stream loss changed the file's stat identity or digest")
					}
					checkRestoredProtectionConfirmation(t, method.confirm, record.store, name, body, record.opening, fresh)
				})
			}
		})
	}
}

func endFixtureProtectionStream(t *testing.T, watch *inodeWatch) {
	t.Helper()
	if watch == nil {
		t.Fatal("fixture record has no protection observation")
	}
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		t.Fatalf("create fixture stream: %v", err)
	}
	defer unix.Close(pipe[0])
	if err := unix.Close(pipe[1]); err != nil {
		t.Fatalf("close fixture stream writer: %v", err)
	}

	protectionEvents.Lock()
	defer protectionEvents.Unlock()
	fd := protectionEvents.fd
	// Let confirmation itself encounter EOF on the substituted stream.
	if err := unix.Dup3(pipe[0], fd, unix.O_CLOEXEC); err != nil {
		t.Fatalf("install closed protection stream: %v", err)
	}
	t.Cleanup(func() {
		protectionEvents.Lock()
		defer protectionEvents.Unlock()
		// A recovered stream can reuse the descriptor with a different watch.
		if protectionEvents.fd == fd && protectionEvents.watches[watch.descriptor].Value() == watch {
			_ = unix.Close(fd)
			protectionEvents.fd = -1
			protectionEvents.watches = nil
		}
	})
}
