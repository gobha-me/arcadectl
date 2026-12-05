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

	"golang.org/x/sys/unix"
)

var originalProtectionOperations = []struct {
	name string
	run  func(*Store, string, []byte, FileIdentity) error
}{
	{"match", func(s *Store, name string, body []byte, id FileIdentity) error {
		return s.MatchOriginal(name, max(1, int64(len(body))), body, id)
	}},
	{"match-evidence", func(s *Store, name string, body []byte, id FileIdentity) error {
		return s.MatchEvidenceOriginal(name, max(1, int64(len(body))), body, id)
	}},
	{"replace", func(s *Store, name string, _ []byte, id FileIdentity) error {
		_, err := s.AtomicWrite(name, []byte("replacement"), &id)
		return err
	}},
	{"remove", func(s *Store, name string, _ []byte, id FileIdentity) error {
		return s.Remove(name, id)
	}},
	{"remove-evidence", func(s *Store, name string, _ []byte, id FileIdentity) error {
		return s.RemoveEvidence(name, id)
	}},
}

func TestOriginalOperationsRejectRestoredProtectionWithEqualCTime(t *testing.T) {
	const name = "record"
	body := []byte("private fixture")
	limit := int64(len(body))
	for _, operation := range originalProtectionOperations {
		t.Run(operation.name, func(t *testing.T) {
			observer, dir := openProtectionFixture(t)
			opening, err := observer.CreateExclusive(name, body)
			if err != nil {
				t.Fatalf("create fixture: %v", err)
			}
			if err := observer.Close(); err != nil {
				t.Fatalf("close observing store: %v", err)
			}
			store := openProtectionFixtureAt(t, dir)
			_, after, _ := restoreFixtureProtection(t, filepath.Join(dir, name))
			// Model a coarse ctime clock while leaving the opening protection
			// observation intact. Let the operation see the pending events first.
			opening.changeTime = after.Ctim
			if err := operation.run(store, name, body, opening); !errors.Is(err, ErrChanged) {
				t.Fatalf("operation with opening identity = %v, want ErrChanged", err)
			}

			observed, fresh, err := store.Read(name, limit)
			if err != nil || !bytes.Equal(observed, body) ||
				fresh.device != opening.device || fresh.inode != opening.inode {
				t.Fatalf("refused operation changed the original file: bytes = %q, error = %v", observed, err)
			}
			if err := operation.run(store, name, body, fresh); err != nil {
				t.Fatalf("operation with fresh identity: %v", err)
			}
		})
	}
}

func TestOriginalOperationsRejectSameTickRestoration(t *testing.T) {
	for _, operation := range originalProtectionOperations {
		for _, fixture := range []struct {
			name string
			body []byte
		}{
			{name: "empty"},
			{name: "nonempty", body: []byte("private fixture")},
		} {
			t.Run(operation.name+"/"+fixture.name, func(t *testing.T) {
				store, dir := openProtectionFixture(t)
				body := fixture.body
				limit := max(1, int64(len(body)))
				const attempts = 16
				for attempt := range attempts {
					name := "record-" + strconv.Itoa(attempt)
					path := filepath.Join(dir, name)
					// Leave out setup fsyncs so the mode changes can share the opening tick.
					if err := os.WriteFile(path, body, 0o600); err != nil {
						t.Fatal(err)
					}
					if err := os.Chmod(path, 0o600); err != nil {
						t.Fatal(err)
					}
					observed, opening, err := store.Read(name, limit)
					if err != nil || !bytes.Equal(observed, body) {
						t.Fatalf("read original record: bytes = %q, error = %v", observed, err)
					}
					before, after, sameTick := restoreFixtureProtection(t, path)
					if opening.changeTime != before.Ctim {
						t.Fatal("opening identity and fixture have different ctime values")
					}
					if !sameTick {
						continue
					}
					t.Log("opening, exposed and restored ctime are equal")

					// The operation itself must notice the change before a fresh read.
					if err := operation.run(store, name, body, opening); !errors.Is(err, ErrChanged) {
						t.Fatalf("operation with opening identity after same-tick restoration = %v, want ErrChanged", err)
					}
					observed, fresh, err := store.Read(name, limit)
					if err != nil || !bytes.Equal(observed, body) || fresh.device != opening.device ||
						fresh.inode != opening.inode || fresh.changeTime != after.Ctim {
						t.Fatalf("refused operation did not preserve the restored record: bytes = %q, error = %v", observed, err)
					}
					if err := operation.run(store, name, body, opening); !errors.Is(err, ErrChanged) {
						t.Fatalf("retry with opening identity after a fresh read = %v, want ErrChanged", err)
					}
					if err := operation.run(store, name, body, fresh); err != nil {
						t.Fatalf("operation with fresh identity: %v", err)
					}
					return
				}
				t.Skipf("filesystem did not report equal opening, exposed and restored ctime in %d fixtures", attempts)
			})
		}
	}
}

func TestOriginalOperationsRequireFreshIdentityAfterWatchLoss(t *testing.T) {
	const name, sibling = "record", "sibling"
	body := []byte("private fixture")
	limit := int64(len(body))
	for _, operation := range originalProtectionOperations {
		t.Run(operation.name, func(t *testing.T) {
			store, _ := openProtectionFixture(t)
			opening, err := store.CreateExclusive(name, body)
			if err != nil {
				t.Fatalf("create record: %v", err)
			}
			unaffected, err := store.CreateExclusive(sibling, body)
			if err != nil {
				t.Fatalf("create sibling: %v", err)
			}
			if opening.protection.watch == nil {
				t.Fatal("record has no protection watch")
			}

			// Drop only this inode's watch. Let the operation consume IN_IGNORED
			// with the original file still in place and its metadata unchanged.
			protectionEvents.Lock()
			_, err = unix.InotifyRmWatch(protectionEvents.fd, uint32(opening.protection.watch.descriptor))
			protectionEvents.Unlock()
			if err != nil {
				t.Fatalf("remove record watch: %v", err)
			}
			if err := operation.run(store, name, body, opening); !errors.Is(err, ErrChanged) {
				t.Fatalf("operation after losing the original watch = %v, want ErrChanged", err)
			}
			if err := store.MatchOriginal(sibling, limit, body, unaffected); err != nil {
				t.Errorf("match sibling with its original identity: %v", err)
			}

			observed, fresh, err := store.Read(name, limit)
			if err != nil || !bytes.Equal(observed, body) {
				t.Fatalf("read record after refusal: bytes = %q, error = %v", observed, err)
			}
			priorFile := opening
			priorFile.protection = fresh.protection
			if fresh != priorFile {
				t.Fatal("refused operation changed the record's stat identity or digest")
			}
			if err := operation.run(store, name, body, opening); !errors.Is(err, ErrChanged) {
				t.Fatalf("retry with the original identity after a fresh read = %v, want ErrChanged", err)
			}
			if err := operation.run(store, name, body, fresh); err != nil {
				t.Fatalf("operation with fresh identity: %v", err)
			}
		})
	}
}
