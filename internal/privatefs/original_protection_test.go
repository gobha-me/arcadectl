// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package privatefs

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"
)

func TestOriginalOperationsRejectRestoredProtectionWithEqualCTime(t *testing.T) {
	const name = "record"
	body := []byte("private fixture")
	replacement := []byte("replacement")
	limit := int64(len(body))
	for _, operation := range []struct {
		name string
		run  func(*Store, FileIdentity) error
	}{
		{"match", func(s *Store, id FileIdentity) error {
			return s.MatchOriginal(name, limit, body, id)
		}},
		{"match-evidence", func(s *Store, id FileIdentity) error {
			return s.MatchEvidenceOriginal(name, limit, body, id)
		}},
		{"replace", func(s *Store, id FileIdentity) error {
			_, err := s.AtomicWrite(name, replacement, &id)
			return err
		}},
		{"remove", func(s *Store, id FileIdentity) error {
			return s.Remove(name, id)
		}},
		{"remove-evidence", func(s *Store, id FileIdentity) error {
			return s.RemoveEvidence(name, id)
		}},
	} {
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
			if err := operation.run(store, opening); !errors.Is(err, ErrChanged) {
				t.Fatalf("operation with opening identity = %v, want ErrChanged", err)
			}

			observed, fresh, err := store.Read(name, limit)
			if err != nil || !bytes.Equal(observed, body) ||
				fresh.device != opening.device || fresh.inode != opening.inode {
				t.Fatalf("refused operation changed the original file: bytes = %q, error = %v", observed, err)
			}
			if err := operation.run(store, fresh); err != nil {
				t.Fatalf("operation with fresh identity: %v", err)
			}
		})
	}
}
