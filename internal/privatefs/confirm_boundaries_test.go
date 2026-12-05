// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package privatefs

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

func TestConfirmRejectsDigestMismatchWithMatchingCTime(t *testing.T) {
	for _, method := range protectionConfirmationMethods {
		t.Run(method.name, func(t *testing.T) {
			store, _ := openProtectionFixture(t)
			const name = "record"
			body := []byte{'a'}
			id, err := store.CreateExclusive(name, body)
			if err != nil {
				t.Fatal(err)
			}

			// Keep the current inode and ctime. The comparing APIs also
			// receive current bytes, so only the identity digest differs.
			staleDigest := id
			staleDigest.digest[0] ^= 1
			if err := method.confirm(store, name, staleDigest, body); !errors.Is(err, ErrChanged) {
				t.Fatalf("confirm with mismatched identity digest = %v, want %v", err, ErrChanged)
			}
			if err := method.confirm(store, name, id, body); err != nil {
				t.Fatalf("confirm with matching identity digest: %v", err)
			}
		})
	}
}

func TestConfirmRejectsReplacedInodeWithMatchingCTime(t *testing.T) {
	for _, method := range protectionConfirmationMethods {
		t.Run(method.name, func(t *testing.T) {
			store, _ := openProtectionFixture(t)
			const name = "record"
			body := []byte("unchanged fixture bytes")
			opening, err := store.CreateExclusive(name, body)
			if err != nil {
				t.Fatal(err)
			}
			fresh, err := store.AtomicWrite(name, body, &opening)
			if err != nil {
				t.Fatal(err)
			}
			if fresh.inode == opening.inode {
				t.Fatal("replacement fixture reused the opening inode")
			}

			// Keep all fields from the fresh identity except the inode.
			staleInode := fresh
			staleInode.inode = opening.inode
			if err := method.confirm(store, name, staleInode, body); !errors.Is(err, ErrChanged) {
				t.Errorf("confirm with opening inode and fresh ctime = %v, want %v", err, ErrChanged)
			}
			if err := method.confirm(store, name, fresh, body); err != nil {
				t.Fatalf("confirm replacement's fresh identity: %v", err)
			}
		})
	}
}

func TestConfirmIdentitySurvivesReopeningStore(t *testing.T) {
	writer, dir := openProtectionFixture(t)
	const name = "record"
	body := []byte("protected fixture")
	opening, err := writer.CreateExclusive(name, body)
	if err != nil {
		t.Fatalf("create record: %v", err)
	}
	other, err := writer.CreateExclusive("other", body)
	if err != nil {
		t.Fatalf("create separate record with identical bytes: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close writing store: %v", err)
	}

	for _, method := range protectionConfirmationMethods {
		t.Run(method.name, func(t *testing.T) {
			reopened := openProtectionFixtureAt(t, dir)
			if err := method.confirm(reopened, name, opening, body); err != nil {
				t.Fatalf("confirm original observation on reopened store: %v", err)
			}
			if err := method.confirm(reopened, name, other, body); !errors.Is(err, ErrChanged) {
				t.Errorf("confirm different file with identical bytes = %v, want %v", err, ErrChanged)
			}
			observed, fresh, err := reopened.Read(name, int64(len(body)))
			if err != nil || !bytes.Equal(observed, body) || fresh != opening {
				t.Fatalf("reopened record did not match the original observation: read error = %v", err)
			}
		})
	}
}

func TestConfirmIdentitySurvivesSiblingUpdates(t *testing.T) {
	for _, method := range protectionConfirmationMethods {
		t.Run(method.name, func(t *testing.T) {
			store, dir := openProtectionFixture(t)
			writer := openProtectionFixtureAt(t, dir)
			const name, sibling = "record", "sibling"
			body := []byte("identical protected bytes")
			opening, err := store.CreateExclusive(name, body)
			if err != nil {
				t.Fatalf("create original record: %v", err)
			}
			siblingOpening, err := writer.CreateExclusive(sibling, body)
			if err != nil {
				t.Fatalf("create sibling record: %v", err)
			}
			if err := method.confirm(store, name, opening, body); err != nil {
				t.Errorf("confirm original after sibling creation: %v", err)
			}

			siblingFresh, err := writer.AtomicWrite(sibling, body, &siblingOpening)
			if err != nil {
				t.Fatalf("replace sibling record: %v", err)
			}
			if err := method.confirm(store, sibling, siblingOpening, body); !errors.Is(err, ErrChanged) {
				t.Errorf("confirm replaced sibling with its opening identity = %v, want %v", err, ErrChanged)
			}
			if err := method.confirm(store, sibling, siblingFresh, body); err != nil {
				t.Errorf("confirm replacement sibling with its fresh identity: %v", err)
			}
			if err := method.confirm(store, name, opening, body); err != nil {
				t.Errorf("confirm original after sibling replacement: %v", err)
			}

			if err := writer.Remove(sibling, siblingFresh); err != nil {
				t.Fatalf("remove sibling record: %v", err)
			}
			if err := method.confirm(store, sibling, siblingFresh, body); !errors.Is(err, ErrNotFound) {
				t.Errorf("confirm removed sibling = %v, want %v", err, ErrNotFound)
			}
			if err := method.confirm(store, name, opening, body); err != nil {
				t.Errorf("confirm original after sibling removal: %v", err)
			}
		})
	}
}

func TestConfirmRequiresFreshObservationAfterProtectionRepair(t *testing.T) {
	for _, method := range protectionConfirmationMethods {
		t.Run(method.name, func(t *testing.T) {
			store, dir := openProtectionFixture(t)
			const name = "record"
			body := []byte("protected fixture")
			opening, err := store.CreateExclusive(name, body)
			if err != nil {
				t.Fatal(err)
			}
			if err := method.confirm(store, name, opening, body); err != nil {
				t.Fatalf("confirm opening observation: %v", err)
			}

			path := filepath.Join(dir, name)
			if err := os.Chmod(path, 0o400); err != nil {
				t.Fatal(err)
			}
			if err := method.confirm(store, name, opening, body); !errors.Is(err, ErrUnsafe) {
				t.Fatalf("confirm while owner write permission is missing = %v, want %v", err, ErrUnsafe)
			}
			if err := os.Chmod(path, 0o600); err != nil {
				t.Fatal(err)
			}

			observed, fresh, err := store.Read(name, int64(len(body)))
			if err != nil {
				t.Fatalf("read repaired file: %v", err)
			}
			if !bytes.Equal(observed, body) || fresh.device != opening.device || fresh.inode != opening.inode {
				t.Fatal("repair changed fixture bytes or replaced the file")
			}
			// Model equal ctime while preserving the other opening identity fields.
			equalCTimeOpening := opening
			equalCTimeOpening.changeTime = fresh.changeTime
			checkRestoredProtectionConfirmation(t, method.confirm, store, name, observed, equalCTimeOpening, fresh)
		})
	}
}

func TestConfirmOrdinarySizeBoundary(t *testing.T) {
	for _, tc := range []struct {
		name         string
		size         int64
		wantOrdinary error
	}{
		{name: "at-limit", size: MaxFileBytes},
		{name: "over-limit", size: MaxFileBytes + 1, wantOrdinary: ErrUnsafe},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, _ := openProtectionFixture(t)
			const name = "record"
			body := bytes.Repeat([]byte{'a'}, int(tc.size))
			id, err := store.CreateEvidenceExclusive(name, body)
			if err != nil {
				t.Fatal(err)
			}
			for _, check := range []struct {
				method string
				got    error
				want   error
			}{
				{"ConfirmDurable", store.ConfirmDurable(name, id), tc.wantOrdinary},
				{"ConfirmDurableComparing", store.ConfirmDurableComparing(name, id, body), tc.wantOrdinary},
				{"ConfirmEvidenceDurable", store.ConfirmEvidenceDurable(name, id), nil},
				{"ConfirmEvidenceDurableComparing", store.ConfirmEvidenceDurableComparing(name, id, body), nil},
			} {
				if !errors.Is(check.got, check.want) {
					t.Errorf("%s with %d bytes = %v, want %v", check.method, tc.size, check.got, check.want)
				}
			}
		})
	}
}

func TestConfirmRetryAfterSyncFailure(t *testing.T) {
	for _, method := range protectionConfirmationMethods {
		for _, fault := range []struct {
			phase string
			calls []string
		}{
			{phase: "file", calls: []string{"file"}},
			{phase: "directory", calls: []string{"file", "directory"}},
		} {
			t.Run(method.name+"/"+fault.phase, func(t *testing.T) {
				store, _ := openProtectionFixture(t)
				const name = "record"
				body := []byte("private fixture")
				id, err := store.CreateExclusive(name, body)
				if err != nil {
					t.Fatal(err)
				}

				var calls []string
				fail := true
				store.syncFile = func(file *os.File) error {
					calls = append(calls, "file")
					if fail && fault.phase == "file" {
						return unix.EIO
					}
					return file.Sync()
				}
				store.syncDir = func(fd int) error {
					calls = append(calls, "directory")
					if fail && fault.phase == "directory" {
						return unix.EIO
					}
					return unix.Fsync(fd)
				}

				if err := method.confirm(store, name, id, body); !errors.Is(err, ErrDurability) || !slices.Equal(calls, fault.calls) {
					t.Fatalf("initial confirmation = %v with syncs %v, want %v with syncs %v", err, calls, ErrDurability, fault.calls)
				}
				fail = false
				calls = nil
				wantCalls := []string{"file", "directory"}
				if err := method.confirm(store, name, id, body); err != nil || !slices.Equal(calls, wantCalls) {
					t.Fatalf("retry confirmation = %v with syncs %v, want success with syncs %v", err, calls, wantCalls)
				}
				observed, observedID, err := store.Read(name, int64(len(body)))
				if err != nil || observedID != id || !bytes.Equal(observed, body) {
					t.Fatalf("retry did not preserve the original observation: read error = %v", err)
				}
			})
		}
	}
}

func TestConfirmRetryRejectsStaleProtection(t *testing.T) {
	for _, method := range protectionConfirmationMethods {
		t.Run(method.name, func(t *testing.T) {
			store, dir := openProtectionFixture(t)
			const name = "record"
			body := []byte("private fixture")
			id, err := store.CreateExclusive(name, body)
			if err != nil {
				t.Fatal(err)
			}
			directorySyncAttempted := false
			store.syncDir = func(int) error {
				directorySyncAttempted = true
				return unix.EIO
			}
			if err := method.confirm(store, name, id, body); !directorySyncAttempted || !errors.Is(err, ErrDurability) {
				t.Fatalf("confirmation = %v (directory sync attempted: %t), want %v after directory sync failure",
					err, directorySyncAttempted, ErrDurability)
			}

			path := filepath.Join(dir, name)
			if err := os.Chmod(path, 0o400); err != nil {
				t.Fatal(err)
			}
			var syncs []string
			store.syncFile = func(file *os.File) error {
				syncs = append(syncs, "file")
				return file.Sync()
			}
			store.syncDir = func(fd int) error {
				syncs = append(syncs, "directory")
				return unix.Fsync(fd)
			}
			if err := method.confirm(store, name, id, body); !errors.Is(err, ErrUnsafe) || len(syncs) != 0 {
				t.Fatalf("retry with unsafe permissions = %v with syncs %v, want %v without syncing", err, syncs, ErrUnsafe)
			}
			if err := os.Chmod(path, 0o600); err != nil {
				t.Fatal(err)
			}
			observed, fresh, err := store.Read(name, int64(len(body)))
			if err != nil {
				t.Fatalf("read restored file: %v", err)
			}
			if !bytes.Equal(observed, body) || fresh.device != id.device || fresh.inode != id.inode {
				t.Fatal("restoration changed the file's inode, device, or bytes")
			}

			// Model an unchanged ctime while retaining the opening observation.
			stale := id
			stale.changeTime = fresh.changeTime
			if err := method.confirm(store, name, stale, observed); !errors.Is(err, ErrChanged) || len(syncs) != 0 {
				t.Errorf("retry with stale restored-file identity = %v with syncs %v, want %v without syncing", err, syncs, ErrChanged)
			}
			syncs = nil
			if err := method.confirm(store, name, fresh, observed); err != nil || !slices.Equal(syncs, []string{"file", "directory"}) {
				t.Fatalf("retry with fresh identity = %v with syncs %v, want successful file and directory syncs", err, syncs)
			}
		})
	}
}
