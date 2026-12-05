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

func TestConcurrentConfirmationsRejectSameTickRestoration(t *testing.T) {
	for _, fixture := range []struct {
		name string
		body []byte
	}{
		{name: "empty"},
		{name: "nonempty", body: []byte("private record")},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			observer, dir := openProtectionFixture(t)
			stores := make([]*Store, len(protectionConfirmationMethods))
			for i := range stores {
				stores[i] = openProtectionFixtureAt(t, dir)
			}

			const sibling = "sibling"
			unchanged, err := observer.CreateExclusive(sibling, fixture.body)
			if err != nil {
				t.Fatalf("create unchanged sibling: %v", err)
			}
			limit := max(1, int64(len(fixture.body)))
			const attempts = 32
			for attempt := range attempts {
				name := "record-" + strconv.Itoa(attempt)
				path := filepath.Join(dir, name)
				if err := os.WriteFile(path, fixture.body, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, 0o600); err != nil {
					t.Fatal(err)
				}
				body, opening, err := observer.Read(name, limit)
				if err != nil || !bytes.Equal(body, fixture.body) {
					t.Fatalf("read opening record: bytes = %q, error = %v", body, err)
				}
				if !restoreModeAndCheckCTime(t, path, opening.changeTime) {
					continue
				}
				t.Log("opening, exposed and restored ctime are equal")

				// Start all four calls before taking a fresh observation. Each
				// store must reject the stale identity even if a peer drains
				// the notification queue first.
				t.Run("stale", func(t *testing.T) {
					for i, method := range protectionConfirmationMethods {
						t.Run(method.name, func(t *testing.T) {
							t.Parallel()
							if err := method.confirm(stores[i], name, opening, body); !errors.Is(err, ErrChanged) {
								t.Errorf("confirm pre-change identity = %v, want ErrChanged", err)
							}
						})
					}
					t.Run("unchanged-sibling", func(t *testing.T) {
						t.Parallel()
						if err := observer.ConfirmDurable(sibling, unchanged); err != nil {
							t.Errorf("confirm unchanged sibling: %v", err)
						}
					})
				})

				restored, fresh, err := observer.ReadEvidence(name, limit)
				if err != nil || !bytes.Equal(restored, body) {
					t.Fatalf("read restored record: bytes = %q, error = %v", restored, err)
				}
				for i, method := range protectionConfirmationMethods {
					if err := method.confirm(stores[i], name, fresh, restored); err != nil {
						t.Errorf("confirm fresh identity using %s: %v", method.name, err)
					}
				}
				return
			}
			t.Skipf("filesystem did not report equal opening, exposed and restored ctime in %d fixtures", attempts)
		})
	}
}
