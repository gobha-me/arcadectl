// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package privatefs

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestConfirmRestoredEvidenceAtOrdinarySizeBoundary(t *testing.T) {
	for _, fixture := range []struct {
		name string
		size int64
	}{
		{name: "ordinary-limit", size: MaxFileBytes},
		{name: "one-byte-above-ordinary-limit", size: MaxFileBytes + 1},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			store, dir := openProtectionFixture(t)
			const name = "record"
			path := filepath.Join(dir, name)
			body := bytes.Repeat([]byte{'a'}, int(fixture.size))
			if err := os.WriteFile(path, body, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0o600); err != nil {
				t.Fatal(err)
			}
			observed, opening, err := store.ReadEvidence(name, fixture.size)
			if err != nil || !bytes.Equal(observed, body) {
				t.Fatalf("read opening evidence: %d bytes, error %v", len(observed), err)
			}

			before, after, sameTick := restoreFixtureProtection(t, path)
			observed, fresh, err := store.ReadEvidence(name, fixture.size)
			if err != nil || !bytes.Equal(observed, body) {
				t.Fatalf("read restored evidence: %d bytes, error %v", len(observed), err)
			}
			if opening.changeTime != before.Ctim || fresh.changeTime != after.Ctim {
				t.Fatal("evidence identities did not record the fixture timestamps")
			}
			if sameTick {
				t.Log("opening, exposed and restored ctime are equal")
			} else {
				// Keep the real metadata notifications and model an equal ctime
				// so the regression is checked on finer clocks too.
				opening.changeTime = after.Ctim
				t.Log("modeled equal ctime for the opening identity")
			}

			for _, method := range protectionConfirmationMethods {
				t.Run(method.name, func(t *testing.T) {
					ordinary := method.name == "ordinary" || method.name == "ordinary-comparing"
					if ordinary && fixture.size > MaxFileBytes {
						if err := method.confirm(store, name, fresh, body); !errors.Is(err, ErrUnsafe) {
							t.Errorf("ordinary confirmation of oversized evidence = %v, want ErrUnsafe", err)
						}
						return
					}
					checkRestoredProtectionConfirmation(t, method.confirm, store, name, body, opening, fresh)
				})
			}
		})
	}
}
