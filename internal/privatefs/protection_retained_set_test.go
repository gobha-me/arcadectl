// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package privatefs

import (
	"bytes"
	"errors"
	"fmt"
	"runtime"
	"testing"
)

func TestRetainedProtectionIdentitySetSurvivesUnrelatedRecordLifecycle(t *testing.T) {
	writer, dir := openProtectionFixture(t)
	body := []byte("ordinary private record")
	limit := int64(len(body))
	// Retain several independent identities as map keys, as allowed by
	// FileIdentity's comparable-value contract. All files have the same
	// bytes, but represent distinct records.
	retained := make(map[FileIdentity]string)
	for i := range 4 {
		name := fmt.Sprintf("retained-%d", i)
		var id FileIdentity
		var err error
		if i%2 == 0 {
			id, err = writer.CreateExclusive(name, body)
		} else {
			id, err = writer.CreateEvidenceExclusive(name, body)
		}
		if err != nil || id == (FileIdentity{}) {
			t.Fatalf("publish %s: zero identity = %t, error = %v", name, id == (FileIdentity{}), err)
		}
		if previous, exists := retained[id]; exists {
			t.Fatalf("distinct records %s and %s share an identity", previous, name)
		}
		retained[id] = name
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close publishing store: %v", err)
	}

	reader := openProtectionFixtureAt(t, dir)
	// Exercise the lifetime of the shared observation mechanism while
	// unrelated, short-lived records are published and removed normally.
	// No retained record is modified. Garbage collection need not finish
	// any particular cleanup for the retained identities to remain valid.
	for round := range 3 {
		t.Run(fmt.Sprintf("round-%d", round), func(t *testing.T) {
			func() {
				name := fmt.Sprintf("temporary-%d", round)
				id, err := reader.CreateExclusive(name, body)
				if err != nil {
					t.Fatalf("publish temporary record: %v", err)
				}
				if err := reader.Remove(name, id); err != nil {
					t.Fatalf("remove temporary record: %v", err)
				}
				got, missing, err := reader.Read(name, limit)
				if !errors.Is(err, ErrNotFound) || got != nil || missing != (FileIdentity{}) {
					t.Errorf("read removed record: bytes = %d, zero identity = %t, error = %v",
						len(got), missing == (FileIdentity{}), err)
				}
			}()
			runtime.GC()

			for opening, name := range retained {
				for _, read := range []func(string, int64) ([]byte, FileIdentity, error){reader.Read, reader.ReadEvidence} {
					got, current, err := read(name, limit)
					if err != nil || retained[current] != name || !bytes.Equal(got, body) {
						t.Errorf("read %s: same identity = %t, bytes match = %t, error = %v",
							name, current == opening, bytes.Equal(got, body), err)
					}
				}
				for _, method := range protectionConfirmationMethods {
					if err := method.confirm(reader, name, opening, body); err != nil {
						t.Errorf("%s confirmation of %s: %v", method.name, name, err)
					}
				}
			}
		})
	}
}
