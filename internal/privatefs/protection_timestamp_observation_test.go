// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package privatefs

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestProtectionObservationTracksOrdinaryTimestampUpdate(t *testing.T) {
	store, dir := openProtectionFixture(t)
	const name = "record"
	body := []byte("unchanged private fixture")
	opening, err := store.CreateExclusive(name, body)
	if err != nil {
		t.Fatalf("create record: %v", err)
	}
	if !opening.protection.current() {
		t.Fatal("new observation is not current")
	}

	// Exercise actual delivery of a normal metadata notification without any
	// changes to file contents or permissions, or assumptions about ctime.
	path := filepath.Join(dir, name)
	stamp := time.Date(2000, time.January, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(path, stamp, stamp); err != nil {
		t.Fatalf("update fixture timestamps: %v", err)
	}
	if opening.protection.current() {
		t.Error("metadata observation remained current after timestamp update")
	}
	got, fresh, err := store.Read(name, int64(len(body)))
	if err != nil || !bytes.Equal(got, body) || fresh == opening || !fresh.protection.current() {
		t.Fatalf("fresh observation: bytes match = %t, identity changed = %t, error = %v", bytes.Equal(got, body), fresh != opening, err)
	}
	for _, method := range protectionConfirmationMethods {
		if err := method.confirm(store, name, fresh, body); err != nil {
			t.Errorf("%s confirmation using fresh observation: %v", method.name, err)
		}
	}
}
