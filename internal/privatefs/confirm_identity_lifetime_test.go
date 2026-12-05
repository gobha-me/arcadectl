// SPDX-License-Identifier: Apache-2.0

package privatefs

import (
	"bytes"
	"fmt"
	"path/filepath"
	"runtime"
	"testing"
)

func TestConfirmRejectsRestoredProtectionAtReadBufferBoundary(t *testing.T) {
	const name = "record"
	const readBufferSize = 32 * 1024
	for _, size := range []int{readBufferSize - 1, readBufferSize, readBufferSize + 1} {
		t.Run(fmt.Sprintf("%d-bytes", size), func(t *testing.T) {
			store, dir := openProtectionFixture(t)
			body := bytes.Repeat([]byte{'a'}, size)
			opening, restored, equalCTime := observeRestoredProtection(t, store, filepath.Join(dir, name), body)
			if !equalCTime {
				// Model equal ctime independently of the filesystem clock.
				// The opening identity retains its original protection observation.
				opening.changeTime = restored.changeTime
				t.Log("modeled equal opening and restored ctime")
			}
			for _, method := range protectionConfirmationMethods {
				t.Run(method.name, func(t *testing.T) {
					checkRestoredProtectionConfirmation(t, method.confirm, store, name, body, opening, restored)
				})
			}
		})
	}
}

func TestConfirmRetainsProtectionObservationAcrossGC(t *testing.T) {
	const name = "record"
	body := []byte("private fixture")
	observer, dir := openProtectionFixture(t)
	opening, err := observer.CreateExclusive(name, body)
	if err != nil {
		t.Fatalf("create record: %v", err)
	}
	if err := observer.Close(); err != nil {
		t.Fatalf("close observing store: %v", err)
	}

	// The retained identity must keep its observation usable independently
	// of the lifetime of the store that issued it.
	runtime.GC()
	store := openProtectionFixtureAt(t, dir)
	for _, method := range protectionConfirmationMethods {
		t.Run(method.name, func(t *testing.T) {
			if err := method.confirm(store, name, opening, body); err != nil {
				t.Errorf("confirm retained identity after garbage collection: %v", err)
			}
		})
	}
	observed, fresh, err := store.ReadEvidence(name, int64(len(body)))
	if err != nil || !bytes.Equal(observed, body) || fresh != opening {
		t.Fatalf("read unchanged record after garbage collection: bytes = %q, same identity = %t, error = %v", observed, fresh == opening, err)
	}
}
