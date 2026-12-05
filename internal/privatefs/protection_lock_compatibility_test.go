// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package privatefs

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

// Cooperative locking and ordinary reads do not change a record. Retained
// observations must remain usable when a transaction acquires and releases
// its lock, including when an independent caller cancels its lock request.
func TestProtectionObservationAcrossCooperativeLockLifecycle(t *testing.T) {
	for _, fixture := range []struct {
		name   string
		create func(*Store, string, []byte) (FileIdentity, error)
		read   func(*Store, string, int64) ([]byte, FileIdentity, error)
		remove func(*Store, string, FileIdentity) error
	}{
		{"ordinary", (*Store).CreateExclusive, (*Store).Read, (*Store).Remove},
		{"evidence", (*Store).CreateEvidenceExclusive, (*Store).ReadEvidence, (*Store).RemoveEvidence},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			writer, dir := openProtectionFixture(t)
			peer := openProtectionFixtureAt(t, dir)
			const name = "record"
			body := []byte("unchanged transaction record")
			opening, err := fixture.create(writer, name, body)
			if err != nil || opening == (FileIdentity{}) {
				t.Fatalf("create record: zero identity = %t, error = %v", opening == (FileIdentity{}), err)
			}

			checkObservation := func(stage string) {
				t.Helper()
				got, current, err := fixture.read(peer, name, int64(len(body)))
				if err != nil || current != opening || !bytes.Equal(got, body) {
					t.Fatalf("%s: same identity = %t, bytes match = %t, error = %v",
						stage, current == opening, bytes.Equal(got, body), err)
				}
				for _, method := range protectionConfirmationMethods {
					if err := method.confirm(peer, name, opening, body); err != nil {
						t.Errorf("%s: %s confirmation: %v", stage, method.name, err)
					}
				}
			}

			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			lock, err := writer.Lock(ctx, name)
			if err != nil || lock == nil {
				t.Fatalf("acquire transaction lock: %v", err)
			}
			t.Cleanup(func() { _ = lock.Close() })
			checkObservation("lock held")

			cancelled, stop := context.WithCancel(context.Background())
			stop()
			rejected, err := peer.Lock(cancelled, name)
			if rejected != nil {
				_ = rejected.Close()
			}
			if rejected != nil || !errors.Is(err, ErrUnsafe) {
				t.Fatalf("cancelled lock: returned lock = %t, error = %v", rejected != nil, err)
			}
			checkObservation("lock request cancelled")

			if err := lock.Close(); err != nil {
				t.Fatalf("release writer lock: %v", err)
			}
			if err := writer.Close(); err != nil {
				t.Fatalf("close writer: %v", err)
			}
			ctx, cancelPeer := context.WithTimeout(context.Background(), time.Second)
			defer cancelPeer()
			next, err := peer.Lock(ctx, name)
			if err != nil || next == nil {
				t.Fatalf("acquire peer transaction lock: %v", err)
			}
			t.Cleanup(func() { _ = next.Close() })
			checkObservation("peer lock held")
			if err := fixture.remove(peer, name, opening); err != nil {
				t.Fatalf("remove record using retained identity: %v", err)
			}
			got, missing, err := fixture.read(peer, name, int64(len(body)))
			if !errors.Is(err, ErrNotFound) || got != nil || missing != (FileIdentity{}) {
				t.Errorf("read removed record: bytes = %d, zero identity = %t, error = %v",
					len(got), missing == (FileIdentity{}), err)
			}
		})
	}
}
