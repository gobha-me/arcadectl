// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package privatefs

import (
	"bytes"
	"errors"
	"testing"
)

func TestProtectionObservationSurvivesIndependentPinRelease(t *testing.T) {
	for _, mode := range []struct {
		name string
		pin  func(*Store, string, int64) ([]byte, FileIdentity, *FilePin, error)
		peer func(*Store, string, int64) ([]byte, FileIdentity, *FilePin, error)
	}{
		{"ordinary-first", (*Store).Pin, (*Store).PinEvidence},
		{"evidence-first", (*Store).PinEvidence, (*Store).Pin},
	} {
		t.Run(mode.name, func(t *testing.T) {
			first, dir := openProtectionFixture(t)
			second := openProtectionFixtureAt(t, dir)
			const name = "record"
			body := []byte("unchanged protected record")
			opening, err := first.CreateExclusive(name, body)
			if err != nil {
				t.Fatalf("publish record: %v", err)
			}

			pinRecord := func(store *Store, acquire func(*Store, string, int64) ([]byte, FileIdentity, *FilePin, error)) *FilePin {
				t.Helper()
				got, identity, pin, err := acquire(store, name, int64(len(body)))
				if pin != nil {
					t.Cleanup(func() {
						if err := pin.Close(); err != nil {
							t.Error(err)
						}
					})
				}
				if err != nil || pin == nil || identity != opening || !bytes.Equal(got, body) {
					t.Fatalf("pin unchanged record: same identity = %t, bytes match = %t, error = %v",
						identity == opening, bytes.Equal(got, body), err)
				}
				if err := pin.Confirm(); err != nil {
					t.Fatalf("confirm original pin: %v", err)
				}
				return pin
			}
			firstPin := pinRecord(first, mode.pin)
			secondPin := pinRecord(second, mode.peer)

			// Copies share their own pin's release state, not the other
			// pin's descriptor or the retained protection observation.
			copyOfFirst := *firstPin
			if err := copyOfFirst.Close(); err != nil {
				t.Fatalf("release copied first pin: %v", err)
			}
			for _, released := range []*FilePin{firstPin, &copyOfFirst} {
				if err := released.Confirm(); !errors.Is(err, ErrUnsafe) {
					t.Errorf("released pin confirmation = %v, want ErrUnsafe", err)
				}
			}
			if err := secondPin.Confirm(); err != nil {
				t.Fatalf("confirm independent pin after first release: %v", err)
			}
			for _, method := range protectionConfirmationMethods {
				if err := method.confirm(first, name, opening, body); err != nil {
					t.Errorf("%s: confirm through open store after pin release: %v", method.name, err)
				}
			}

			if err := first.Close(); err != nil {
				t.Fatalf("close first store: %v", err)
			}
			for _, method := range protectionConfirmationMethods {
				if err := method.confirm(first, name, opening, body); !errors.Is(err, ErrUnsafe) {
					t.Errorf("%s: closed store confirmation = %v, want ErrUnsafe", method.name, err)
				}
			}
			if err := secondPin.Confirm(); err != nil {
				t.Fatalf("confirm independent pin after first store closes: %v", err)
			}

			if err := secondPin.Close(); err != nil {
				t.Fatalf("release second pin: %v", err)
			}
			if err := secondPin.Confirm(); !errors.Is(err, ErrUnsafe) {
				t.Errorf("released second pin confirmation = %v, want ErrUnsafe", err)
			}
			got, current, err := second.Read(name, int64(len(body)))
			if err != nil || current != opening || !bytes.Equal(got, body) {
				t.Fatalf("observation after both pins release: same identity = %t, bytes match = %t, error = %v",
					current == opening, bytes.Equal(got, body), err)
			}
			for _, method := range protectionConfirmationMethods {
				if err := method.confirm(second, name, opening, body); err != nil {
					t.Errorf("%s: confirm retained identity after both pins release: %v", method.name, err)
				}
			}
		})
	}
}
