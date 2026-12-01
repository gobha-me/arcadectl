// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package privatefs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

func TestProtectionQueueOverflowInvalidatesOutstandingIdentities(t *testing.T) {
	store, _ := openProtectionFixture(t)
	body := []byte("private fixture")
	names := []string{"record", "sibling"}
	identities := make([]FileIdentity, len(names))
	for i, name := range names {
		id, err := store.CreateExclusive(name, body)
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		if err := store.ConfirmDurable(name, id); err != nil {
			t.Fatalf("confirm %s before notification loss: %v", name, err)
		}
		identities[i] = id
	}

	drainFixtureProtectionOverflow(t)

	for i, name := range names {
		if err := store.ConfirmDurable(name, identities[i]); !errors.Is(err, ErrChanged) {
			t.Errorf("confirm %s with pre-overflow identity = %v, want ErrChanged", name, err)
		}
		observed, fresh, err := store.Read(name, int64(len(body)))
		if err != nil || !bytes.Equal(observed, body) || fresh.changeTime != identities[i].changeTime {
			t.Fatalf("read %s after notification loss: bytes = %q, error = %v", name, observed, err)
		}
		if err := store.ConfirmDurable(name, fresh); err != nil {
			t.Errorf("confirm %s with fresh identity after notification loss: %v", name, err)
		}
	}
}

func drainFixtureProtectionOverflow(t *testing.T) {
	t.Helper()
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pipe[0])
	defer unix.Close(pipe[1])

	var event [unix.SizeofInotifyEvent]byte
	binary.NativeEndian.PutUint32(event[0:4], ^uint32(0)) // Kernel reports wd = -1.
	binary.NativeEndian.PutUint32(event[4:8], unix.IN_Q_OVERFLOW)
	if n, err := unix.Write(pipe[1], event[:]); err != nil || n != len(event) {
		t.Fatalf("write overflow event: wrote %d bytes, error = %v", n, err)
	}

	protectionEvents.Lock()
	defer protectionEvents.Unlock()
	// Replace the live stream with one overflow notification without
	// depending on any system queue limit or generating thousands of events.
	if err := unix.Dup3(pipe[0], protectionEvents.fd, unix.O_CLOEXEC); err != nil {
		t.Fatalf("install overflow stream: %v", err)
	}
	if drainProtectionEvents() || protectionEvents.fd >= 0 {
		if protectionEvents.fd >= 0 {
			_ = unix.Close(protectionEvents.fd)
		}
		protectionEvents.fd = -1
		protectionEvents.watches = nil
		t.Fatal("overflow did not invalidate the notification stream")
	}
}
