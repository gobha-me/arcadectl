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
	overflow := fixtureProtectionEvent(-1, unix.IN_Q_OVERFLOW) // The kernel reports wd = -1.
	testProtectionStreamFailureInvalidatesOutstandingIdentities(t, overflow[:])
}

func TestTruncatedProtectionStreamInvalidatesOutstandingIdentities(t *testing.T) {
	complete := fixtureProtectionEvent(0, unix.IN_ATTRIB)
	missingName := complete
	binary.NativeEndian.PutUint32(missingName[12:16], 4)
	oversizedName := complete
	binary.NativeEndian.PutUint32(oversizedName[12:16], ^uint32(0))
	for _, fixture := range []struct {
		name     string
		trailing []byte
	}{
		{name: "partial-header", trailing: complete[:unix.SizeofInotifyEvent-1]},
		{name: "missing-name", trailing: missingName[:]},
		{name: "oversized-name-length", trailing: oversizedName[:]},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			batch := append(complete[:], fixture.trailing...)
			testProtectionStreamFailureInvalidatesOutstandingIdentities(t, batch)
		})
	}
}

func testProtectionStreamFailureInvalidatesOutstandingIdentities(t *testing.T, events []byte) {
	t.Helper()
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

	drainFaultyProtectionStream(t, events)

	for i, name := range names {
		if err := store.ConfirmDurable(name, identities[i]); !errors.Is(err, ErrChanged) {
			t.Errorf("confirm %s with identity obtained before stream failure = %v, want ErrChanged", name, err)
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

func drainFaultyProtectionStream(t *testing.T, events []byte) {
	t.Helper()
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pipe[0])
	defer unix.Close(pipe[1])

	if n, err := unix.Write(pipe[1], events); err != nil || n != len(events) {
		t.Fatalf("write fixture notifications: wrote %d bytes, error = %v", n, err)
	}

	protectionEvents.Lock()
	defer protectionEvents.Unlock()
	// Keep the writer open so accepting the faulty records would reach EAGAIN.
	if err := unix.Dup3(pipe[0], protectionEvents.fd, unix.O_CLOEXEC); err != nil {
		t.Fatalf("install faulty protection stream: %v", err)
	}
	if drainProtectionEvents() || protectionEvents.fd >= 0 {
		if protectionEvents.fd >= 0 {
			_ = unix.Close(protectionEvents.fd)
		}
		protectionEvents.fd = -1
		protectionEvents.watches = nil
		t.Fatal("faulty notifications did not invalidate the protection stream")
	}
}
