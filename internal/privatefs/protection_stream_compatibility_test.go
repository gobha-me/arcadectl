// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package privatefs

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

func TestProtectionStreamSharedAcrossIndependentStores(t *testing.T) {
	// A single process-wide notification descriptor should serve different
	// stores, without conflating their independently published files.
	first, _ := openProtectionFixture(t)
	second, _ := openProtectionFixture(t)
	const name = "record"
	body := []byte("shared fixture bytes")
	firstID, err := first.CreateExclusive(name, body)
	if err != nil {
		t.Fatalf("create first record: %v", err)
	}
	stream := checkedProtectionStreamFD(t)
	secondID, err := second.CreateEvidenceExclusive(name, body)
	if err != nil {
		t.Fatalf("create second record: %v", err)
	}
	if got := checkedProtectionStreamFD(t); got != stream {
		t.Errorf("second store opened a different notification descriptor: got %d, want %d", got, stream)
	}
	if firstID.protection.watch == nil || secondID.protection.watch == nil || firstID.protection.watch == secondID.protection.watch {
		t.Fatal("independent records must have distinct live protection observations")
	}

	if err := first.Close(); err != nil {
		t.Fatalf("close first store: %v", err)
	}
	for _, method := range protectionConfirmationMethods {
		t.Run("confirm-"+method.name, func(t *testing.T) {
			if err := method.confirm(second, name, secondID, body); err != nil {
				t.Errorf("confirm second record after closing first store: %v", err)
			}
		})
	}
	if got := checkedProtectionStreamFD(t); got != stream {
		t.Errorf("closing first store changed notification descriptor: got %d, want %d", got, stream)
	}
}

func checkedProtectionStreamFD(t *testing.T) int {
	t.Helper()
	protectionEvents.Lock()
	defer protectionEvents.Unlock()
	fd := protectionEvents.fd
	if fd < 0 {
		t.Fatal("successful observation has no active notification descriptor")
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Errorf("notification descriptor flags = %#x, %v; want FD_CLOEXEC", flags, err)
	}
	flags, err = unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_NONBLOCK == 0 {
		t.Errorf("notification status flags = %#x, %v; want O_NONBLOCK", flags, err)
	}
	return fd
}

func TestEmptyProtectionObservationAcrossReadLimits(t *testing.T) {
	writer, dir := openProtectionFixture(t)
	reader := openProtectionFixtureAt(t, dir)
	const name = "empty"
	opening, err := writer.CreateExclusive(name, nil)
	if err != nil {
		t.Fatalf("publish empty record: %v", err)
	}
	for _, mode := range []struct {
		name  string
		read  func(*Store, string, int64) ([]byte, FileIdentity, error)
		pin   func(*Store, string, int64) ([]byte, FileIdentity, *FilePin, error)
		match func(*Store, string, int64, []byte, FileIdentity) error
	}{
		{"ordinary", (*Store).Read, (*Store).Pin, (*Store).MatchOriginal},
		{"evidence", (*Store).ReadEvidence, (*Store).PinEvidence, (*Store).MatchEvidenceOriginal},
	} {
		t.Run(mode.name, func(t *testing.T) {
			// A zero byte file is valid, but the caller's maximum must be
			// positive. Rejected requests must not affect other observations.
			got, rejected, err := mode.read(reader, name, 0)
			if !errors.Is(err, ErrUnsafe) || got != nil || rejected != (FileIdentity{}) {
				t.Errorf("zero-bound read: bytes = %d, zero identity = %t, error = %v", len(got), rejected == (FileIdentity{}), err)
			}
			got, rejected, rejectedPin, err := mode.pin(reader, name, 0)
			if rejectedPin != nil {
				_ = rejectedPin.Close()
			}
			if !errors.Is(err, ErrUnsafe) || got != nil || rejected != (FileIdentity{}) || rejectedPin != nil {
				t.Errorf("zero-bound pin: bytes = %d, zero identity = %t, pin present = %t, error = %v", len(got), rejected == (FileIdentity{}), rejectedPin != nil, err)
			}
			got, fresh, err := mode.read(reader, name, 1)
			if err != nil || len(got) != 0 || fresh != opening {
				t.Fatalf("minimum-bound read: bytes = %d, same identity = %t, error = %v", len(got), fresh == opening, err)
			}
			got, pinned, pin, err := mode.pin(reader, name, 1)
			if pin != nil {
				t.Cleanup(func() { _ = pin.Close() })
			}
			if err != nil || pin == nil || len(got) != 0 || pinned != opening {
				t.Fatalf("minimum-bound pin: bytes = %d, same identity = %t, error = %v", len(got), pinned == opening, err)
			}
			if err := mode.match(reader, name, 1, []byte{}, opening); err != nil {
				t.Errorf("match empty record: %v", err)
			}
			if err := pin.Confirm(); err != nil {
				t.Errorf("confirm pin of empty record: %v", err)
			}
		})
	}
	for _, method := range protectionConfirmationMethods {
		t.Run("confirm-"+method.name, func(t *testing.T) {
			if err := method.confirm(reader, name, opening, nil); err != nil {
				t.Errorf("confirm empty record: %v", err)
			}
		})
	}
	got, fresh, err := writer.Read(name, 1)
	if err != nil || len(got) != 0 || fresh != opening {
		t.Errorf("read after confirmations: bytes = %d, same identity = %t, error = %v", len(got), fresh == opening, err)
	}
}
