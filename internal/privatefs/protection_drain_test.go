// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package privatefs

import (
	"testing"
	"weak"

	"golang.org/x/sys/unix"
)

func TestProtectionDrainReadBudget(t *testing.T) {
	for _, fixture := range []struct {
		name       string
		reads      int
		wantUsable bool
	}{
		{name: "room-for-eagain", reads: 63, wantUsable: true},
		{name: "budget-exhausted", reads: 64, wantUsable: false},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			stream, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
			if err != nil {
				t.Fatalf("create notification fixture: %v", err)
			}
			defer unix.Close(stream[1])
			receiver := stream[0]
			defer func() {
				if receiver >= 0 {
					_ = unix.Close(receiver)
				}
			}()
			if err := unix.SetsockoptInt(stream[1], unix.SOL_SOCKET, unix.SO_SNDBUF, 128*1024); err != nil {
				t.Fatalf("size notification fixture queue: %v", err)
			}

			watch := &inodeWatch{descriptor: 1}
			event := fixtureProtectionEvent(watch.descriptor, unix.IN_ATTRIB)
			// Each datagram supplies one complete record to one read. Leaving
			// the sender open lets an empty queue report EAGAIN.
			for range fixture.reads {
				if err := unix.Send(stream[1], event[:], 0); err != nil {
					t.Fatalf("queue fixture notification: %v", err)
				}
			}

			protectionEvents.Lock()
			defer protectionEvents.Unlock()
			savedFD, savedWatches := protectionEvents.fd, protectionEvents.watches
			defer func() {
				protectionEvents.fd, protectionEvents.watches = savedFD, savedWatches
			}()
			protectionEvents.fd = receiver
			protectionEvents.watches = map[int]weak.Pointer[inodeWatch]{watch.descriptor: weak.Make(watch)}

			usable := drainProtectionEvents()
			if protectionEvents.fd < 0 {
				receiver = -1 // The drain closed the descriptor.
			}
			if usable != fixture.wantUsable {
				t.Errorf("drain returned %t after %d reads, want %t", usable, fixture.reads, fixture.wantUsable)
			}
			if gotWatch := protectionEvents.watches[watch.descriptor].Value(); fixture.wantUsable {
				if protectionEvents.fd != stream[0] || gotWatch != watch {
					t.Error("draining a complete queue invalidated the stream or watch")
				}
			} else if protectionEvents.fd >= 0 || protectionEvents.watches != nil {
				t.Error("exhausting the read budget left notification state usable")
			}
			if watch.version != uint64(fixture.reads) {
				t.Errorf("processed %d notifications, want %d", watch.version, fixture.reads)
			}
		})
	}
}
