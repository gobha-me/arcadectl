// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package privatefs

import (
	"encoding/binary"
	"testing"
	"weak"

	"golang.org/x/sys/unix"
)

// Exercise complete event records without requiring the kernel, a filesystem
// fixture, or an active notification descriptor.
func TestProtectionEventRecordNameBoundary(t *testing.T) {
	header := fixtureProtectionEvent(19, unix.IN_ATTRIB)
	name := make([]byte, 16) // The event length includes the terminating NUL and padding.
	copy(name, "record")
	binary.NativeEndian.PutUint32(header[12:16], uint32(len(name)))
	record := append(header[:], name...)

	for _, tc := range []struct {
		name   string
		events []byte
		want   bool
	}{
		{"empty", nil, true},
		{"exact-record", record, true},
		{"one-byte-short", record[:len(record)-1], false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			protectionEvents.Lock()
			defer protectionEvents.Unlock()
			saved := protectionEvents.watches
			defer func() { protectionEvents.watches = saved }()
			protectionEvents.watches = make(map[int]weak.Pointer[inodeWatch])

			if got := applyProtectionEvents(tc.events); got != tc.want {
				t.Errorf("parse %d bytes = %t, want %t", len(tc.events), got, tc.want)
			}
			if len(protectionEvents.watches) != 0 {
				t.Error("event for an unregistered descriptor created a watch")
			}
		})
	}
}

func TestProtectionEventBatchPreservesIndependentWatchState(t *testing.T) {
	for _, tc := range []struct {
		name string
		mask uint32
	}{
		{"ignored", unix.IN_IGNORED},
		{"unmount", unix.IN_UNMOUNT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := &inodeWatch{descriptor: 11, version: 7}
			retired := &inodeWatch{descriptor: 12, version: 3}
			unaffected := &inodeWatch{descriptor: 13, version: 5}
			last := &inodeWatch{descriptor: 14, version: 9}

			protectionEvents.Lock()
			defer protectionEvents.Unlock()
			saved := protectionEvents.watches
			defer func() { protectionEvents.watches = saved }()
			protectionEvents.watches = make(map[int]weak.Pointer[inodeWatch])
			for _, watch := range []*inodeWatch{first, retired, unaffected, last} {
				protectionEvents.watches[watch.descriptor] = weak.Make(watch)
			}

			// A complete, variable-length record for an unknown descriptor
			// must not interfere with its neighbours in a notification batch.
			start := fixtureProtectionEvent(first.descriptor, unix.IN_ATTRIB)
			unknown := fixtureProtectionEvent(99, unix.IN_ATTRIB)
			name := make([]byte, 16)
			copy(name, "record")
			binary.NativeEndian.PutUint32(unknown[12:16], uint32(len(name)))
			remove := fixtureProtectionEvent(retired.descriptor, tc.mask)
			end := fixtureProtectionEvent(last.descriptor, unix.IN_ATTRIB)

			var batch []byte
			for _, part := range [][]byte{start[:], unknown[:], name, remove[:], end[:]} {
				batch = append(batch, part...)
			}
			if !applyProtectionEvents(batch) {
				t.Fatal("parser rejected a batch of complete records")
			}

			for _, check := range []struct {
				watch   *inodeWatch
				version uint64
			}{
				{first, 8},
				{unaffected, 5},
				{last, 10},
			} {
				if got := protectionEvents.watches[check.watch.descriptor].Value(); got != check.watch {
					t.Errorf("descriptor %d lost its watch", check.watch.descriptor)
				}
				if got := check.watch.version; got != check.version {
					t.Errorf("descriptor %d version = %d, want %d", check.watch.descriptor, got, check.version)
				}
			}
			if _, ok := protectionEvents.watches[retired.descriptor]; ok {
				t.Error("retirement notification left its watch registered")
			}
			if len(protectionEvents.watches) != 3 {
				t.Errorf("registered watches = %d, want 3", len(protectionEvents.watches))
			}
		})
	}
}
