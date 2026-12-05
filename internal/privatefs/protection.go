// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package privatefs

import (
	"encoding/binary"
	"runtime"
	"strconv"
	"sync"
	"weak"

	"golang.org/x/sys/unix"
)

// A chmod and its reversal can share one ctime tick. Track locally delivered
// metadata notifications on the open inode alongside its stat and digest.
// Inotify cannot report changes made remotely on a network filesystem.
type protectionGeneration struct {
	watch   *inodeWatch
	version uint64
}

type inodeWatch struct {
	descriptor int
	version    uint64 // guarded by protectionEvents
}

type watchRegistration struct {
	descriptor int
	watch      weak.Pointer[inodeWatch]
}

// Identities can outlive a Store and can be compared across Stores. One
// process-wide event descriptor serves the watches kept alive by identities.
var protectionEvents = struct {
	sync.Mutex
	fd      int
	watches map[int]weak.Pointer[inodeWatch]
}{fd: -1}

// Start watching before taking the opening stat so the watch covers the whole
// metadata and content observation, even if ctime does not advance.
func observeProtection(fd int) (protectionGeneration, error) {
	protectionEvents.Lock()
	defer protectionEvents.Unlock()
	if protectionEvents.fd < 0 {
		events, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
		if err != nil {
			return protectionGeneration{}, ErrUnsafe
		}
		protectionEvents.fd = events
		protectionEvents.watches = make(map[int]weak.Pointer[inodeWatch])
	}
	if !drainProtectionEvents() {
		return protectionGeneration{}, ErrUnsafe
	}
	// Following the procfs descriptor link installs an inode watch even if the
	// original pathname is replaced while we're setting up the observation.
	descriptor, err := unix.InotifyAddWatch(protectionEvents.fd, "/proc/self/fd/"+strconv.Itoa(fd),
		unix.IN_ATTRIB|unix.IN_MOVE_SELF|unix.IN_DELETE_SELF|unix.IN_MASK_ADD)
	if err != nil {
		return protectionGeneration{}, ErrUnsafe
	}
	watch := protectionEvents.watches[descriptor].Value()
	if watch == nil {
		watch = &inodeWatch{descriptor: descriptor}
		ref := weak.Make(watch)
		protectionEvents.watches[descriptor] = ref
		runtime.AddCleanup(watch, removeProtectionWatch, watchRegistration{descriptor, ref})
	}
	return protectionGeneration{watch, watch.version}, nil
}

func (generation protectionGeneration) current() bool {
	protectionEvents.Lock()
	defer protectionEvents.Unlock()
	watch := generation.watch
	return watch != nil && protectionEvents.fd >= 0 && drainProtectionEvents() &&
		protectionEvents.watches[watch.descriptor].Value() == watch && watch.version == generation.version
}

func removeProtectionWatch(registration watchRegistration) {
	protectionEvents.Lock()
	defer protectionEvents.Unlock()
	if protectionEvents.watches[registration.descriptor] == registration.watch {
		delete(protectionEvents.watches, registration.descriptor)
		_, _ = unix.InotifyRmWatch(protectionEvents.fd, uint32(registration.descriptor))
	}
}

// Drain synchronously before trusting an identity. Queue overflow or a stream
// failure invalidates all outstanding generations. Bound the work even when
// another process keeps producing events.
func drainProtectionEvents() bool {
	var buffer [8192]byte
	for range 64 {
		n, err := unix.Read(protectionEvents.fd, buffer[:])
		switch err {
		case unix.EAGAIN:
			return true
		case unix.EINTR:
			continue
		case nil:
			if n > 0 && applyProtectionEvents(buffer[:n]) {
				continue
			}
		}
		break
	}
	_ = unix.Close(protectionEvents.fd)
	protectionEvents.fd = -1
	protectionEvents.watches = nil
	return false
}

func applyProtectionEvents(events []byte) bool {
	for len(events) >= unix.SizeofInotifyEvent {
		descriptor := int(int32(binary.NativeEndian.Uint32(events)))
		mask := binary.NativeEndian.Uint32(events[4:])
		nameLength := binary.NativeEndian.Uint32(events[12:])
		if mask&unix.IN_Q_OVERFLOW != 0 || nameLength > uint32(len(events)-unix.SizeofInotifyEvent) {
			return false
		}
		if mask&(unix.IN_IGNORED|unix.IN_UNMOUNT) != 0 {
			delete(protectionEvents.watches, descriptor)
		} else if watch := protectionEvents.watches[descriptor].Value(); watch != nil {
			watch.version++
		}
		events = events[unix.SizeofInotifyEvent+int(nameLength):]
	}
	return len(events) == 0
}
