// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package privatefs

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

func TestConfirmOrdinarySizeBoundary(t *testing.T) {
	for _, tc := range []struct {
		name         string
		size         int64
		wantOrdinary error
	}{
		{name: "at-limit", size: MaxFileBytes},
		{name: "over-limit", size: MaxFileBytes + 1, wantOrdinary: ErrUnsafe},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, _ := openProtectionFixture(t)
			const name = "record"
			body := bytes.Repeat([]byte{'a'}, int(tc.size))
			id, err := store.CreateEvidenceExclusive(name, body)
			if err != nil {
				t.Fatal(err)
			}
			for _, check := range []struct {
				method string
				got    error
				want   error
			}{
				{"ConfirmDurable", store.ConfirmDurable(name, id), tc.wantOrdinary},
				{"ConfirmDurableComparing", store.ConfirmDurableComparing(name, id, body), tc.wantOrdinary},
				{"ConfirmEvidenceDurable", store.ConfirmEvidenceDurable(name, id), nil},
				{"ConfirmEvidenceDurableComparing", store.ConfirmEvidenceDurableComparing(name, id, body), nil},
			} {
				if !errors.Is(check.got, check.want) {
					t.Errorf("%s with %d bytes = %v, want %v", check.method, tc.size, check.got, check.want)
				}
			}
		})
	}
}

func TestConfirmRetryAfterSyncFailure(t *testing.T) {
	for _, method := range protectionConfirmationMethods {
		for _, fault := range []struct {
			phase string
			calls []string
		}{
			{phase: "file", calls: []string{"file"}},
			{phase: "directory", calls: []string{"file", "directory"}},
		} {
			t.Run(method.name+"/"+fault.phase, func(t *testing.T) {
				store, _ := openProtectionFixture(t)
				const name = "record"
				body := []byte("private fixture")
				id, err := store.CreateExclusive(name, body)
				if err != nil {
					t.Fatal(err)
				}

				var calls []string
				fail := true
				store.syncFile = func(file *os.File) error {
					calls = append(calls, "file")
					if fail && fault.phase == "file" {
						return unix.EIO
					}
					return file.Sync()
				}
				store.syncDir = func(fd int) error {
					calls = append(calls, "directory")
					if fail && fault.phase == "directory" {
						return unix.EIO
					}
					return unix.Fsync(fd)
				}

				if err := method.confirm(store, name, id, body); !errors.Is(err, ErrDurability) || !slices.Equal(calls, fault.calls) {
					t.Fatalf("initial confirmation = %v with syncs %v, want %v with syncs %v", err, calls, ErrDurability, fault.calls)
				}
				fail = false
				calls = nil
				wantCalls := []string{"file", "directory"}
				if err := method.confirm(store, name, id, body); err != nil || !slices.Equal(calls, wantCalls) {
					t.Fatalf("retry confirmation = %v with syncs %v, want success with syncs %v", err, calls, wantCalls)
				}
				observed, observedID, err := store.Read(name, int64(len(body)))
				if err != nil || observedID != id || !bytes.Equal(observed, body) {
					t.Fatalf("retry did not preserve the original observation: read error = %v", err)
				}
			})
		}
	}
}
