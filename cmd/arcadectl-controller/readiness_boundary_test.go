// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"
)

func TestReadinessBoundaryInvalidProbeNeverStartsCacheWait(t *testing.T) {
	for _, name := range []string{"nil lifecycle", "stopped manager", "nil request", "canceled request", "nil waiter"} {
		t.Run(name, func(t *testing.T) {
			lifecycle, stop := context.WithCancel(t.Context())
			defer stop()
			requestCtx, cancel := context.WithCancel(t.Context())
			defer cancel()
			request := httptest.NewRequest("GET", "/readyz", nil).WithContext(requestCtx)
			calls := 0
			wait := func(context.Context) bool {
				calls++
				return true
			}
			switch name {
			case "nil lifecycle":
				lifecycle = nil
			case "stopped manager":
				stop()
			case "nil request":
				request = nil
			case "canceled request":
				cancel()
			case "nil waiter":
				wait = nil
			}
			if err := controllerReadiness(lifecycle, wait)(request); err != errControllerNotReady {
				t.Errorf("invalid probe returned %v, want readiness refusal", err)
			}
			if calls != 0 {
				t.Errorf("invalid probe started %d cache waits, want none", calls)
			}
		})
	}
}

func TestReadinessBoundaryCancellationOverridesSynchronousSuccess(t *testing.T) {
	for _, name := range []string{"request", "manager"} {
		t.Run(name, func(t *testing.T) {
			lifecycle, stop := context.WithCancel(t.Context())
			defer stop()
			requestCtx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			check := controllerReadiness(lifecycle, func(context.Context) bool {
				calls++
				if name == "request" {
					cancel()
				} else {
					stop()
				}
				return true
			})
			if err := check(httptest.NewRequest("GET", "/readyz", nil).WithContext(requestCtx)); err != errControllerNotReady {
				t.Errorf("%s canceled before successful callback returned: got %v", name, err)
			}
			if calls != 1 {
				t.Errorf("cache wait called %d times, want once", calls)
			}
		})
	}
}

func TestReadinessBoundaryReleasesOnlyProbeContext(t *testing.T) {
	for _, ready := range []bool{false, true} {
		name := "unsynchronized"
		if ready {
			name = "synchronized"
		}
		t.Run(name, func(t *testing.T) {
			lifecycle, stop := context.WithCancel(t.Context())
			defer stop()
			requestCtx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var probeCtx context.Context
			check := controllerReadiness(lifecycle, func(ctx context.Context) bool {
				probeCtx = ctx
				deadline, bounded := ctx.Deadline()
				if !bounded || time.Until(deadline) > time.Second {
					t.Error("cache wait lacks the existing one-second deadline")
				}
				return ready
			})
			err := check(httptest.NewRequest("GET", "/readyz", nil).WithContext(requestCtx))
			if ready && err != nil || !ready && err != errControllerNotReady {
				t.Errorf("cache readiness %t returned %v", ready, err)
			}
			if probeCtx == nil {
				t.Fatal("probe returned without invoking the cache wait")
			}
			if probeCtx.Err() != context.Canceled {
				t.Errorf("completed probe context remains live: %v", probeCtx.Err())
			}
			if requestCtx.Err() != nil || lifecycle.Err() != nil {
				t.Error("completing a probe canceled its request or manager")
			}
		})
	}
}

func TestReadinessBoundaryOwnDeadlineRejectsLateSuccess(t *testing.T) {
	lifecycle, stop := context.WithCancel(t.Context())
	defer stop()
	requestCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	entered := make(chan struct{})
	finished := make(chan error, 1)
	check := controllerReadiness(lifecycle, func(ctx context.Context) bool {
		close(entered)
		<-ctx.Done()
		return true
	})
	go func() {
		finished <- check(httptest.NewRequest("GET", "/readyz", nil).WithContext(requestCtx))
	}()
	select {
	case <-entered:
	case err := <-finished:
		t.Fatalf("probe returned before starting its cache wait: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("probe did not enter the cache wait")
	}
	select {
	case err := <-finished:
		if err != errControllerNotReady {
			t.Errorf("expired probe accepted late cache success: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("probe did not stop within the existing cancellation bound")
	}
	if lifecycle.Err() != nil || requestCtx.Err() != nil {
		t.Error("probe deadline propagated to a parent context")
	}
}
