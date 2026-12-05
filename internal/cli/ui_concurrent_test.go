// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestUICommandConcurrentBrowserReadsHaveIndependentLifetimes(t *testing.T) {
	fixture := newUIFixture(t)
	listenerURL := fixture.start(t, false, "--timeout", "1m")
	before := len(fixture.snapshot())

	firstStarted := make(chan context.Context, 1)
	secondStarted := make(chan context.Context, 1)
	releaseSecond := make(chan struct{})
	releaseFixture := make(chan struct{})
	defer close(releaseFixture)
	var reads atomic.Int32
	fixture.mu.Lock()
	fixture.serverListResponse = func(w http.ResponseWriter, r *http.Request) {
		switch reads.Add(1) {
		case 1:
			firstStarted <- r.Context()
			select {
			case <-r.Context().Done():
			case <-releaseFixture:
			}
			return
		case 2:
			secondStarted <- r.Context()
			select {
			case <-releaseSecond:
			case <-r.Context().Done():
				return
			case <-releaseFixture:
				return
			}
		}
		fixture.server.Config.Handler.ServeHTTP(w, r)
	}
	fixture.mu.Unlock()

	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	type result struct {
		status  int
		headers http.Header
		body    string
		err     error
	}
	startRead := func(ctx context.Context) <-chan result {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, listenerURL, nil)
		if err != nil {
			t.Fatal("UI did not announce a valid URL")
		}
		done := make(chan result, 1)
		go func() {
			response, err := client.Do(request)
			if err != nil {
				done <- result{err: err}
				return
			}
			defer func() { _ = response.Body.Close() }()
			body, err := io.ReadAll(response.Body)
			done <- result{response.StatusCode, response.Header, string(body), err}
		}()
		return done
	}
	waitStarted := func(started <-chan context.Context) context.Context {
		t.Helper()
		select {
		case ctx := <-started:
			return ctx
		case <-time.After(5 * time.Second):
			t.Fatal("browser GET did not reach the TLS fixture")
			return nil
		}
	}
	waitResult := func(done <-chan result) result {
		t.Helper()
		select {
		case response := <-done:
			return response
		case <-time.After(5 * time.Second):
			t.Fatal("browser GET did not finish")
			return result{}
		}
	}

	firstBrowser, cancelFirst := context.WithCancel(t.Context())
	defer cancelFirst()
	firstDone := startRead(firstBrowser)
	firstUpstream := waitStarted(firstStarted)
	secondBrowser, cancelSecond := context.WithCancel(t.Context())
	defer cancelSecond()
	secondDone := startRead(secondBrowser)
	secondUpstream := waitStarted(secondStarted)

	// Both reads are in progress before one browser closes its page.
	if firstUpstream.Err() != nil || secondUpstream.Err() != nil {
		t.Fatal("an upstream read ended before either browser canceled")
	}
	cancelFirst()
	if got := waitResult(firstDone); !errors.Is(got.err, context.Canceled) {
		t.Fatal("first browser did not finish with cancellation")
	}
	select {
	case <-firstUpstream.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("canceling one browser did not cancel its upstream read")
	}
	if secondUpstream.Err() != nil {
		t.Fatal("canceling one browser also canceled the other upstream read")
	}

	close(releaseSecond)
	got := waitResult(secondDone)
	if got.err != nil || got.status != http.StatusOK || !strings.Contains(got.body, "factory") {
		t.Fatalf("second browser returned %d, want 200 with the fixture server", got.status)
	}
	assertUIHeaders(t, got.headers)
	fixture.assertSafe(t, got.body+fmt.Sprint(got.headers))

	// Opening another page on the same listener must still work.
	status, headers, body := uiRequest(t, http.MethodGet, listenerURL, "")
	if status != http.StatusOK || !strings.Contains(body, "factory") {
		t.Fatalf("subsequent browser returned %d, want 200 with the fixture server", status)
	}
	assertUIHeaders(t, headers)
	fixture.assertSafe(t, body+fmt.Sprint(headers))
	if want := []string{"GET /v1/servers", "GET /v1/servers", "GET /v1/servers"}; !slices.Equal(fixture.snapshot()[before:], want) {
		t.Error("each browser GET should make exactly one GET /v1/servers request")
	}
	if fixture.mutationCount() != 0 {
		t.Error("concurrent status requests mutated the API")
	}
}
