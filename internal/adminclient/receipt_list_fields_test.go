// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package adminclient

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/adminauth"
)

func TestOperationListPreservesExplicitZeroAndFalsePerReceipt(t *testing.T) {
	queued := operationFor("list-queued")
	failed := operationFor("list-failed")
	failed.UID = "failed-receipt-uid"
	failed.Phase = "Failed"
	failed.ObservedGeneration = failed.Generation
	failed.CompletedAt = "2026-11-23T12:01:00Z"
	failed.Failure = &adminv1.Failure{
		Code: "verification_failed", Retryable: false,
		Message: "fixture diagnostic", SuggestedAction: "fixture guidance",
	}
	waiting := operationFor("list-waiting")
	waiting.UID = "waiting-receipt-uid"
	waiting.Phase = "Running"
	waiting.ObservedGeneration = waiting.Generation
	waiting.Failure = &adminv1.Failure{
		Code: "api_unavailable", Retryable: true,
		Message: "fixture diagnostic", SuggestedAction: "fixture guidance",
	}

	encode := func(value any) string {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	list := func(items ...string) string {
		return `{"version":"v1","items":[` + strings.Join(items, ",") + `]}`
	}
	queuedJSON, failedJSON, waitingJSON := encode(queued), encode(failed), encode(waiting)
	const observed = `"observedGeneration":0,`
	const retryable = `"retryable":false,`
	if !strings.Contains(queuedJSON, observed) || !strings.Contains(failedJSON, retryable) {
		t.Fatal("fixture must contain explicit zero observation and false retryability")
	}
	withoutObservation := strings.Replace(queuedJSON, observed, "", 1)
	withoutRetryability := strings.Replace(failedJSON, retryable, "", 1)

	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"all explicit", list(waitingJSON, queuedJSON, failedJSON), true},
		{"omitted zero in middle receipt", list(waitingJSON, withoutObservation, failedJSON), false},
		{"omitted false in last receipt", list(waitingJSON, queuedJSON, withoutRetryability), false},
		{"omitted false in first receipt", list(withoutRetryability, queuedJSON, waitingJSON), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads atomic.Int32
			upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reads.Add(1)
				if r.Method != http.MethodGet || r.RequestURI != "/v1/operations" {
					t.Error("unexpected request for operation list")
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tc.body)
			}))
			t.Cleanup(upstream.Close)
			roots := x509.NewCertPool()
			roots.AddCert(upstream.Certificate())
			client := &Client{
				config: ContextConfig{APIOrigin: upstream.URL}, roots: roots, now: time.Now,
				credential: adminauth.ClientCredential{Token: "fixture-bearer", ExpiresAt: time.Now().Add(time.Hour)},
			}
			t.Cleanup(client.Close)

			var result adminv1.OperationList
			etag, err := client.Read(context.Background(), "/v1/operations", &result)
			if reads.Load() != 1 {
				t.Errorf("upstream list requests = %d, want 1", reads.Load())
			}
			if etag != "" {
				t.Error("operation list returned an unexpected receipt ETag")
			}
			if !tc.valid {
				var remote *Error
				if !errors.As(err, &remote) || remote.Code != "invalid_response" {
					t.Error("list with a missing required receipt field must return invalid_response")
				}
				return
			}
			if err != nil || result.Version != "v1" || len(result.Items) != 3 {
				t.Fatal("list with explicit zero and false values must be accepted")
			}
			for i, want := range []adminv1.Operation{waiting, queued, failed} {
				got := result.Items[i]
				if got.OperationID != want.OperationID || got.Phase != want.Phase ||
					got.Generation != want.Generation || got.ObservedGeneration != want.ObservedGeneration {
					t.Errorf("row %d lost its operation identity, phase, or generation evidence", i)
				}
				if want.Failure == nil {
					if got.Failure != nil {
						t.Errorf("row %d acquired another receipt's failure", i)
					}
				} else if got.Failure == nil || got.Failure.Code != want.Failure.Code ||
					got.Failure.Retryable != want.Failure.Retryable {
					t.Errorf("row %d lost its failure code or explicit retryability", i)
				}
			}
		})
	}
}
