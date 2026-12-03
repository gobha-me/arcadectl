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

func TestOperationReadsRequireBoundedFailureMessage(t *testing.T) {
	const privateMessage = "fixture-private-failure-message"
	const receiptETag = `"operation:receipt-uid:1"`
	atLimit := privateMessage + strings.Repeat("é", 512-len(privateMessage))
	receipt := operationFor("failure-message-shape")
	receipt.Phase, receipt.ObservedGeneration = "Running", receipt.Generation
	receipt.Failure = &adminv1.Failure{
		Code: "api_unavailable", Retryable: true, Message: privateMessage, SuggestedAction: "fixture-guidance",
	}
	encoded, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	const messageField = `,"message":"` + privateMessage + `"`
	if !strings.Contains(string(encoded), messageField) {
		t.Fatal("fixture is missing the failure message field")
	}
	for _, tc := range []struct {
		name, message string
		valid         bool
	}{
		{"512 characters", `,"message":"` + atLimit + `"`, true},
		{"513 characters", `,"message":"` + atLimit + `é"`, false},
		{"omitted", "", false},
		{"null", `,"message":null`, false},
		{"wrong type", `,"message":42`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := strings.Replace(string(encoded), messageField, tc.message, 1)
			const listPath = "/v1/operations"
			var requests atomic.Int32
			upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.Method == http.MethodGet && r.RequestURI == receipt.PollURL:
					w.Header().Set("ETag", receiptETag)
					_, _ = io.WriteString(w, body)
				case r.Method == http.MethodGet && r.RequestURI == listPath:
					_, _ = io.WriteString(w, `{"version":"v1","items":[`+body+`]}`)
				default:
					t.Error("client sent an unexpected API request")
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(upstream.Close)
			roots := x509.NewCertPool()
			roots.AddCert(upstream.Certificate())
			client := &Client{
				config: ContextConfig{APIOrigin: upstream.URL}, roots: roots, now: time.Now,
				credential: adminauth.ClientCredential{Token: "fixture-bearer", ExpiresAt: time.Now().Add(time.Hour)},
			}
			t.Cleanup(client.Close)
			assertRead := func(t *testing.T, etag, wantETag string, err error) {
				t.Helper()
				if tc.valid {
					if err != nil || etag != wantETag {
						t.Error("valid response did not return successfully with its expected ETag")
					}
					return
				}
				var remote *Error
				if etag != "" || !errors.As(err, &remote) || remote.Code != "invalid_response" {
					t.Error("malformed failure message must return invalid_response and no ETag")
				}
			}
			assertFailure := func(t *testing.T, failure *adminv1.Failure) {
				t.Helper()
				if failure == nil || failure.Code != "api_unavailable" || !failure.Retryable {
					t.Fatal("valid receipt lost its stable failure code or retryability")
				}
				if strings.Contains(failure.Message, privateMessage) {
					t.Error("valid receipt returned the raw failure message")
				}
			}

			var detail adminv1.Operation
			etag, err := client.Read(context.Background(), receipt.PollURL, &detail)
			t.Run("detail", func(t *testing.T) {
				assertRead(t, etag, receiptETag, err)
				if tc.valid {
					assertFailure(t, detail.Failure)
				}
			})
			var list adminv1.OperationList
			etag, err = client.Read(context.Background(), listPath, &list)
			t.Run("list", func(t *testing.T) {
				assertRead(t, etag, "", err)
				if tc.valid {
					if len(list.Items) != 1 {
						t.Fatal("valid response must carry one receipt")
					}
					assertFailure(t, list.Items[0].Failure)
				}
			})
			if requests.Load() != 2 {
				t.Error("each read must make exactly one upstream request")
			}
		})
	}
}
