// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package adminclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/receiptid"
)

func TestUIReaderSubmitsSaveMutation(t *testing.T) {
	const key = "save-action"
	const archive = "PK\x03\x04fixture"
	const save = "world save.zip"
	const etag = `"server:original:7"`
	receipt, err := receiptid.ReceiptName(uiTestNamespace, "admin", key)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, method, returnedReceipt, code string
		length                              int64
		status                              int
		ambiguous                           bool
	}{
		{name: "known length", method: http.MethodPost, length: int64(len(archive)), status: http.StatusAccepted, returnedReceipt: receipt},
		{name: "streaming", method: http.MethodPost, length: -1, status: http.StatusAccepted, returnedReceipt: receipt},
		{name: "remove", method: http.MethodDelete, status: http.StatusAccepted, returnedReceipt: receipt},
		{name: "oversize", method: http.MethodPost, length: -1, status: http.StatusRequestEntityTooLarge, code: "save_too_large"},
		{name: "running server", method: http.MethodDelete, status: http.StatusConflict, code: "save_requires_stopped_server"},
		{name: "unknown commit", method: http.MethodDelete, status: http.StatusServiceUnavailable, code: "commit_unknown", returnedReceipt: receipt, ambiguous: true},
		{name: "wrong receipt", method: http.MethodDelete, status: http.StatusAccepted, returnedReceipt: "another-receipt", code: "ambiguous_submission", ambiguous: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			credential := uiCredential(t)
			var attempts atomic.Int32
			config, ca := uiFixture(t, http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if request.URL.Path == "/v1/auth/self" {
					_ = json.NewEncoder(w).Encode(uiSelf(credential))
					return
				}
				attempts.Add(1)
				wantPath, wantContentType, wantBody := "/v1/servers/factory/saves/world%20save.zip", "", ""
				if test.method == http.MethodPost {
					wantPath += "/upload"
					wantContentType, wantBody = "application/zip", archive
				}
				if request.Header.Get("If-Match") != etag || request.Method != test.method || request.URL.EscapedPath() != wantPath || request.URL.RawQuery != "" ||
					request.Header.Get("Authorization") != "Bearer "+credential.Token ||
					request.Header.Get("Idempotency-Key") != key || request.Header.Get("Content-Type") != wantContentType ||
					request.ContentLength != test.length {
					t.Error("unexpected upstream save request")
				}
				body, err := io.ReadAll(request.Body)
				if err != nil || string(body) != wantBody {
					t.Error("unexpected upstream save body")
				}
				w.WriteHeader(test.status)
				if test.status == http.StatusAccepted {
					_ = json.NewEncoder(w).Encode(adminv1.SaveUploadAccepted{Version: adminv1.Version, OperationID: test.returnedReceipt})
				} else {
					_ = json.NewEncoder(w).Encode(adminv1.Error{Version: adminv1.Version, Code: test.code, OperationID: test.returnedReceipt})
				}
			}))
			uiProjection(t, config, "first", credential.Token, ca)
			reader := newUIFixtureReader(t, config)
			ctx := context.Background()
			var id string
			var err error
			if test.method == http.MethodPost {
				id, err = reader.UploadSave(ctx, "factory", save, etag, key, io.NopCloser(strings.NewReader(archive)), test.length)
			} else {
				id, err = reader.RemoveSave(ctx, "factory", save, etag, key)
			}
			if test.code == "" {
				if id != receipt || err != nil {
					t.Fatalf("accepted receipt %q, error %v", id, err)
				}
			} else {
				var problem *Error
				if !errors.As(err, &problem) || problem.Code != test.code || problem.Ambiguous != test.ambiguous ||
					(test.ambiguous && problem.OperationID != receipt) {
					t.Fatalf("unexpected mutation error: %#v", err)
				}
			}
			if attempts.Load() != 1 {
				t.Fatalf("save mutation attempts = %d", attempts.Load())
			}
		})
	}
}

func TestUIReaderCancelsBlockedSaveUpload(t *testing.T) {
	credential := uiCredential(t)
	received := make(chan struct{})
	config, ca := uiFixture(t, http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/v1/auth/self" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(uiSelf(credential))
			return
		}
		if _, err := io.ReadFull(request.Body, make([]byte, 4)); err == nil {
			close(received)
		}
		_, _ = io.Copy(io.Discard, request.Body)
	}))
	uiProjection(t, config, "first", credential.Token, ca)
	reader := newUIFixtureReader(t, config)
	body, writer := io.Pipe()
	defer writer.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := reader.UploadSave(ctx, "factory", "world.zip", `"server:original:7"`, "cancel-save", body, -1)
		result <- err
	}()
	go func() { _, _ = io.WriteString(writer, "PK\x03\x04") }()
	select {
	case <-received:
	case <-time.After(3 * time.Second):
		t.Fatal("upload did not begin streaming")
	}

	cancel()
	select {
	case err := <-result:
		var failure *Error
		if !errors.As(err, &failure) || !failure.Ambiguous || failure.OperationID == "" {
			t.Fatalf("cancelled submission did not preserve its receipt: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation did not release a blocked archive reader")
	}
}
