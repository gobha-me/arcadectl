// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/iotest"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/adminclient"
)

type saveUploadFixture struct {
	saveListFixture
	upload func(server, name, etag, key string, body io.ReadCloser, length int64) (string, error)
}

func (f saveUploadFixture) UploadSave(_ context.Context, server, name, etag, key string, body io.ReadCloser, length int64) (string, error) {
	return f.upload(server, name, etag, key, body, length)
}

func TestSaveUploadStreamsWholeConfirmedForm(t *testing.T) {
	const etag = `"server:original:14"`
	const archive = "PK\x03\x04synthetic ZIP payload"
	unconfirmed := &adminclient.Error{Code: "ambiguous_submission", OperationID: uiTestReceipt, Ambiguous: true}
	conflict := fmt.Errorf("upload API: %w", &adminclient.Error{
		HTTPStatus: http.StatusConflict, Code: "idempotency_conflict", OperationID: uiTestReceipt,
	})
	for _, test := range []struct {
		name, filename             string
		extraPart, invalidToken    bool
		oversizedArchive           bool
		oversized, untrustedOrigin bool
		framingErr, uploadErr      error
		status, calls              int
		receipt, title             string
	}{
		{name: "valid", filename: "world save.zip", status: http.StatusAccepted, calls: 1, receipt: uiTestReceipt, title: "Save upload accepted"},
		{name: "path in filename", filename: "elsewhere/world.zip", status: http.StatusBadRequest},
		{name: "non-ZIP name", filename: "world.tar", status: http.StatusBadRequest},
		{name: "missing session binding", filename: "world.zip", invalidToken: true, status: http.StatusForbidden},
		{name: "large request", filename: "world.zip", oversized: true, status: http.StatusRequestEntityTooLarge},
		{name: "streamed archive exceeds cap", filename: "world.zip", oversizedArchive: true, status: http.StatusRequestEntityTooLarge, calls: 1, receipt: uiTestReceipt},
		{name: "unexpected field after file", filename: "world.zip", extraPart: true, status: http.StatusBadRequest, calls: 1, receipt: uiTestReceipt},
		{name: "truncated final delimiter", filename: "world.zip", framingErr: io.EOF,
			status: http.StatusBadRequest, calls: 1, receipt: uiTestReceipt, title: "Invalid save upload"},
		{name: "timeout reading final delimiter", filename: "world.zip", framingErr: os.ErrDeadlineExceeded,
			status: http.StatusServiceUnavailable, calls: 1, receipt: uiTestReceipt, title: "Save upload unconfirmed"},
		{name: "idempotency conflict", filename: "world.zip", uploadErr: conflict,
			status: http.StatusConflict, calls: 1, receipt: uiTestReceipt, title: "Save upload conflict"},
		{name: "idempotency conflict with final delimiter timeout", filename: "world.zip", framingErr: os.ErrDeadlineExceeded, uploadErr: conflict,
			status: http.StatusConflict, calls: 1, receipt: uiTestReceipt, title: "Save upload conflict"},
		{name: "idempotency conflict with malformed framing", filename: "world.zip", extraPart: true, uploadErr: conflict,
			status: http.StatusConflict, calls: 1, receipt: uiTestReceipt, title: "Save upload conflict"},
		{name: "idempotency conflict without valid receipt", filename: "world.zip", uploadErr: &adminclient.Error{
			HTTPStatus: http.StatusConflict, Code: "idempotency_conflict", OperationID: "invalid-operation-id",
		}, status: http.StatusConflict, calls: 1},
		{name: "wrong origin", filename: "world.zip", untrustedOrigin: true, status: http.StatusForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			fixture := saveUploadFixture{
				saveListFixture: saveListFixture{
					readFunc: func(_ context.Context, _ string, out any) (string, error) {
						*out.(*adminv1.Server) = adminv1.Server{Name: "factory", Game: "factorio",
							Phase: "Stopped", DesiredState: "Stopped", Generation: 14, ObservedGeneration: 14}
						return etag, nil
					},
					saves: func(context.Context, string, string) (adminv1.SaveList, error) {
						return adminv1.SaveList{Version: "v1"}, nil
					},
				},
				upload: func(server, name, tag, key string, body io.ReadCloser, length int64) (string, error) {
					calls++
					defer body.Close()
					if server != "factory" || name != test.filename || tag != etag || key == "" || length != -1 {
						t.Fatal("upload lost its exact form binding")
					}
					if test.extraPart || test.oversizedArchive || test.framingErr != nil {
						if _, err := io.Copy(io.Discard, body); err == nil || test.framingErr != nil && !errors.Is(err, test.framingErr) {
							t.Fatalf("unexpected error from interrupted or invalid multipart stream: %v", err)
						}
						if test.uploadErr != nil {
							return "", test.uploadErr
						}
						return "", unconfirmed
					}
					streamed, err := io.ReadAll(body)
					if err != nil || string(streamed) != archive {
						t.Fatalf("upload stream: %q, %v", streamed, err)
					}
					if test.uploadErr != nil {
						return "", test.uploadErr
					}
					return uiTestReceipt, nil
				},
			}
			handler := testHandler(t, fixture, uiTestHost)
			token, cookie := loadForm(t, handler, "/servers/factory", uploadSaveAction, nil)
			var payload bytes.Buffer
			form := multipart.NewWriter(&payload)
			if err := form.WriteField("form", token); err != nil {
				t.Fatal(err)
			}
			part, err := form.CreateFormFile("archive", test.filename)
			if err != nil {
				t.Fatal(err)
			}
			prefixLength := payload.Len()
			if !test.oversizedArchive {
				if _, err := io.WriteString(part, archive); err != nil {
					t.Fatal(err)
				}
			}
			if test.extraPart {
				if err := form.WriteField("trailing", "invalid"); err != nil {
					t.Fatal(err)
				}
			}
			if err := form.Close(); err != nil {
				t.Fatal(err)
			}
			var body io.Reader = &payload
			if test.oversizedArchive {
				data := payload.Bytes()
				body = io.MultiReader(bytes.NewReader(data[:prefixLength]), strings.NewReader(archive),
					io.LimitReader(uploadZeros{}, adminv1.MaxSaveUploadBytes), bytes.NewReader(data[prefixLength:]))
			}
			if test.framingErr != nil {
				// Withhold the last LF so NextRawPart encounters the injected error
				// while finishing the closing delimiter, after reading the archive.
				body = io.MultiReader(bytes.NewReader(payload.Bytes()[:payload.Len()-1]), iotest.ErrReader(test.framingErr))
			}
			request := httptest.NewRequest(http.MethodPost, "/actions/upload-save", body)
			request.Host = uiTestHost
			if !test.invalidToken {
				request.AddCookie(cookie)
			}
			request.Header.Set("Origin", "http://"+uiTestHost)
			if test.untrustedOrigin {
				request.Header.Set("Origin", "http://other.example")
			}
			request.Header.Set("Content-Type", form.FormDataContentType())
			if test.oversized {
				request.ContentLength = adminv1.MaxSaveUploadBytes + multipartFramingLimit + 1
			}
			response := &saveUploadRecorder{ResponseRecorder: httptest.NewRecorder()}
			handler.ServeHTTP(response, request)
			responseBody := response.Body.String()
			if response.Code != test.status || calls != test.calls || response.headersWritten != 1 ||
				(test.receipt != "" && !strings.Contains(responseBody, "Operation <code>"+test.receipt+"</code>")) ||
				(test.title != "" && !strings.Contains(responseBody, "<h1>"+test.title+"</h1>")) ||
				strings.Contains(responseBody, "invalid-operation-id") {
				t.Fatalf("status %d, upload calls %d, response writes %d: %s", response.Code, calls, response.headersWritten, responseBody)
			}
			if test.status == http.StatusServiceUnavailable && (response.Header().Get("Retry-After") != "" || strings.Contains(responseBody, "<form")) {
				t.Fatal("unconfirmed upload offered a retry")
			}
		})
	}
}

type saveUploadRecorder struct {
	*httptest.ResponseRecorder
	headersWritten int
}

func (r *saveUploadRecorder) WriteHeader(status int) {
	r.headersWritten++
	r.ResponseRecorder.WriteHeader(status)
}

type uploadZeros struct{}

func (uploadZeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}
