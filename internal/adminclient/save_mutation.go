// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package adminclient

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"sync"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/receiptid"
)

type uploadBody struct {
	io.ReadCloser
	once sync.Once
	err  error
}

func (body *uploadBody) Close() error {
	body.once.Do(func() { body.err = body.ReadCloser.Close() })
	return body.err
}

// UploadSave streams a single ZIP through the projected credential. Pass -1
// for an archive whose length is not known in advance. This method always closes
// body. Its Close must unblock a pending Read when called concurrently.
func (r *UIReader) UploadSave(ctx context.Context, server, save, etag, key string, body io.ReadCloser, length int64) (string, error) {
	if body == nil {
		return "", problem("invalid_request")
	}
	source := &uploadBody{ReadCloser: body}
	defer source.Close()
	if !validConditional("/v1/servers/{name}/saves", etag) {
		return "", problem("invalid_precondition")
	}
	if length == 0 || length < -1 {
		return "", problem("invalid_request")
	}
	if length > adminv1.MaxSaveUploadBytes {
		return "", problem("save_too_large")
	}
	content := &requestContent{
		reader: http.MaxBytesReader(nil, source, adminv1.MaxSaveUploadBytes+1),
		length: length, mediaType: "application/zip",
	}
	return r.submitSave(ctx, http.MethodPost, server, save, key, content, Conditional{IfMatch: etag})
}

// RemoveSave requests removal of an archive on the server generation in etag.
func (r *UIReader) RemoveSave(ctx context.Context, server, save, etag, key string) (string, error) {
	if !validConditional("/v1/servers/{name}/saves", etag) {
		return "", problem("invalid_precondition")
	}
	return r.submitSave(ctx, http.MethodDelete, server, save, key, nil, Conditional{IfMatch: etag})
}

func (r *UIReader) submitSave(ctx context.Context, method, server, save, key string, content *requestContent, condition Conditional) (string, error) {
	if !labelPattern.MatchString(server) || !adminv1.ValidSaveName(save) || !keyPattern.MatchString(key) {
		return "", problem("invalid_request")
	}
	if err := r.acquire(ctx); err != nil {
		return "", err
	}
	defer r.release()

	c := r.client
	c.mu.Lock()
	identity := c.identity
	c.mu.Unlock()
	expected, err := receiptid.ReceiptName(identity.Namespace, identity.PrincipalID, key)
	if err != nil {
		return "", problem("invalid_request")
	}
	path := "/v1/servers/" + server + "/saves/" + url.PathEscape(save)
	if method == http.MethodPost {
		path += "/upload"
	}
	status, _, data, err := c.requestWithContent(ctx, method, path, content, key, condition, 64*1024, true)
	if err != nil {
		if failure, ok := err.(*Error); ok && failure.Ambiguous {
			failure.OperationID = expected
		}
		return "", r.checkedError(err)
	}
	if status != http.StatusAccepted {
		return "", r.checkedError(responseError(status, data, expected, true))
	}
	// Both save mutations return the same versioned receipt envelope.
	var accepted adminv1.SaveUploadAccepted
	if decodeResponse(data, &accepted) != nil || accepted.Version != adminv1.Version || accepted.OperationID != expected {
		return "", &Error{Code: "ambiguous_submission", OperationID: expected, HTTPStatus: status, Ambiguous: true}
	}
	return expected, nil
}
