// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"context"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"sync/atomic"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/adminclient"
)

const uploadSaveAction = "upload-save"
const multipartFramingLimit = 8 * 1024

var errInvalidArchiveForm = errors.New("invalid archive form")

type saveUploader interface {
	UploadSave(context.Context, string, string, string, string, io.ReadCloser, int64) (string, error)
}

// archiveFormBody reports a successful EOF only after validating the entire
// form. This prevents a trailing part from being accepted after the ZIP.
type archiveFormBody struct {
	part      io.Reader
	parts     *multipart.Reader
	request   io.ReadCloser
	response  *http.ResponseController
	complete  atomic.Bool
	rejection atomic.Int32
}

func (body *archiveFormBody) Read(p []byte) (int, error) {
	if body.complete.Load() {
		return 0, io.EOF
	}
	n, err := body.part.Read(p)
	if err != io.EOF {
		return n, body.recordInputError(err)
	}
	if _, err := body.parts.NextRawPart(); err != io.EOF {
		var timeout interface{ Timeout() bool }
		if errors.Is(err, context.Canceled) || errors.As(err, &timeout) && timeout.Timeout() {
			return n, err
		}
		return n, body.recordInputError(errors.Join(errInvalidArchiveForm, err))
	}
	if _, err := io.Copy(io.Discard, body.request); err != nil {
		return n, body.recordInputError(err)
	}
	body.complete.Store(true)
	return n, io.EOF
}

func (body *archiveFormBody) recordInputError(err error) error {
	var limit *http.MaxBytesError
	switch {
	case errors.As(err, &limit):
		body.rejection.Store(http.StatusRequestEntityTooLarge)
	case errors.Is(err, errInvalidArchiveForm), errors.Is(err, io.ErrUnexpectedEOF):
		body.rejection.Store(http.StatusBadRequest)
	}
	return err
}

func (body *archiveFormBody) Close() error {
	if !body.complete.Load() {
		// The upstream transport may cancel while the browser is still
		// sending. Interrupt the downstream read before closing the body.
		_ = body.response.SetReadDeadline(time.Now())
	}
	return body.request.Close()
}

func (h *uiHandler) uploadSave(w http.ResponseWriter, r *http.Request) {
	if !h.requireFormOrigin(w, r) {
		return
	}
	if r.URL.IsAbs() || r.URL.ForceQuery || r.URL.RawQuery != "" {
		http.Error(w, "Invalid form URL.", http.StatusBadRequest)
		return
	}
	uploader, ok := h.client.(saveUploader)
	if !ok {
		http.Error(w, "Save upload is unavailable.", http.StatusNotFound)
		return
	}
	types := r.Header.Values("Content-Type")
	if len(types) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
		http.Error(w, "Expected a file upload form.", http.StatusUnsupportedMediaType)
		return
	}
	media, params, err := mime.ParseMediaType(types[0])
	if err != nil || media != "multipart/form-data" || params["boundary"] == "" {
		http.Error(w, "Expected a file upload form.", http.StatusUnsupportedMediaType)
		return
	}
	limit := adminv1.MaxSaveUploadBytes + multipartFramingLimit
	if r.ContentLength > limit {
		http.Error(w, "Choose a ZIP save no larger than 250 MiB.", http.StatusRequestEntityTooLarge)
		return
	}
	// The upstream transport reads this body on its write goroutine.
	// Keep downstream response state private to the browser handler.
	r.Body = http.MaxBytesReader(nil, r.Body, limit)
	form, err := r.MultipartReader()
	if err != nil {
		http.Error(w, "Invalid file upload form.", http.StatusBadRequest)
		return
	}
	tokenPart, err := form.NextRawPart()
	if err != nil || tokenPart.FormName() != "form" || tokenPart.FileName() != "" {
		http.Error(w, "Invalid file upload form.", http.StatusBadRequest)
		return
	}
	token, err := io.ReadAll(io.LimitReader(tokenPart, 2049))
	if err != nil || len(token) > 2048 {
		http.Error(w, "Invalid file upload form.", http.StatusBadRequest)
		return
	}
	intent, ok := h.openForm(formSession(r), string(token), uploadSaveAction)
	if !ok || !serverName.MatchString(intent.Name) {
		http.Error(w, "Invalid or expired form. Open the server page again.", http.StatusForbidden)
		return
	}
	part, err := form.NextRawPart()
	if err != nil {
		http.Error(w, "Choose one ZIP save.", http.StatusBadRequest)
		return
	}
	// Parse the supplied name directly. Part.FileName strips directory
	// components, which would prevent the ZIP basename policy from rejecting them.
	disposition, fields, err := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
	name := fields["filename"]
	if err != nil || disposition != "form-data" || fields["name"] != "archive" ||
		!adminv1.ValidSaveName(name) || part.Header.Get("Content-Transfer-Encoding") != "" {
		http.Error(w, "Choose a ZIP save with a valid filename.", http.StatusBadRequest)
		return
	}
	body := &archiveFormBody{
		part:  http.MaxBytesReader(nil, part, adminv1.MaxSaveUploadBytes),
		parts: form, request: r.Body, response: http.NewResponseController(w),
	}
	id, err := uploader.UploadSave(r.Context(), intent.Name, name, intent.ETag, intent.Key, body, -1)
	var failure *adminclient.Error
	errors.As(err, &failure)
	if failure != nil && !failure.Ambiguous && failure.HTTPStatus == http.StatusConflict && failure.Code == "idempotency_conflict" {
		const message = "This upload conflicts with a previous request."
		if receiptID.MatchString(failure.OperationID) {
			page := v1Page{
				Title: "Save upload conflict", SaveResult: true, Name: intent.Name,
				Receipt: failure.OperationID, SaveNotice: message,
			}
			writePage(w, r, http.StatusConflict, page.render)
		} else {
			http.Error(w, message, http.StatusConflict)
		}
		return
	}
	if rejected := int(body.rejection.Load()); rejected != 0 {
		message := "Choose a form with one valid ZIP save."
		if rejected == http.StatusRequestEntityTooLarge {
			message = "Choose a ZIP save no larger than 250 MiB."
		}
		if failure != nil && failure.Ambiguous {
			id = failure.OperationID
		}
		if receiptID.MatchString(id) {
			page := v1Page{
				Title: "Invalid save upload", SaveResult: true, Name: intent.Name, Receipt: id,
				SaveNotice: message + " Record the operation ID before trying again.",
			}
			writePage(w, r, rejected, page.render)
		} else {
			http.Error(w, message, rejected)
		}
		return
	}
	switch {
	case err == nil && receiptID.MatchString(id):
		page := v1Page{Title: "Save upload accepted", SaveResult: true, Name: intent.Name, Receipt: id}
		writePage(w, r, http.StatusAccepted, page.render)
	case failure != nil && failure.Ambiguous && receiptID.MatchString(failure.OperationID):
		page := v1Page{
			Title: "Save upload unconfirmed", SaveResult: true, Name: intent.Name, Receipt: failure.OperationID,
			SaveNotice: "Record the operation ID and check the save list before uploading again.",
		}
		writePage(w, r, http.StatusServiceUnavailable, page.render)
	case failure != nil && failure.HTTPStatus == http.StatusRequestEntityTooLarge:
		http.Error(w, "Choose a ZIP save no larger than 250 MiB.", http.StatusRequestEntityTooLarge)
	case failure != nil && failure.Code == "save_requires_stopped_server":
		http.Error(w, "Stop this server before uploading a save.", http.StatusConflict)
	case failure != nil && failure.HTTPStatus == http.StatusPreconditionFailed:
		http.Error(w, "Server changed. Open the server page again.", http.StatusPreconditionFailed)
	case failure != nil && failure.HTTPStatus == http.StatusBadRequest:
		http.Error(w, "Choose a valid ZIP save.", http.StatusBadRequest)
	case errors.Is(err, adminclient.ErrUICredentialUpdating):
		http.Error(w, "Administrator credential is updating. Retry this same form.", http.StatusServiceUnavailable)
	default:
		http.Error(w, "Unable to request save upload.", http.StatusBadGateway)
	}
}
