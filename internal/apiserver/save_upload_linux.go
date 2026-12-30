// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"errors"
	"io"
	"net/http"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/saveworker"
)

// SaveUploadRequest identifies one audited admission. Body is valid only during
// the call. Before accepting, the backend must consume Body through EOF and
// confirm the byte count when ContentLength is known.
type SaveUploadRequest struct {
	SaveMutationRequest
	ContentLength int64
	Body          io.Reader
}

// SaveUploadAdmission owns the stopped-server claim, durable receipt, and
// cleanup. Confirm that the claim matches ExpectedServer before changing storage.
// It returns nil only after confirming admission or matching an
// existing receipt to the same intent and content. A conflicting receipt
// returns ErrSaveUploadConflict. Return ErrSaveRequiresStop directly when the
// server fails the stopped check and no storage changes have been attempted.
type SaveUploadAdmission func(context.Context, SaveUploadRequest) error

// ErrSaveUploadConflict identifies reuse of a key for different upload intent.
var ErrSaveUploadConflict = errors.New("save upload idempotency conflict")

// RegisterSaveUpload adds a guarded administrator upload route before serving.
func (server *Server) RegisterSaveUpload(admit SaveUploadAdmission) error {
	if admit == nil {
		return errors.New("missing save upload admission backend")
	}
	return server.HandleMutation(http.MethodPost, "/v1/servers/{name}/saves/{save}/upload",
		ActionSaveUpload, func(writer http.ResponseWriter, request *http.Request, capability AuthorizedMutation) {
			server.uploadSave(writer, request, capability, admit)
		})
}

func (server *Server) uploadSave(
	writer http.ResponseWriter, request *http.Request, capability AuthorizedMutation, admit SaveUploadAdmission,
) {
	if request.Body == nil || request.Body == http.NoBody {
		operationError(writer, http.StatusBadRequest, "invalid_request", "")
		return
	}
	intent, code := server.saveMutationIntent(request, capability)
	if code != "" {
		operationError(writer, http.StatusBadRequest, code, "")
		return
	}
	if !bindSaveMutationTarget(writer, request, &intent) {
		return
	}
	serveSaveUpload(writer, request, intent, func(upload SaveUploadRequest) error {
		return server.ExecuteMutation(capability, func(ctx context.Context) error { return admit(ctx, upload) })
	})
}

func serveSaveUpload(writer http.ResponseWriter, request *http.Request, intent SaveMutationRequest, admit func(SaveUploadRequest) error) {
	if request.Body == nil || request.Body == http.NoBody {
		operationError(writer, http.StatusBadRequest, "invalid_request", "")
		return
	}
	if request.ContentLength > saveworker.MaxUploadBytes {
		operationError(writer, http.StatusRequestEntityTooLarge, "save_too_large", "")
		return
	}

	state := request.Context().Value(requestStateKey{}).(*requestState)
	body := http.MaxBytesReader(writer, request.Body, saveworker.MaxUploadBytes)
	defer body.Close()
	err := admit(SaveUploadRequest{SaveMutationRequest: intent, ContentLength: request.ContentLength, Body: body})

	var oversized *http.MaxBytesError
	switch {
	case err == nil:
		operationJSON(writer, http.StatusAccepted, adminv1.SaveUploadAccepted{Version: "v1", OperationID: intent.OperationID})
	case errors.Is(err, saveworker.ErrCleanup), errors.Is(err, saveworker.ErrUnconfirmed):
		state.outcome = "unavailable"
		operationError(writer, http.StatusServiceUnavailable, "commit_unknown", intent.OperationID)
	case errors.Is(err, saveworker.ErrTooLarge), errors.As(err, &oversized):
		operationError(writer, http.StatusRequestEntityTooLarge, "save_too_large", "")
	case errors.Is(err, saveworker.ErrInput), errors.Is(err, io.ErrUnexpectedEOF):
		operationError(writer, http.StatusBadRequest, "invalid_request", "")
	case err == ErrSaveTargetChanged:
		state.outcome = "target_changed"
		operationError(writer, http.StatusPreconditionFailed, "precondition_failed", "")
	case err == ErrSaveRequiresStop:
		operationError(writer, http.StatusConflict, "save_requires_stopped_server", "")
	case errors.Is(err, ErrSaveUploadConflict):
		operationError(writer, http.StatusConflict, "idempotency_conflict", intent.OperationID)
	case errors.Is(err, ErrForbidden):
		state.outcome = "unavailable"
		operationError(writer, http.StatusServiceUnavailable, "api_unavailable", "")
	default:
		state.outcome = "unavailable"
		operationError(writer, http.StatusServiceUnavailable, "commit_unknown", intent.OperationID)
	}
}
