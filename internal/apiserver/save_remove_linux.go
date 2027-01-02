// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"errors"
	"net/http"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/adminauth"
	"github.com/gobha-me/arcadectl/internal/operations"
	"github.com/gobha-me/arcadectl/internal/saveworker"
	"k8s.io/apimachinery/pkg/util/validation"
)

// SaveMutationRequest identifies one audited save operation.
type SaveMutationRequest struct {
	Namespace      string
	ServerName     string
	SaveName       string
	OperationID    string
	KeyDigest      string
	Principal      adminauth.Principal
	RequestID      string
	AdmittedAt     time.Time
	ExpectedServer operations.Precondition
}

func (server *Server) saveMutationIntent(request *http.Request, capability AuthorizedMutation) (SaveMutationRequest, string) {
	name, save := request.PathValue("name"), request.PathValue("save")
	if request.URL.RawQuery != "" || len(validation.IsDNS1123Subdomain(name)) != 0 || !saveworker.ValidSaveName(save) {
		return SaveMutationRequest{}, "invalid_request"
	}
	principal := capability.Principal()
	key, ok := singleHeader(request.Header, "Idempotency-Key")
	digest, err := operations.KeyDigest(server.namespace, principal.ID, key)
	if !ok || err != nil {
		return SaveMutationRequest{}, "invalid_idempotency_key"
	}
	id, err := operations.NameForKeyDigest(digest)
	if err != nil {
		return SaveMutationRequest{}, "invalid_idempotency_key"
	}
	state := request.Context().Value(requestStateKey{}).(*requestState)
	return SaveMutationRequest{
		Namespace: server.namespace, ServerName: name, SaveName: save,
		OperationID: id, KeyDigest: digest, Principal: principal, RequestID: capability.RequestID(),
		AdmittedAt: state.started.UTC(),
	}, ""
}

// SaveRemovalAdmission resolves the exact archive under the stopped-server
// claim and durably admits its removal. Before changing storage, confirm the
// claim's UID and generation match ExpectedServer. A retry must match the
// original receipt intent and exact target. An absent name alone is inconclusive.
// Return the matching refusal sentinel directly only before changing storage.
type SaveRemovalAdmission func(context.Context, SaveMutationRequest) error

// ErrSaveRequiresStop means no upload or removal was admitted because the
// backend could not establish a stopped server. Return it directly only for
// a definite refusal before staging or changing storage.
var ErrSaveRequiresStop = errors.New("save mutation requires a stopped server")

var (
	ErrSaveRemovalConflict = errors.New("save removal idempotency conflict")
	ErrSaveTargetChanged   = errors.New("save server identity changed")
	// ErrSaveRemovalRequiresStop is the stopped-state sentinel for older admission callers.
	ErrSaveRemovalRequiresStop = ErrSaveRequiresStop
)

// RegisterSaveRemoval adds a guarded administrator route before serving.
func (server *Server) RegisterSaveRemoval(admit SaveRemovalAdmission) error {
	if admit == nil {
		return errors.New("missing save removal admission backend")
	}
	return server.HandleMutation(http.MethodDelete, "/v1/servers/{name}/saves/{save}", ActionSaveRemove,
		func(writer http.ResponseWriter, request *http.Request, capability AuthorizedMutation) {
			server.removeSave(writer, request, capability, admit)
		})
}

func (server *Server) removeSave(
	writer http.ResponseWriter, request *http.Request, capability AuthorizedMutation, admit SaveRemovalAdmission,
) {
	if request.ContentLength != 0 || len(request.TransferEncoding) != 0 ||
		(request.Body != nil && request.Body != http.NoBody) {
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

	serveSaveRemoval(writer, request, intent, server.ExecuteMutation(capability, func(ctx context.Context) error {
		return admit(ctx, intent)
	}))
}

func serveSaveRemoval(writer http.ResponseWriter, request *http.Request, intent SaveMutationRequest, err error) {
	state := request.Context().Value(requestStateKey{}).(*requestState)
	switch err {
	case nil:
		operationJSON(writer, http.StatusAccepted, adminv1.SaveRemovalAccepted{Version: "v1", OperationID: intent.OperationID})
	case ErrSaveRequiresStop:
		operationError(writer, http.StatusConflict, "save_requires_stopped_server", "")
	case ErrSaveTargetChanged:
		state.outcome = "target_changed"
		operationError(writer, http.StatusPreconditionFailed, "precondition_failed", "")
	case ErrSaveRemovalConflict:
		operationError(writer, http.StatusConflict, "idempotency_conflict", intent.OperationID)
	case ErrForbidden:
		state.outcome = "unavailable"
		operationError(writer, http.StatusServiceUnavailable, "api_unavailable", "")
	default:
		state.outcome = "unavailable"
		operationError(writer, http.StatusServiceUnavailable, "commit_unknown", intent.OperationID)
	}
}

func bindSaveMutationTarget(writer http.ResponseWriter, request *http.Request, intent *SaveMutationRequest) bool {
	if !headerPresent(request.Header, "If-Match") {
		operationError(writer, http.StatusPreconditionRequired, "precondition_required", "")
		return false
	}
	value, single := singleHeader(request.Header, "If-Match")
	target, err := operations.ParsePrecondition(value)
	if !single || err != nil || target.Kind != "server" || headerPresent(request.Header, "If-None-Match") {
		operationError(writer, http.StatusBadRequest, "invalid_precondition", "")
		return false
	}
	intent.ExpectedServer = target
	return true
}
