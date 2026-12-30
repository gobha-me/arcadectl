// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/adminauth"
	"github.com/gobha-me/arcadectl/internal/operations"
	"github.com/gobha-me/arcadectl/internal/savehandoff"
	"github.com/gobha-me/arcadectl/internal/saveworker"
	"k8s.io/apimachinery/pkg/util/validation"
)

// SaveHandoffBackend contains the existing save contracts backed by controller
// authority. The controller owns resolution, fencing and cleanup.
type SaveHandoffBackend struct {
	List     SaveListSource
	Download SaveSnapshotSource
	Upload   SaveUploadAdmission
	Remove   SaveRemovalAdmission
}

// NewSaveHandoffServer serves four save actions on the dedicated mTLS listener.
func NewSaveHandoffServer(namespace string, certificate tls.Certificate, trustPEM []byte, backend SaveHandoffBackend, timeout time.Duration) (*http.Server, error) {
	if backend.List == nil || backend.Download == nil || backend.Upload == nil || backend.Remove == nil ||
		timeout <= 0 || timeout > 5*time.Minute {
		return nil, errors.New("invalid save handoff backend or timeout")
	}
	saves := &Server{namespace: namespace}
	reject := func(w http.ResponseWriter, _ *http.Request) { writeError(w, http.StatusNotFound, "not_found") }
	return savehandoff.NewServer(namespace, certificate, trustPEM, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		action, ok := savehandoff.Match(r)
		if !ok {
			reject(w, r)
			return
		}
		if headerPresent(r.Header, "Authorization") || headerPresent(r.Header, "Idempotency-Key") ||
			headerPresent(r.Header, "Content-Encoding") || (action != savehandoff.Upload && hasSaveHandoffBody(r)) {
			writeError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		now := time.Now()
		ctx, cancel := context.WithDeadline(r.Context(), now.Add(timeout))
		defer cancel()
		// An operation deadline must also unblock an HTTP/1.1 body read or write.
		connection := http.NewResponseController(w)
		_ = connection.SetReadDeadline(now.Add(timeout))
		_ = connection.SetWriteDeadline(now.Add(timeout + 10*time.Second))
		defer connection.SetReadDeadline(time.Time{})
		state := &requestState{started: now}
		r = r.WithContext(context.WithValue(ctx, requestStateKey{}, state))
		switch action {
		case savehandoff.List:
			saves.listSaves(w, r, backend.List)
		case savehandoff.Download:
			saves.downloadSave(w, r, backend.Download)
		case savehandoff.Upload, savehandoff.Remove:
			intent, ok := handoffMutationIntent(w, r, namespace, now)
			if !ok {
				return
			}
			if action == savehandoff.Upload {
				serveSaveUpload(w, r, intent, func(upload SaveUploadRequest) error {
					return backend.Upload(ctx, upload)
				})
				return
			}
			serveSaveRemoval(w, r, intent, backend.Remove(ctx, intent))
		}
	}), reject)
}

func hasSaveHandoffBody(r *http.Request) bool {
	return r.ContentLength != 0 || len(r.TransferEncoding) != 0 || (r.Body != nil && r.Body != http.NoBody)
}

func handoffMutationIntent(w http.ResponseWriter, r *http.Request, namespace string, now time.Time) (SaveMutationRequest, bool) {
	digest, digestOK := singleHeader(r.Header, savehandoff.KeyDigestHeader)
	principal, principalOK := singleHeader(r.Header, savehandoff.PrincipalHeader)
	requestID, requestOK := singleHeader(r.Header, savehandoff.RequestIDHeader)
	id, err := operations.NameForKeyDigest(digest)
	if err != nil || !digestOK || !principalOK || !opaqueID.MatchString(principal) ||
		!requestOK || len(requestID) != 32 || !opaqueID.MatchString(requestID) {
		operationError(w, http.StatusBadRequest, "invalid_request", "")
		return SaveMutationRequest{}, false
	}
	intent := SaveMutationRequest{
		Namespace: namespace, ServerName: r.PathValue("name"), SaveName: r.PathValue("save"),
		OperationID: id, KeyDigest: digest, Principal: adminauth.Principal{ID: principal},
		RequestID: requestID, AdmittedAt: now.UTC(),
	}
	ok := bindSaveMutationTarget(w, r, &intent)
	return intent, ok
}

// RegisterSaveHandoff opts an administrator boundary into the four private
// routes. Authorization and intent/outcome audit stay at that boundary.
func (server *Server) RegisterSaveHandoff(client *savehandoff.Client) error {
	if client == nil || client.Namespace() != server.namespace {
		return errors.New("missing or mismatched save handoff client")
	}
	for _, read := range []struct {
		path   string
		action Action
		remote savehandoff.Action
	}{
		{savehandoff.ListPath, ActionSaveList, savehandoff.List},
		{savehandoff.DownloadPath, ActionSaveDownload, savehandoff.Download},
	} {
		err := server.HandleAuthenticatedRead(http.MethodGet, read.path, read.action, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			forwardSaveRead(w, r, client, read.remote)
		}))
		if err != nil {
			return err
		}
	}
	if err := server.RegisterSaveUpload(func(ctx context.Context, request SaveUploadRequest) error {
		return forwardSaveMutation(ctx, client, savehandoff.Upload, request.SaveMutationRequest, request.Body, request.ContentLength)
	}); err != nil {
		return err
	}
	return server.RegisterSaveRemoval(func(ctx context.Context, request SaveMutationRequest) error {
		return forwardSaveMutation(ctx, client, savehandoff.Remove, request, nil, 0)
	})
}

func forwardSaveRead(w http.ResponseWriter, r *http.Request, client *savehandoff.Client, action savehandoff.Action) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	name, save := r.PathValue("name"), r.PathValue("save")
	if len(validation.IsDNS1123Subdomain(name)) != 0 || (action == savehandoff.Download && !saveworker.ValidSaveName(save)) ||
		r.URL.RawQuery != "" || hasSaveHandoffBody(r) {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	precondition, ok := parseSaveReadPrecondition(w, r)
	if !ok {
		return
	}
	state := r.Context().Value(requestStateKey{}).(*requestState)
	resp, err := client.Do(r.Context(), action, savehandoff.Request{Name: name, Save: save, IfMatch: precondition.etag})
	if err != nil {
		state.outcome = "unavailable"
		writeError(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusPreconditionFailed {
		state.outcome = "target_changed"
		writeError(w, http.StatusPreconditionFailed, "precondition_failed")
		return
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get(adminv1.SaveServerETagHeader) != precondition.etag ||
		(action == savehandoff.Download && resp.ContentLength < 0) {
		state.outcome = "unavailable"
		writeError(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	for _, key := range []string{"Content-Type", "Content-Length", "Content-Disposition", adminv1.SaveServerETagHeader} {
		if value := resp.Header.Get(key); value != "" {
			w.Header().Set(key, value)
		}
	}
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, resp.Body); err != nil {
		state.outcome = "unavailable"
	}
}

func forwardSaveMutation(ctx context.Context, client *savehandoff.Client, action savehandoff.Action, intent SaveMutationRequest, body io.Reader, length int64) error {
	resp, err := client.Do(ctx, action, savehandoff.Request{
		Name: intent.ServerName, Save: intent.SaveName, Body: body, ContentLength: length,
		IfMatch:   fmt.Sprintf("\"server:%s:%d\"", intent.ExpectedServer.UID, intent.ExpectedServer.Generation),
		KeyDigest: intent.KeyDigest, Principal: intent.Principal.ID, RequestID: intent.RequestID,
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil || len(data) > 4096 {
		return saveworker.ErrUnconfirmed
	}
	if resp.StatusCode == http.StatusAccepted {
		var accepted adminv1.SaveUploadAccepted
		if json.Unmarshal(data, &accepted) == nil && accepted.Version == "v1" && accepted.OperationID == intent.OperationID {
			return nil
		}
		return saveworker.ErrUnconfirmed
	}
	var failure adminv1.Error
	if json.Unmarshal(data, &failure) != nil || failure.Version != "v1" {
		return saveworker.ErrUnconfirmed
	}
	switch {
	case resp.StatusCode == http.StatusRequestEntityTooLarge && failure.Code == "save_too_large":
		return saveworker.ErrTooLarge
	case resp.StatusCode == http.StatusBadRequest && failure.Code == "invalid_request":
		return saveworker.ErrInput
	case resp.StatusCode == http.StatusPreconditionFailed && failure.Code == "precondition_failed":
		return ErrSaveTargetChanged
	case resp.StatusCode == http.StatusConflict && failure.Code == "save_requires_stopped_server":
		return ErrSaveRequiresStop
	case resp.StatusCode == http.StatusConflict && failure.Code == "idempotency_conflict" && failure.OperationID == intent.OperationID:
		if action == savehandoff.Upload {
			return ErrSaveUploadConflict
		}
		return ErrSaveRemovalConflict
	default:
		return saveworker.ErrUnconfirmed
	}
}
