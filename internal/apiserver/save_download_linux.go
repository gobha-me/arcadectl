// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"errors"
	"net/http"
	"os"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/saveworker"
	"k8s.io/apimachinery/pkg/util/validation"
)

// SaveDownloadSnapshot transfers an authorized immutable source to the handler.
type SaveDownloadSnapshot struct {
	Root      *os.Root
	Selection saveworker.FrozenSaveSelection
	Release   func() error
	// These values describe the actual server verified when the root was pinned.
	ServerUID        string
	ServerGeneration int64
}

// SaveSnapshotSource resolves and verifies the exact current server, immutable
// storage source, archive provenance, and managed receipt. A successful result
// transfers release ownership. On failure, the source owns its own cleanup.
type SaveSnapshotSource func(ctx context.Context, namespace, serverName, saveName string) (SaveDownloadSnapshot, error)

// RegisterSaveDownload adds a guarded read route when a verified snapshot source
// is provided. Register it before accepting requests.
func (server *Server) RegisterSaveDownload(acquire SaveSnapshotSource) error {
	if acquire == nil {
		return errors.New("missing save snapshot source")
	}
	return server.HandleAuthenticatedRead(http.MethodGet, "/v1/servers/{name}/saves/{save}/download",
		ActionSaveDownload, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			server.downloadSave(writer, request, acquire)
		}))
}

func (server *Server) downloadSave(writer http.ResponseWriter, request *http.Request, acquire SaveSnapshotSource) {
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	ctx := request.Context()
	state := ctx.Value(requestStateKey{}).(*requestState)
	name, save := request.PathValue("name"), request.PathValue("save")
	if request.URL.RawQuery != "" || len(validation.IsDNS1123Subdomain(name)) != 0 || !saveworker.ValidSaveName(save) {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}

	precondition, ok := parseSaveReadPrecondition(writer, request)
	if !ok {
		return
	}

	snapshot, err := acquire(ctx, server.namespace, name, save)
	if err != nil {
		state.outcome = "unavailable"
		writeError(writer, http.StatusServiceUnavailable, "unavailable")
		return
	}
	if !precondition.confirm(writer, state, snapshot.ServerUID, snapshot.ServerGeneration, snapshot.Release) {
		return
	}

	if snapshot.Selection.Name != save {
		if snapshot.Release != nil {
			_ = snapshot.Release()
		}
		state.outcome = "unavailable"
		writeError(writer, http.StatusServiceUnavailable, "unavailable")
		return
	}
	if precondition.etag != "" {
		writer.Header().Set(adminv1.SaveServerETagHeader, precondition.etag)
	}
	result, err := saveworker.WriteFrozenSaveDownload(ctx, writer, snapshot.Root, snapshot.Selection, snapshot.Release)
	if err != nil {
		state.outcome = "unavailable"
		if !result.HeadersCommitted {
			writer.Header().Del(adminv1.SaveServerETagHeader)
			writeError(writer, http.StatusServiceUnavailable, "unavailable")
		}
	}
}
