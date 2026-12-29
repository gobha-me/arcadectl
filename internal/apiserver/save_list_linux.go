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

// SaveListSnapshot transfers an authorized immutable directory to the handler.
type SaveListSnapshot struct {
	Root    *os.Root
	Release func() error
	// These values describe the actual server verified when the root was pinned.
	ServerUID        string
	ServerGeneration int64
}

// SaveListSource resolves and verifies the exact server and immutable storage
// source. It keeps ownership on failure and transfers it on success.
type SaveListSource func(ctx context.Context, namespace, serverName string) (SaveListSnapshot, error)

// RegisterSaveList adds an administrator read route. Register it before serving.
func (server *Server) RegisterSaveList(acquire SaveListSource) error {
	if acquire == nil {
		return errors.New("missing save list snapshot source")
	}
	return server.HandleAuthenticatedRead(http.MethodGet, "/v1/servers/{name}/saves",
		ActionSaveList, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			server.listSaves(writer, request, acquire)
		}))
}

func (server *Server) listSaves(writer http.ResponseWriter, request *http.Request, acquire SaveListSource) {
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}

	ctx := request.Context()
	state := ctx.Value(requestStateKey{}).(*requestState)
	name := request.PathValue("name")
	if request.URL.RawQuery != "" || len(validation.IsDNS1123Subdomain(name)) != 0 {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}

	precondition, ok := parseSaveReadPrecondition(writer, request)
	if !ok {
		return
	}

	snapshot, err := acquire(ctx, server.namespace, name)
	if err != nil {
		state.outcome = "unavailable"
		writeError(writer, http.StatusServiceUnavailable, "unavailable")
		return
	}

	if !precondition.confirm(writer, state, snapshot.ServerUID, snapshot.ServerGeneration, snapshot.Release) {
		return
	}

	saves, err := readSaveListSnapshot(ctx, snapshot)
	if err != nil {
		state.outcome = "unavailable"
		writeError(writer, http.StatusServiceUnavailable, "unavailable")
		return
	}
	items := make([]adminv1.SaveListItem, len(saves))
	for i, save := range saves {
		items[i] = adminv1.SaveListItem{Name: save.Name, Bytes: save.Bytes}
	}
	if precondition.etag != "" {
		writer.Header().Set(adminv1.SaveServerETagHeader, precondition.etag)
	}
	operationJSON(writer, http.StatusOK, adminv1.SaveList{Version: "v1", Items: items})
}

func readSaveListSnapshot(ctx context.Context, snapshot SaveListSnapshot) (_ []saveworker.SaveEntry, err error) {
	if snapshot.Release == nil {
		return nil, errors.New("missing save list snapshot release")
	}
	defer func() { err = errors.Join(err, snapshot.Release()) }()
	return saveworker.ListFrozenSaves(ctx, snapshot.Root)
}
