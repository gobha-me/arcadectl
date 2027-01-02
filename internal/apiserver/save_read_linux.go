// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"net/http"

	"github.com/gobha-me/arcadectl/internal/operations"
)

type saveReadPrecondition struct {
	etag   string
	target operations.Precondition
}

func parseSaveReadPrecondition(writer http.ResponseWriter, request *http.Request) (saveReadPrecondition, bool) {
	if !headerPresent(request.Header, "If-Match") {
		return saveReadPrecondition{}, true
	}
	value, single := singleHeader(request.Header, "If-Match")
	target, err := operations.ParsePrecondition(value)
	if !single || err != nil || target.Kind != "server" {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return saveReadPrecondition{}, false
	}
	return saveReadPrecondition{etag: value, target: target}, true
}

// A mismatched snapshot is released here. A matching one still belongs to the caller.
func (precondition saveReadPrecondition) confirm(writer http.ResponseWriter, state *requestState,
	uid string, generation int64, release func() error,
) bool {
	if precondition.etag == "" || (precondition.target.UID == uid && precondition.target.Generation == generation) {
		return true
	}
	if release == nil || release() != nil {
		state.outcome = "unavailable"
		writeError(writer, http.StatusServiceUnavailable, "unavailable")
		return false
	}
	state.outcome = "target_changed"
	writeError(writer, http.StatusPreconditionFailed, "precondition_failed")
	return false
}
