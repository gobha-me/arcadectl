// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/adminclient"
)

const removeSaveAction = "remove-save"

type saveRemover interface {
	RemoveSave(context.Context, string, string, string, string) (string, error)
}

func (h *uiHandler) saveRemovalForms(session, server, etag string, items []adminv1.SaveListItem) map[string]string {
	forms := make(map[string]string, len(items))
	expires := time.Now().Add(formLifetime).Unix()
	for _, item := range items {
		if adminv1.ValidSaveName(item.Name) {
			forms[item.Name] = h.sealForm(session, formIntent{
				Action: removeSaveAction, Name: server, ETag: etag, Save: item.Name, Key: rand.Text(), Expires: expires,
			})
		}
	}
	return forms
}

func (h *uiHandler) removeSave(w http.ResponseWriter, r *http.Request, token string, intent formIntent, confirmed string) {
	remover, capable := h.client.(saveRemover)
	if !capable {
		http.Error(w, "Save removal is unavailable.", http.StatusNotFound)
		return
	}
	if !serverName.MatchString(intent.Name) || !adminv1.ValidSaveName(intent.Save) || confirmed != intent.Save {
		http.Error(w, "Type the exact save filename to confirm removal.", http.StatusBadRequest)
		return
	}
	id, err := remover.RemoveSave(r.Context(), intent.Name, intent.Save, intent.ETag, intent.Key)
	var failure *adminclient.Error
	switch {
	case err == nil && receiptID.MatchString(id):
		page := v1Page{Title: "Save removal accepted", SaveResult: true, Name: intent.Name, Receipt: id}
		writePage(w, r, http.StatusAccepted, page.render)
	case errors.As(err, &failure) && failure.Ambiguous && receiptID.MatchString(failure.OperationID):
		page := v1Page{
			Title: "Save removal unconfirmed", SaveResult: true, Name: intent.Name, Save: intent.Save,
			Receipt: failure.OperationID, Retry: token,
		}
		writePage(w, r, http.StatusServiceUnavailable, page.render)
	case errors.As(err, &failure) && failure.Code == "save_requires_stopped_server":
		http.Error(w, "Stop this server before removing a save.", http.StatusConflict)
	case errors.As(err, &failure) && failure.HTTPStatus == http.StatusPreconditionFailed:
		http.Error(w, "Server changed. Open the server page again.", http.StatusPreconditionFailed)
	case errors.Is(err, adminclient.ErrUICredentialUpdating):
		http.Error(w, "Administrator credential is updating. Retry this same form.", http.StatusServiceUnavailable)
	default:
		http.Error(w, "Unable to request save removal.", http.StatusBadGateway)
	}
}
