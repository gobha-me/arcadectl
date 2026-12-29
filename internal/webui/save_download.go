// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/adminclient"
)

const downloadSaveAction = "download-save"

type saveDownloader interface {
	StreamSaveDownload(context.Context, string, string, string, func(int64) io.Writer) error
}

func (h *uiHandler) saveDownloadLinks(session, server, etag string, items []adminv1.SaveListItem) map[string]string {
	links := make(map[string]string, len(items))
	expires := time.Now().Add(formLifetime).Unix()
	for _, item := range items {
		if adminv1.ValidSaveName(item.Name) {
			links[item.Name] = "/downloads/" + h.sealForm(session, formIntent{
				Action: downloadSaveAction, Name: server, ETag: etag, Save: item.Name, Expires: expires,
			})
		}
	}
	return links
}

func (h *uiHandler) downloadSave(w http.ResponseWriter, r *http.Request, token string) {
	downloader, capable := h.client.(saveDownloader)
	intent, valid := h.openForm(formSession(r), token, downloadSaveAction)
	if !capable || !valid || !serverName.MatchString(intent.Name) ||
		!adminv1.ValidSaveName(intent.Save) || r.URL.ForceQuery || r.URL.RawQuery != "" {
		http.Error(w, "Download link not found.", http.StatusNotFound)
		return
	}
	started := false
	err := downloader.StreamSaveDownload(r.Context(), intent.Name, intent.Save, intent.ETag, func(length int64) io.Writer {
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": intent.Save}))
		w.Header().Set("Content-Length", strconv.FormatInt(length, 10))
		w.WriteHeader(http.StatusOK)
		started = true
		return w
	})
	if err == nil && started {
		return
	}
	if started {
		// A browser must see transport failure after a short response, never a successful truncated ZIP.
		panic(http.ErrAbortHandler)
	}
	if r.Context().Err() != nil {
		return
	}
	var upstream *adminclient.Error
	switch {
	case errors.As(err, &upstream) && upstream.HTTPStatus == http.StatusPreconditionFailed:
		http.Error(w, "Server changed. Reload its page and try again.", http.StatusPreconditionFailed)
	case errors.Is(err, adminclient.ErrUICredentialUpdating):
		http.Error(w, "Administrator credential is updating.", http.StatusServiceUnavailable)
	default:
		http.Error(w, "Download is temporarily unavailable.", http.StatusBadGateway)
	}
}
