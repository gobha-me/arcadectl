// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/gobha-me/arcadectl/internal/adminclient"
)

// AdminReader is the read-only portion of the server's administrator API client.
type AdminReader interface {
	Read(ctx context.Context, path string, out any) (string, error)
}

// NewHandler serves the two read-only views with the caller's server-owned client.
// allowedHost is the exact HTTP authority, including a port when clients use one.
func NewHandler(reader AdminReader, allowedHost string) http.Handler {
	pages := map[string]http.HandlerFunc{
		"/":           servePage(reader, "/v1/servers", RenderServerList),
		"/operations": servePage(reader, "/v1/operations", RenderOperationList),
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if allowedHost == "" || r.Host != allowedHost {
			http.Error(w, "Unknown host.", http.StatusMisdirectedRequest)
			return
		}
		page := pages[r.URL.EscapedPath()]
		if page == nil {
			http.Error(w, "Page not found.", http.StatusNotFound)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
			return
		}
		page.ServeHTTP(w, r)
	})
}

func servePage[T any](reader AdminReader, path string, render func(io.Writer, T) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var data T
		if _, err := reader.Read(r.Context(), path, &data); err != nil {
			if errors.Is(err, adminclient.ErrUICredentialUpdating) {
				http.Error(w, "Administrator credential is updating.", http.StatusServiceUnavailable)
				return
			}
			http.Error(w, "Status is temporarily unavailable.", http.StatusBadGateway)
			return
		}

		var page bytes.Buffer
		if err := render(&page, data); err != nil {
			http.Error(w, "Unable to render status.", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Method != http.MethodHead {
			_, _ = page.WriteTo(w)
		}
	}
}
