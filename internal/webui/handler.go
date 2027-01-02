// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	_ "embed"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/adminclient"
)

// AdminClient is the fixed-route, server-owned administrator API client.
type AdminClient interface {
	Read(ctx context.Context, path string, out any) (string, error)
	Submit(ctx context.Context, path string, body []byte, key string, condition adminclient.Conditional) (adminv1.Operation, error)
}

type uiHandler struct {
	client AdminClient
	host   string
	forms  cipher.AEAD
}

var serverName = regexp.MustCompile("^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$")
var receiptID = regexp.MustCompile("^ao-[a-z2-7]{52}$")

//go:embed templates/ui.css
var stylesheet string

// NewHandler serves the internal HTTP UI for the configured exact Host.
func NewHandler(client AdminClient, allowedHost string) (http.Handler, error) {
	var key [32]byte
	rand.Read(key[:])
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	forms, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return &uiHandler{client: client, host: allowedHost, forms: forms}, nil
}

func (h *uiHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	// Keep the browser's Origin on same-origin form navigations and suppress
	// referrers to other origins.
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if h.host == "" || r.Host != h.host {
		http.Error(w, "Unknown host.", http.StatusMisdirectedRequest)
		return
	}

	path := r.URL.EscapedPath()
	if path == "/actions/"+uploadSaveAction {
		if allowMethod(w, r, http.MethodPost) {
			h.uploadSave(w, r)
		}
		return
	}
	if action := strings.TrimPrefix(path, "/actions/"); action != path && validAction(action) {
		if allowMethod(w, r, http.MethodPost) {
			h.mutate(w, r, action)
		}
		return
	}
	if token, ok := strings.CutPrefix(path, "/downloads/"); ok {
		if allowMethod(w, r, http.MethodGet) {
			h.downloadSave(w, r, token)
		}
		return
	}
	var page http.HandlerFunc
	switch {
	case path == "/":
		page = h.serverList
	case path == "/ui.css":
		page = func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
			if r.Method != http.MethodHead {
				_, _ = io.WriteString(w, stylesheet)
			}
		}
	case path == "/operations":
		page = func(w http.ResponseWriter, r *http.Request) { h.operations(w, r, "") }
	case strings.HasPrefix(path, "/operations/") && receiptID.MatchString(strings.TrimPrefix(path, "/operations/")):
		page = func(w http.ResponseWriter, r *http.Request) {
			h.operations(w, r, strings.TrimPrefix(path, "/operations/"))
		}
	case strings.HasPrefix(path, "/servers/") && serverName.MatchString(strings.TrimPrefix(path, "/servers/")):
		page = func(w http.ResponseWriter, r *http.Request) {
			h.serverDetail(w, r, strings.TrimPrefix(path, "/servers/"))
		}
	default:
		http.Error(w, "Page not found.", http.StatusNotFound)
		return
	}
	if allowMethod(w, r, http.MethodGet, http.MethodHead) {
		page(w, r)
	}
}

func allowMethod(w http.ResponseWriter, r *http.Request, methods ...string) bool {
	for _, method := range methods {
		if r.Method == method {
			return true
		}
	}
	w.Header().Set("Allow", strings.Join(methods, ", "))
	http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
	return false
}

func (h *uiHandler) read(w http.ResponseWriter, r *http.Request, path string, out any) (string, bool) {
	etag, err := h.client.Read(r.Context(), path, out)
	if err == nil {
		return etag, true
	}
	var apiError *adminclient.Error
	switch {
	case errors.Is(err, adminclient.ErrUICredentialUpdating):
		http.Error(w, "Administrator credential is updating.", http.StatusServiceUnavailable)
	case errors.As(err, &apiError) && apiError.HTTPStatus == http.StatusNotFound:
		http.Error(w, "Status record not found.", http.StatusNotFound)
	default:
		http.Error(w, "Status is temporarily unavailable.", http.StatusBadGateway)
	}
	return "", false
}

func writePage(w http.ResponseWriter, r *http.Request, status int, render func(io.Writer) error) {
	var page bytes.Buffer
	if err := render(&page); err != nil {
		http.Error(w, "Unable to render page.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = page.WriteTo(w)
	}
}

func (h *uiHandler) operations(w http.ResponseWriter, r *http.Request, id string) {
	var list adminv1.OperationList
	if id != "" {
		var receipt adminv1.Operation
		if _, ok := h.read(w, r, "/v1/operations/"+id, &receipt); !ok {
			return
		}
		row := operationRows(adminv1.OperationList{Items: []adminv1.Operation{receipt}})[0]
		page := v1Page{Title: "Operation status", Operation: &row}
		writePage(w, r, http.StatusOK, page.render)
		return
	}
	if _, ok := h.read(w, r, "/v1/operations", &list); !ok {
		return
	}
	rows := operationRows(list)
	for i := range rows {
		if receiptID.MatchString(rows[i].OperationID) {
			rows[i].Link = "/operations/" + rows[i].OperationID
		}
	}
	writePage(w, r, http.StatusOK, func(out io.Writer) error {
		return uiOperationTemplate.Execute(out, rows)
	})
}
