// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/adminclient"
	"github.com/gobha-me/arcadectl/internal/canonicaljson"
	"github.com/gobha-me/arcadectl/internal/catalog"
)

const formCookie = "arcadectl_form_session"
const formLifetime = 30 * time.Minute
const formBodyLimit = 4096

type formIntent struct {
	Action, Name, ETag, Key, Save string
	Expires                       int64
}

func validAction(action string) bool {
	switch action {
	case "create", "start", "stop", "delete", removeSaveAction:
		return true
	default:
		return false
	}
}

func formSession(r *http.Request) string {
	cookies := r.CookiesNamed(formCookie)
	if len(cookies) != 1 || len(cookies[0].Value) != base64.RawURLEncoding.EncodedLen(32) {
		return ""
	}
	if _, err := base64.RawURLEncoding.Strict().DecodeString(cookies[0].Value); err != nil {
		return ""
	}
	return cookies[0].Value
}

func ensureFormSession(w http.ResponseWriter, r *http.Request) string {
	if session := formSession(r); session != "" {
		return session
	}
	var nonce [32]byte
	rand.Read(nonce[:])
	session := base64.RawURLEncoding.EncodeToString(nonce[:])
	http.SetCookie(w, &http.Cookie{
		Name: formCookie, Value: session, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	return session
}

func (h *uiHandler) sealForm(session string, intent formIntent) string {
	// The form carries an opaque snapshot and request key. The browser session
	// cookie is authenticated with the snapshot without being in the form body.
	data, _ := json.Marshal(intent)
	return base64.RawURLEncoding.EncodeToString(h.forms.Seal(nil, nil, data, []byte(session)))
}

func (h *uiHandler) newForm(session, action, name, etag string) string {
	return h.sealForm(session, formIntent{
		Action: action, Name: name, ETag: etag, Key: rand.Text(),
		Expires: time.Now().Add(formLifetime).Unix(),
	})
}

func (h *uiHandler) openForm(session, token, action string) (formIntent, bool) {
	var intent formIntent
	if session == "" || len(token) > 2048 {
		return intent, false
	}
	sealed, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil {
		return intent, false
	}
	data, err := h.forms.Open(nil, nil, sealed, []byte(session))
	if err != nil || json.Unmarshal(data, &intent) != nil || intent.Action != action ||
		time.Now().Unix() >= intent.Expires {
		return formIntent{}, false
	}
	return intent, true
}

func (h *uiHandler) requireFormOrigin(w http.ResponseWriter, r *http.Request) bool {
	// The reviewed browser-facing listener is HTTP. Forwarding headers cannot
	// change the configured origin, and Host was already checked by ServeHTTP.
	origins := r.Header.Values("Origin")
	if len(origins) != 1 || origins[0] != "http://"+h.host {
		http.Error(w, "Untrusted form origin.", http.StatusForbidden)
		return false
	}
	return true
}

func (h *uiHandler) mutate(w http.ResponseWriter, r *http.Request, action string) {
	if !h.requireFormOrigin(w, r) {
		return
	}
	contentTypes := r.Header.Values("Content-Type")
	if len(contentTypes) != 1 {
		http.Error(w, "Expected a URL-encoded form.", http.StatusUnsupportedMediaType)
		return
	}
	media, params, err := mime.ParseMediaType(contentTypes[0])
	if err != nil || media != "application/x-www-form-urlencoded" || len(params) != 0 || len(r.Header.Values("Content-Encoding")) != 0 {
		http.Error(w, "Expected a URL-encoded form.", http.StatusUnsupportedMediaType)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, formBodyLimit)
	if r.URL.IsAbs() || r.URL.ForceQuery || r.URL.RawQuery != "" {
		http.Error(w, "Invalid form URL.", http.StatusBadRequest)
		return
	}
	if err := r.ParseForm(); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "Form is too large.", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "Invalid form.", http.StatusBadRequest)
		return
	}

	values := r.PostForm
	field := map[string]string{"create": "name", "delete": "confirm", removeSaveAction: "confirm"}[action]
	if len(values["form"]) != 1 || (field == "" && len(values) != 1) ||
		(field != "" && (len(values) != 2 || len(values[field]) != 1)) {
		http.Error(w, "Invalid form fields.", http.StatusBadRequest)
		return
	}
	session := formSession(r)
	intent, ok := h.openForm(session, values.Get("form"), action)
	if !ok {
		http.Error(w, "Invalid or expired form. Open the server page again.", http.StatusForbidden)
		return
	}
	if action == removeSaveAction {
		h.removeSave(w, r, values.Get("form"), intent, values.Get("confirm"))
		return
	}
	if action == "create" {
		name := values.Get("name")
		if !serverName.MatchString(name) || (intent.Name != "" && intent.Name != name) {
			http.Error(w, "Enter a valid server name.", http.StatusBadRequest)
			return
		}
		intent.Name = name
	}
	if action == "delete" && values.Get("confirm") != intent.Name {
		http.Error(w, "Type the exact server name to delete it and retain its world.", http.StatusBadRequest)
		return
	}

	path, request, condition := submission(intent)
	body, err := json.Marshal(request)
	if err == nil {
		body, err = canonicaljson.CanonicalJSON(body)
	}
	if err != nil {
		http.Error(w, "Unable to encode action.", http.StatusInternalServerError)
		return
	}
	operation, err := h.client.Submit(r.Context(), path, body, intent.Key, condition)
	var apiError *adminclient.Error
	switch {
	case err == nil && receiptID.MatchString(operation.OperationID):
		http.Redirect(w, r, "/operations/"+operation.OperationID, http.StatusSeeOther)
	case errors.As(err, &apiError) && apiError.Ambiguous && receiptID.MatchString(apiError.OperationID):
		page := v1Page{
			Title: "Submission unconfirmed", Retry: h.sealForm(session, intent),
			Action: intent.Action, Name: intent.Name, Receipt: apiError.OperationID,
		}
		writePage(w, r, http.StatusServiceUnavailable, page.render)
	case errors.Is(err, adminclient.ErrUICredentialUpdating):
		http.Error(w, "Administrator credential is updating. Retry this same form.", http.StatusServiceUnavailable)
	case errors.As(err, &apiError) && (apiError.HTTPStatus == 404 || apiError.HTTPStatus == 409 || apiError.HTTPStatus == 412):
		http.Error(w, "The action no longer matches the server. Check its current status.", http.StatusConflict)
	default:
		http.Error(w, "Unable to submit the action.", http.StatusBadGateway)
	}
}

func submission(intent formIntent) (string, any, adminclient.Conditional) {
	if intent.Action == "create" {
		return "/v1/servers", defaultCreate(intent.Name), adminclient.Conditional{IfNoneMatch: true}
	}
	action := intent.Action
	if action == "delete" {
		action = "decommission"
	}
	return "/v1/servers/" + intent.Name + "/" + action, adminv1.EmptyRequest{Version: adminv1.Version},
		adminclient.Conditional{IfMatch: intent.ETag}
}

func defaultCreate(name string) adminv1.CreateRequest {
	// The image version and quantities follow docs/CLI.md. The UI deploys
	// directly to Running through the existing Create operation.
	return adminv1.CreateRequest{
		Version: adminv1.Version, Name: name, Game: defaultWebPreset.GameID, DesiredState: "Running",
		Image:   adminv1.Image{Version: defaultWebPreset.ImageVersion},
		Compute: adminv1.Compute{CPURequest: "100m", CPULimit: "1", MemoryRequest: "256Mi", MemoryLimit: "1Gi"},
		Storage: adminv1.Storage{Size: "1Gi"}, Settings: catalog.DefaultWebSettings(name),
	}
}
