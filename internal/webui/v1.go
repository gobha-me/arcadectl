// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"cmp"
	"context"
	_ "embed"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/catalog"
)

//go:embed templates/v1.html.tmpl
var v1Source string

//go:embed templates/ui-chrome.html.tmpl
var uiChromeSource string

var defaultWebPreset = catalog.DefaultWebPreset()

var v1Template = parsePageTemplate("v1", v1Source+uiChromeSource)
var uiOperationTemplate = parsePageTemplate("ui-operations", operationListSource+uiChromeSource)

type v1Server struct {
	Name, Game, Phase, DesiredState, Ready string
	Endpoint                               string
	HasDetail                              bool
}

type saveListReader interface {
	ReadSaveList(context.Context, string, string) (adminv1.SaveList, error)
}

type v1Page struct {
	Saves                       *adminv1.SaveList
	SaveDownloads               map[string]string
	SaveRemovals                map[string]string
	SaveUpload                  string
	SaveRemovalRequiresStop     bool
	SaveUploadRequiresStop      bool
	SaveNotice                  string
	SaveResult                  bool
	Save                        string
	SaveListUnavailable         bool
	Title, Name                 string
	Servers                     []v1Server
	Server                      *v1Server
	Operation                   *operationRow
	Create, Start, Stop, Delete string
	Retry, Action, Receipt      string
}

func (page v1Page) render(w io.Writer) error { return v1Template.Execute(w, page) }

func serverView(server adminv1.Server) v1Server {
	row := v1Server{
		Name: server.Name, Game: server.Game, Phase: server.Phase, DesiredState: server.DesiredState,
		Ready: serverReadiness(server), HasDetail: serverName.MatchString(server.Name),
	}
	if server.Game == defaultWebPreset.GameID && server.DesiredState == "Running" &&
		server.Generation > 0 && server.ObservedGeneration == server.Generation &&
		slices.ContainsFunc(server.Conditions, func(condition adminv1.Condition) bool {
			return condition.Type == "Ready" && condition.Status == "True" && condition.ObservedGeneration == server.Generation
		}) {
		player := defaultWebPreset.PlayerEndpoint
		for _, endpoint := range server.Endpoints {
			if player.ContainerPort != 0 && endpoint.Name == player.Name && endpoint.Protocol == string(player.Protocol) &&
				endpoint.Port == int32(player.ContainerPort) && endpoint.Address != "" {
				row.Endpoint = net.JoinHostPort(endpoint.Address, strconv.Itoa(int(endpoint.Port)))
				break
			}
		}
	}
	return row
}

func (h *uiHandler) serverList(w http.ResponseWriter, r *http.Request) {
	var list adminv1.ServerList
	if _, ok := h.read(w, r, "/v1/servers", &list); !ok {
		return
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		return
	}
	page := v1Page{Title: "Servers", Create: h.newForm(ensureFormSession(w, r), "create", "", "")}
	for _, server := range list.Items {
		page.Servers = append(page.Servers, serverView(server))
	}
	slices.SortStableFunc(page.Servers, func(a, b v1Server) int { return cmp.Compare(a.Name, b.Name) })
	writePage(w, r, http.StatusOK, page.render)
}

func (h *uiHandler) serverDetail(w http.ResponseWriter, r *http.Request, name string) {
	var server adminv1.Server
	etag, ok := h.read(w, r, "/v1/servers/"+name, &server)
	if !ok {
		return
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		return
	}
	row := serverView(server)
	page := v1Page{Title: server.Name, Server: &row}
	if server.Game == defaultWebPreset.GameID && server.Name == name && etag != "" {
		session := ensureFormSession(w, r)
		if reader, ok := h.client.(saveListReader); ok {
			list, err := reader.ReadSaveList(r.Context(), name, etag)
			if err != nil {
				page.SaveListUnavailable = true
			} else {
				page.Saves = &list
				if _, ok := h.client.(saveDownloader); ok {
					page.SaveDownloads = h.saveDownloadLinks(session, name, etag, list.Items)
				}
				stopped := server.DesiredState == "Stopped" && server.Phase == "Stopped" &&
					server.Generation > 0 && server.ObservedGeneration == server.Generation
				if _, ok := h.client.(saveRemover); ok && len(list.Items) > 0 {
					if stopped {
						page.SaveRemovals = h.saveRemovalForms(session, name, etag, list.Items)
					} else {
						page.SaveRemovalRequiresStop = true
					}
				}
				if _, ok := h.client.(saveUploader); ok {
					if stopped {
						page.SaveUpload = h.newForm(session, uploadSaveAction, name, etag)
					} else {
						page.SaveUploadRequiresStop = true
					}
				}
			}
		}
		switch server.DesiredState {
		case "Stopped":
			page.Start = h.newForm(session, "start", name, etag)
		case "Running":
			page.Stop = h.newForm(session, "stop", name, etag)
		}
		page.Delete = h.newForm(session, "delete", name, etag)
	}
	writePage(w, r, http.StatusOK, page.render)
}
