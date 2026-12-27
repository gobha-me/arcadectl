// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"cmp"
	_ "embed"
	"io"
	"net"
	"net/http"
	"slices"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
)

//go:embed templates/v1.html.tmpl
var v1Source string

//go:embed templates/ui-chrome.html.tmpl
var uiChromeSource string

var v1Template = parsePageTemplate("v1", v1Source+uiChromeSource)
var uiOperationTemplate = parsePageTemplate("ui-operations", operationListSource+uiChromeSource)

type v1Server struct {
	Name, Game, Phase, DesiredState, Ready string
	Endpoint                               string
	HasDetail                              bool
}

type v1Page struct {
	Title, Name                 string
	Servers                     []v1Server
	Server                      *v1Server
	Operation                   *operationRow
	Create, Start, Stop, Delete string
	Retry, Action, Receipt      string
}

func (page v1Page) render(w io.Writer) error { return v1Template.Execute(w, page) }

func factorioServerView(server adminv1.Server) v1Server {
	row := v1Server{
		Name: server.Name, Game: server.Game, Phase: server.Phase, DesiredState: server.DesiredState,
		Ready: serverReadiness(server), HasDetail: serverName.MatchString(server.Name),
	}
	if server.Game == "factorio" && server.DesiredState == "Running" &&
		server.Generation > 0 && server.ObservedGeneration == server.Generation &&
		slices.ContainsFunc(server.Conditions, func(condition adminv1.Condition) bool {
			return condition.Type == "Ready" && condition.Status == "True" && condition.ObservedGeneration == server.Generation
		}) {
		for _, endpoint := range server.Endpoints {
			if endpoint.Name == "game" && endpoint.Protocol == "UDP" && endpoint.Port == 34197 && endpoint.Address != "" {
				row.Endpoint = net.JoinHostPort(endpoint.Address, "34197")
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
		page.Servers = append(page.Servers, factorioServerView(server))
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
	row := factorioServerView(server)
	page := v1Page{Title: server.Name, Server: &row}
	if server.Game == "factorio" && server.Name == name && etag != "" {
		session := ensureFormSession(w, r)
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
