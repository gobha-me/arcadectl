// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

// Package webui serves the internal UI and renders administrator API views.
package webui

import (
	"cmp"
	_ "embed"
	"html/template"
	"io"
	"net"
	"slices"
	"strconv"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
)

//go:embed templates/layout.html.tmpl
var pageLayoutSource string

//go:embed templates/servers.html.tmpl
var serverListSource string

var serverListTemplate = parsePageTemplate("servers", serverListSource)

func parsePageTemplate(name, source string) *template.Template {
	page := template.Must(template.New(name).Parse(pageLayoutSource))
	return template.Must(page.Parse(source))
}

type serverRow struct {
	Name, Game, Phase, DesiredState, Ready string
	Endpoints                              []string
}

// RenderServerList writes an accessible, read-only server status page.
func RenderServerList(w io.Writer, list adminv1.ServerList) error {
	rows := make([]serverRow, 0, len(list.Items))
	for _, server := range list.Items {
		row := serverRow{
			Name: server.Name, Game: server.Game, Phase: server.Phase,
			DesiredState: server.DesiredState, Ready: serverReadiness(server),
		}
		for _, endpoint := range server.Endpoints {
			address := net.JoinHostPort(endpoint.Address, strconv.Itoa(int(endpoint.Port)))
			row.Endpoints = append(row.Endpoints, address+"/"+endpoint.Protocol)
		}
		rows = append(rows, row)
	}
	slices.SortStableFunc(rows, func(a, b serverRow) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return serverListTemplate.Execute(w, rows)
}

func serverReadiness(server adminv1.Server) string {
	if server.ObservedGeneration != server.Generation {
		return "Ready: Unknown (stale status snapshot)"
	}
	for _, condition := range server.Conditions {
		if condition.Type != "Ready" {
			continue
		}
		if condition.ObservedGeneration != server.Generation {
			return "Ready: Unknown (stale Ready condition)"
		}
		ready := "Ready: " + condition.Status
		if condition.Reason != "" {
			ready += " (" + condition.Reason + ")"
		}
		return ready
	}
	return "Ready: Unknown (no Ready condition)"
}
