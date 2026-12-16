// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/netip"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/adminclient"
	"github.com/gobha-me/arcadectl/internal/webui"
	"github.com/spf13/cobra"
)

func (app *application) uiCommand() *cobra.Command {
	var listen string
	cmd := &cobra.Command{Use: "ui", Short: "Serve a read-only server status page on loopback", Args: exactArgs(0), RunE: func(cmd *cobra.Command, _ []string) error {
		addr, err := netip.ParseAddrPort(listen)
		if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" {
			return failure("invalid_arguments", 2)
		}

		ctx, cancel := context.WithTimeout(cmd.Context(), app.timeout)
		client, _, err := app.client(ctx)
		cancel()
		if err != nil {
			return err
		}
		defer client.Close()

		listener, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
		if err != nil {
			return failure("local_io", 1)
		}
		defer listener.Close()
		host := listener.Addr().String()
		server := &http.Server{
			DisableGeneralOptionsHandler: true,
			Handler:                      uiHandler(host, app.timeout, client.Read),
			ReadHeaderTimeout:            5 * time.Second,
			IdleTimeout:                  30 * time.Second,
			BaseContext:                  func(net.Listener) context.Context { return cmd.Context() },
		}
		url := "http://" + host + "/"
		if app.output == "json" {
			if err := app.emit(struct {
				Version string `json:"version"`
				URL     string `json:"url"`
			}{"v1", url}); err != nil {
				return err
			}
		} else if _, err := fmt.Fprintln(cmd.OutOrStdout(), url); err != nil {
			return failure("local_io", 1)
		}
		stop := context.AfterFunc(cmd.Context(), func() { _ = server.Close() })
		defer stop()
		if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
			return failure("local_io", 1)
		}
		return nil
	}}
	cmd.Flags().StringVar(&listen, "listen", "127.0.0.1:0", "Loopback IP and port to listen on (0 selects a free port)")
	return cmd
}

var uiErrorPage = template.Must(template.New("error").Parse(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Server status unavailable</title></head>
<body><main><h1>Server status unavailable</h1>
<p>Error code: <code>{{.}}</code></p>
<p>Check the API connection and administrator context, then refresh this page.</p>
</main></body></html>`))

func uiHandler(host string, timeout time.Duration, read func(context.Context, string, any) (string, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		switch {
		case r.Host != host:
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		case r.URL.EscapedPath() != "/" && !(r.Method == http.MethodOptions && r.RequestURI == "*"):
			http.NotFound(w, r)
			return
		case r.Method != http.MethodGet && r.Method != http.MethodHead:
			h.Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		var list adminv1.ServerList
		var page bytes.Buffer
		status := http.StatusOK
		_, err := read(ctx, "/v1/servers", &list)
		if err != nil {
			status = http.StatusBadGateway
			code := "api_error"
			var remote *adminclient.Error
			if errors.As(err, &remote) {
				code = remote.Code
			}
			err = uiErrorPage.Execute(&page, code)
		} else {
			err = webui.RenderServerList(&page, list)
		}
		if err != nil {
			http.Error(w, "Unable to render server status", http.StatusInternalServerError)
			return
		}
		h.Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		if r.Method == http.MethodGet {
			_, _ = page.WriteTo(w)
		}
	})
}
