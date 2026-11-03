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
	"strconv"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/adminclient"
	"github.com/gobha-me/arcadectl/internal/webui"
	"github.com/spf13/cobra"
)

func (app *application) uiCommand() *cobra.Command {
	listen := "127.0.0.1:0"
	command := &cobra.Command{
		Use: "ui", Short: "Serve a read-only server status page on a local loopback address",
		Args: exactArgs(0),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !loopbackListenAddress(listen) {
				return failure("invalid_arguments", 2)
			}
			startup, cancel := context.WithTimeout(cmd.Context(), app.timeout)
			client, _, err := app.client(startup)
			cancel()
			if err != nil {
				return err
			}
			defer client.Close()
			listener, err := net.Listen("tcp", listen)
			if err != nil {
				return failure("local_io", 1)
			}
			defer func() { _ = listener.Close() }()
			server := &http.Server{
				Handler:           uiHandler(client, listener.Addr().String(), app.timeout),
				ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second,
				WriteTimeout: 35 * time.Second, MaxHeaderBytes: 8 * 1024,
				BaseContext: func(net.Listener) context.Context { return cmd.Context() },
			}
			stop := context.AfterFunc(cmd.Context(), func() { _ = server.Close() })
			defer stop()
			if _, err := fmt.Fprintf(app.options.Out, "http://%s/\n", listener.Addr()); err != nil {
				return failure("local_io", 1)
			}
			err = server.Serve(listener)
			if cmd.Context().Err() != nil {
				return cmd.Context().Err()
			}
			if !errors.Is(err, http.ErrServerClosed) {
				return failure("local_io", 1)
			}
			return nil
		},
	}
	command.Flags().StringVar(&listen, "listen", listen, "Literal loopback IP and port; port 0 selects an available port")
	return command
}

func loopbackListenAddress(address string) bool {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	number, err := strconv.Atoi(port)
	return ip != nil && ip.IsLoopback() && err == nil && number >= 0 && number <= 65535
}

var uiErrorTemplate = template.Must(template.New("ui-error").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Server status unavailable</title></head>
<body><a href="#main-content">Skip to status error</a><main id="main-content">
<h1>Server status unavailable</h1><p>Error code: <code>{{.Code}}</code></p><p>{{.Action}}</p>
</main></body></html>`))

func uiHandler(client *adminclient.Client, host string, timeout time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		if r.Host != host {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		var list adminv1.ServerList
		var page bytes.Buffer
		status := http.StatusOK
		_, err := client.Read(ctx, "/v1/servers", &list)
		if err == nil {
			err = webui.RenderServerList(&page, list)
		}
		if err != nil {
			status = http.StatusBadGateway
			page.Reset()
			// Both fields come from local allowlists, never remote diagnostic text.
			_ = uiErrorTemplate.Execute(&page, struct{ Code, Action string }{
				Code: uiErrorCode(err), Action: guidance(classify(err).code),
			})
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		if r.Method != http.MethodHead {
			_, _ = w.Write(page.Bytes())
		}
	})
}

func uiErrorCode(err error) string {
	var remote *adminclient.Error
	if errors.As(err, &remote) {
		if code := safeReason(remote.Code); code != "" {
			return code
		}
		switch remote.Code {
		case "credential_unavailable", "context_unavailable", "context_changed", "tls_unavailable", "request_timeout", "interrupted", "response_too_large", "invalid_response":
			return remote.Code
		}
	}
	return "api_unavailable"
}
