// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gobha-me/arcadectl/internal/adminauth"
	"github.com/gobha-me/arcadectl/internal/adminclient"
	"github.com/gobha-me/arcadectl/internal/webui"
	"k8s.io/apimachinery/pkg/util/validation"
)

type options struct {
	listen, healthListen, allowedHost, namespace string
	api                                          adminclient.ContextConfig
}

func setting(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func loadOptions() options {
	return options{
		listen:       setting("ARCADECTL_UI_LISTEN", "127.0.0.1:8080"),
		healthListen: setting("ARCADECTL_UI_HEALTH_LISTEN", "127.0.0.1:8081"),
		allowedHost:  os.Getenv("ARCADECTL_UI_HOST"),
		namespace:    setting("ARCADECTL_UI_API_NAMESPACE", adminauth.CredentialNamespace),
		api: adminclient.ContextConfig{
			Version: "v1", Name: "arcadectl-ui",
			APIOrigin:      os.Getenv("ARCADECTL_UI_API_ORIGIN"),
			TLSServerName:  os.Getenv("ARCADECTL_UI_API_TLS_NAME"),
			CAFile:         setting("ARCADECTL_UI_API_CA_FILE", "/var/run/arcadectl-ui/trust/ca.crt"),
			CredentialFile: setting("ARCADECTL_UI_API_TOKEN_FILE", "/var/run/arcadectl-ui/credential/token"),
		},
	}
}

func validAuthority(raw string) bool {
	value, err := url.Parse("http://" + raw)
	if err != nil || value.Host != raw || value.User != nil || strings.HasSuffix(raw, ":") {
		return false
	}
	host := value.Hostname()
	if net.ParseIP(host) == nil && len(validation.IsDNS1123Subdomain(host)) != 0 {
		return false
	}
	if port := value.Port(); port != "" {
		number, err := strconv.Atoi(port)
		return err == nil && number > 0 && number <= 65535 && strconv.Itoa(number) == port
	}
	return true
}

func newServers(config options) (*http.Server, *http.Server, error) {
	if !validAuthority(config.allowedHost) || config.listen == "" ||
		config.healthListen == "" || config.listen == config.healthListen {
		return nil, nil, errors.New("invalid UI listener configuration")
	}
	reader, err := adminclient.NewUIReader(config.api, config.namespace)
	if err != nil {
		return nil, nil, errors.New("invalid UI upstream configuration")
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	quietLogger := log.New(io.Discard, "", 0)
	pages, err := webui.NewHandler(reader, config.allowedHost)
	if err != nil {
		return nil, nil, errors.New("unable to initialize UI forms")
	}
	ui := &http.Server{
		Addr: config.listen,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
			defer cancel()
			pages.ServeHTTP(w, r.WithContext(ctx))
		}),
		Protocols: protocols, DisableGeneralOptionsHandler: true, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 35 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192, ErrorLog: quietLogger,
	}
	health := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		switch r.URL.EscapedPath() {
		case "/livez", "/readyz":
		default:
			http.Error(w, "Page not found.", http.StatusNotFound)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	probe := &http.Server{
		Addr: config.healthListen, Handler: health,
		Protocols: protocols, DisableGeneralOptionsHandler: true, ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second,
		IdleTimeout: 5 * time.Second, MaxHeaderBytes: 2048, ErrorLog: quietLogger,
	}
	return ui, probe, nil
}

func run(ctx context.Context, config options) error {
	ui, health, err := newServers(config)
	if err != nil {
		return err
	}
	uiListener, err := net.Listen("tcp", ui.Addr)
	if err != nil {
		return errors.New("UI listener unavailable")
	}
	defer uiListener.Close()
	healthListener, err := net.Listen("tcp", health.Addr)
	if err != nil {
		return errors.New("UI health listener unavailable")
	}
	defer healthListener.Close()
	defer ui.Close()
	defer health.Close()

	stopped := make(chan error, 2)
	go func() { stopped <- ui.Serve(uiListener) }()
	go func() { stopped <- health.Serve(healthListener) }()

	select {
	case <-ctx.Done():
	case err := <-stopped:
		if !errors.Is(err, http.ErrServerClosed) {
			return errors.New("UI serving failed")
		}
	}
	deadline, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if errors.Join(ui.Shutdown(deadline), health.Shutdown(deadline)) != nil {
		return errors.New("UI shutdown did not complete")
	}
	return nil
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, loadOptions())
	cancel()
	if err != nil {
		log.Print(err)
		os.Exit(1)
	}
}
