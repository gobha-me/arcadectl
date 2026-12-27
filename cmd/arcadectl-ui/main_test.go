// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/adminauth"
	"github.com/gobha-me/arcadectl/internal/adminclient"
)

func TestUIHealthIndependentOfProjectedToken(t *testing.T) {
	base := t.TempDir()
	ui, health, err := newServers(options{
		listen: "127.0.0.1:8080", healthListen: "127.0.0.1:8081",
		allowedHost: "ui.example.test", namespace: "arcadectl-system",
		api: adminclient.ContextConfig{
			Version: "v1", Name: "fixture", APIOrigin: "https://api.example.test",
			CAFile: filepath.Join(base, "ca.pem"), CredentialFile: filepath.Join(base, "token"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/livez", "/readyz"} {
		probe := httptest.NewRecorder()
		health.Handler.ServeHTTP(probe, httptest.NewRequest(http.MethodGet, path, nil))
		if probe.Code != http.StatusOK {
			t.Errorf("health %s = %d", path, probe.Code)
		}
		public := httptest.NewRecorder()
		ui.Handler.ServeHTTP(public, httptest.NewRequest(http.MethodGet, "http://ui.example.test"+path, nil))
		if public.Code != http.StatusNotFound {
			t.Errorf("UI %s = %d", path, public.Code)
		}
	}
	response := httptest.NewRecorder()
	ui.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://ui.example.test/", nil))
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "credential is updating") {
		t.Fatalf("UI with missing projection returned %d", response.Code)
	}
}

func TestUIAuthorityConfiguration(t *testing.T) {
	for _, host := range []string{"192.0.2.1", "ui.example.test:8080", "[2001:db8::1]:8080"} {
		if !validAuthority(host) {
			t.Errorf("valid authority rejected: %s", host)
		}
	}
	for _, host := range []string{"", "*", "ui.example.test:", "ui.example.test:65536", "u@ui.example.test", "ui.example.test/path"} {
		if validAuthority(host) {
			t.Errorf("invalid authority accepted: %s", host)
		}
	}
}

func TestWiredUIResponseDoesNotReflectBearer(t *testing.T) {
	credential, err := adminauth.GenerateCredential(time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var reflectBearer atomic.Bool
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer "+credential.Token {
			t.Error("upstream authorization did not use the projected credential")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/v1/auth/self" {
			_ = json.NewEncoder(w).Encode(adminv1.Self{
				Version: "v1", PrincipalID: "admin", Namespace: "arcadectl-system",
				CredentialID: credential.Bundle.CredentialID, ExpiresAt: credential.Bundle.ExpiresAt.Format(time.RFC3339Nano),
			})
			return
		}
		if r.URL.Path != "/v1/servers" {
			t.Error("unexpected upstream route")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		reason := "Ready"
		if reflectBearer.Load() {
			reason = credential.Token
			w.Header().Set("X-Upstream-Value", credential.Token)
		}
		_ = json.NewEncoder(w).Encode(adminv1.ServerList{Version: "v1", Items: []adminv1.Server{{
			Version: "v1", Name: "fixture", Game: "factorio", UID: "fixture-uid",
			Generation: 1, ObservedGeneration: 1, ImageDigest: "sha256:" + strings.Repeat("a", 64),
			DesiredState: "Running", Phase: "Ready",
			Conditions: []adminv1.Condition{{Type: "Ready", Status: "True", ObservedGeneration: 1, Reason: reason}},
		}}})
	}))
	defer upstream.Close()
	base := t.TempDir()
	tokenFile, caFile := filepath.Join(base, "token"), filepath.Join(base, "ca.pem")
	if err := os.WriteFile(tokenFile, []byte(credential.Token), 0o440); err != nil {
		t.Fatal(err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw})
	if err := os.WriteFile(caFile, ca, 0o440); err != nil {
		t.Fatal(err)
	}
	ui, _, err := newServers(options{
		listen: "127.0.0.1:8080", healthListen: "127.0.0.1:8081",
		allowedHost: "ui.example.test", namespace: "arcadectl-system",
		api: adminclient.ContextConfig{
			Version: "v1", Name: "fixture", APIOrigin: upstream.URL, TLSServerName: "127.0.0.1",
			CAFile: caFile, CredentialFile: tokenFile,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var diagnostics bytes.Buffer
	ui.ErrorLog.SetOutput(&diagnostics)
	request := httptest.NewRequest(http.MethodGet, "http://ui.example.test/", nil)
	request.Header.Set("Authorization", "Bearer browser-sentinel")
	control := httptest.NewRecorder()
	ui.Handler.ServeHTTP(control, request)
	if control.Code != http.StatusOK {
		t.Fatalf("schema-valid control returned %d", control.Code)
	}
	reflectBearer.Store(true)
	response := httptest.NewRecorder()
	ui.Handler.ServeHTTP(response, request)
	reflected := strings.Contains(response.Body.String(), credential.Token) ||
		strings.Contains(diagnostics.String(), credential.Token)
	for name, values := range response.Header() {
		reflected = reflected || strings.Contains(name, credential.Token) ||
			strings.Contains(strings.Join(values, ","), credential.Token)
	}
	if response.Code != http.StatusBadGateway || reflected {
		t.Fatalf("response status = %d, bearer reflected = %t", response.Code, reflected)
	}
}

func TestUIAndHealthListenersUseFixedPathResponses(t *testing.T) {
	base := t.TempDir()
	ui, health, err := newServers(options{
		listen: "127.0.0.1:8080", healthListen: "127.0.0.1:8081",
		allowedHost: "ui.example.test", namespace: "arcadectl-system",
		api: adminclient.ContextConfig{
			Version: "v1", Name: "fixture", APIOrigin: "https://api.example.test",
			CAFile: filepath.Join(base, "ca.pem"), CredentialFile: filepath.Join(base, "token"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		config     *http.Server
		optionCode int
	}{
		{"ui", ui, http.StatusMisdirectedRequest},
		{"health", health, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(tc.config.Handler)
			server.Config.DisableGeneralOptionsHandler = tc.config.DisableGeneralOptionsHandler
			server.Start()
			defer server.Close()
			conn, err := net.DialTimeout("tcp", server.Listener.Addr().String(), 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Write([]byte("OPTIONS * HTTP/1.1\r\nHost: other.example.test\r\nConnection: close\r\n\r\n")); err != nil {
				t.Fatal(err)
			}
			response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodOptions})
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != tc.optionCode {
				t.Fatalf("server dispatch status = %d, want %d", response.StatusCode, tc.optionCode)
			}

			probe := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, "http://ui.example.test//example?marker=fixture", nil)
			tc.config.Handler.ServeHTTP(probe, request)
			if probe.Code != http.StatusNotFound || probe.Header().Get("Location") != "" ||
				strings.Contains(probe.Body.String(), "fixture") {
				t.Fatalf("unexpected response for noncanonical path: %d", probe.Code)
			}
		})
	}
}
