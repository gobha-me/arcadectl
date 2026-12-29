// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package adminclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/adminauth"
	"github.com/gobha-me/arcadectl/internal/receiptid"
)

const uiTestNamespace = "isolated-games"

func uiCredential(t *testing.T) adminauth.Credential {
	t.Helper()
	c, err := adminauth.GenerateCredential(time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func uiSelf(c adminauth.Credential) adminv1.Self {
	return adminv1.Self{
		Version: "v1", PrincipalID: "admin", Namespace: uiTestNamespace,
		CredentialID: c.Bundle.CredentialID, ExpiresAt: c.Bundle.ExpiresAt.Format(time.RFC3339Nano),
	}
}

func uiProjection(t *testing.T, config ContextConfig, generation, token string, ca []byte) {
	t.Helper()
	base := filepath.Dir(config.CredentialFile)
	dir := filepath.Join(base, generation)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"token": []byte(token), "ca.pem": ca} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o440); err != nil {
			t.Fatal(err)
		}
	}
	next := filepath.Join(base, "..data.new")
	if err := os.Symlink(generation, next); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, filepath.Join(base, "..data")); err != nil {
		t.Fatal(err)
	}
}

func uiFixture(t *testing.T, handler http.Handler) (ContextConfig, []byte) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	return uiFixtureConfig(t, server), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
}

func uiFixtureConfig(t *testing.T, server *httptest.Server) ContextConfig {
	t.Helper()
	t.Cleanup(server.Close)
	base := privateTemp(t)
	for _, name := range []string{"token", "ca.pem"} {
		if err := os.Symlink(filepath.Join("..data", name), filepath.Join(base, name)); err != nil {
			t.Fatal(err)
		}
	}
	return ContextConfig{
		Version: "v1", Name: "fixture", APIOrigin: server.URL, TLSServerName: "127.0.0.1",
		CAFile: filepath.Join(base, "ca.pem"), CredentialFile: filepath.Join(base, "token"),
	}
}

func newUIFixtureReader(t *testing.T, config ContextConfig) *UIReader {
	t.Helper()
	reader, err := NewUIReader(config, uiTestNamespace)
	if err != nil {
		t.Fatal(err)
	}
	return reader
}

func TestUISubmitExpiryDuringTransportPreservesReceipt(t *testing.T) {
	const key = "fixture-form-expiry"
	credential := uiCredential(t)
	id, err := receiptid.ReceiptName(uiTestNamespace, "admin", key)
	if err != nil {
		t.Fatal(err)
	}
	var expired atomic.Bool
	client := &Client{
		config:     ContextConfig{APIOrigin: "https://127.0.0.1", TLSServerName: "127.0.0.1"},
		credential: adminauth.ClientCredential{Token: credential.Token, ExpiresAt: credential.Bundle.ExpiresAt},
		identity:   Identity{PrincipalID: "admin", Namespace: uiTestNamespace},
		verified:   true, uiCredential: true,
		now: func() time.Time {
			if expired.Load() {
				return credential.Bundle.ExpiresAt
			}
			return time.Now()
		},
		dial: func(context.Context, string, string) (net.Conn, error) {
			expired.Store(true)
			return nil, errors.New("fixture transport interrupted")
		},
	}
	for _, duringTransport := range []bool{true, false} {
		_, err := client.Submit(context.Background(), http.MethodPost, "/v1/servers/factory/stop",
			[]byte(`{"version":"v1"}`), key, Conditional{IfMatch: `"server:fixture:7"`})
		var apiError *Error
		if !errors.As(err, &apiError) || apiError.Code != "credential_expired" || apiError.Ambiguous != duringTransport ||
			(duringTransport && apiError.OperationID != id) || (!duringTransport && apiError.OperationID != "") {
			t.Fatalf("wrong expiry result with transport active=%t: %#v", duringTransport, err)
		}
	}
}

func TestUIProjectedSubmitKeepsAttemptAcrossCredentialRotation(t *testing.T) {
	old, next := uiCredential(t), uiCredential(t)
	const key = "fixture-form-key"
	id, err := receiptid.ReceiptName(uiTestNamespace, "admin", key)
	if err != nil {
		t.Fatal(err)
	}
	var submissions atomic.Int32
	config, ca := uiFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		credential := old
		if submissions.Load() > 0 {
			credential = next
		}
		if r.Header.Get("Authorization") != "Bearer "+credential.Token {
			t.Error("wrong upstream credential")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/v1/auth/self" && r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(uiSelf(credential))
			return
		}
		if r.URL.Path != "/v1/servers/factory/decommission" || r.Method != http.MethodPost ||
			r.Header.Get("Idempotency-Key") != key || r.Header.Get("If-Match") != `"server:fixture:7"` ||
			r.Header.Get("If-None-Match") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Origin") != "" {
			t.Error("unexpected upstream request metadata")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if submissions.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(adminv1.Error{Version: "v1", Code: "commit_unknown", OperationID: id})
			return
		}
		w.Header().Set("ETag", `"operation:fixture-op:1"`)
		_ = json.NewEncoder(w).Encode(adminv1.Operation{
			Version: "v1", OperationID: id, UID: "fixture-op", Generation: 1,
			Action: "server.decommission", Phase: "Pending", PollURL: "/v1/operations/" + id,
		})
	}))
	uiProjection(t, config, "..old", old.Token, ca)
	reader := newUIFixtureReader(t, config)
	ctx := context.Background()
	body := []byte(`{"version":"v1"}`)
	precondition := Conditional{IfMatch: `"server:fixture:7"`}
	for _, path := range []string{"/v1/servers/factory/destroy", "/v1/servers/factory/restart", "/v1/servers/../decommission"} {
		if _, err := reader.Submit(ctx, path, body, key, precondition); err == nil {
			t.Fatalf("projected client submitted %s", path)
		}
	}
	_, err = reader.Submit(ctx, "/v1/servers/factory/decommission", body, key, precondition)
	var apiError *Error
	if !errors.As(err, &apiError) || !apiError.Ambiguous || apiError.OperationID != id || submissions.Load() != 1 {
		t.Fatalf("first attempt did not preserve the receipt for recovery: %v", err)
	}
	uiProjection(t, config, "..next", next.Token, ca)
	receipt, err := reader.Submit(ctx, "/v1/servers/factory/decommission", body, key, precondition)
	if err != nil || receipt.OperationID != id || submissions.Load() != 2 {
		t.Fatalf("same attempt after credential rotation: %v", err)
	}
}

func TestUIReaderRotatesProjectedToken(t *testing.T) {
	old, next := uiCredential(t), uiCredential(t)
	var useNew atomic.Bool
	var mu sync.Mutex
	var calls []string
	config, ca := uiFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		which := "unknown"
		credential := old
		switch r.Header.Get("Authorization") {
		case "Bearer " + old.Token:
			which = "old"
		case "Bearer " + next.Token:
			which, credential = "new", next
		}
		mu.Lock()
		calls = append(calls, which+" "+r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if which == "unknown" || useNew.Load() != (which == "new") {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(adminv1.Error{Version: "v1", Code: "unauthenticated"})
			return
		}
		switch r.URL.Path {
		case "/v1/auth/self":
			_ = json.NewEncoder(w).Encode(uiSelf(credential))
		case "/v1/servers":
			_ = json.NewEncoder(w).Encode(adminv1.ServerList{Version: "v1"})
		case "/v1/operations":
			_ = json.NewEncoder(w).Encode(adminv1.OperationList{Version: "v1"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	uiProjection(t, config, "..old", old.Token, ca)
	reader := newUIFixtureReader(t, config)
	ctx := context.Background()
	if _, err := reader.Read(ctx, "/v1/servers", &adminv1.ServerList{}); err != nil {
		t.Fatal(err)
	}
	useNew.Store(true)
	if _, err := reader.Read(ctx, "/v1/servers", &adminv1.ServerList{}); !errors.Is(err, ErrUICredentialUpdating) {
		t.Fatalf("propagating rotation: %v", err)
	}
	uiProjection(t, config, "..next", next.Token, ca)
	if _, err := reader.Read(ctx, "/v1/operations", &adminv1.OperationList{}); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.Read(ctx, "/v1/servers", &adminv1.ServerList{}); err != nil {
		t.Fatal(err)
	}

	uiProjection(t, config, "..bad-ca", next.Token, []byte("invalid certificate"))
	if _, err := reader.Read(ctx, "/v1/servers", &adminv1.ServerList{}); err == nil {
		t.Fatal("UI accepted an invalid projected CA")
	}
	uiProjection(t, config, "..restored-ca", next.Token, ca)
	if _, err := reader.Read(ctx, "/v1/servers", &adminv1.ServerList{}); err != nil {
		t.Fatal(err)
	}

	want := []string{"old /v1/auth/self", "old /v1/servers", "old /v1/servers",
		"new /v1/auth/self", "new /v1/operations", "new /v1/servers",
		"new /v1/auth/self", "new /v1/servers"}
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("upstream call sequence = %v, want %v", calls, want)
	}
}

func TestUIReaderRejectsInvalidProjectionBeforeUpstream(t *testing.T) {
	credential := uiCredential(t)
	tests := []struct {
		name, token string
		alter       func(*testing.T, ContextConfig)
	}{
		{"missing", credential.Token, func(t *testing.T, c ContextConfig) {
			if err := os.Remove(c.CredentialFile); err != nil {
				t.Fatal(err)
			}
		}},
		{"empty", "", nil},
		{"oversized", strings.Repeat("A", 64), nil},
		{"wrong alphabet", strings.Repeat("+", 43), nil},
		{"noncanonical trailing bits", strings.Repeat("A", 42) + "B", nil},
		{"trailing newline", credential.Token + "\n", nil},
		{"directory", credential.Token, func(t *testing.T, c ContextConfig) {
			if err := os.Remove(c.CredentialFile); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(c.CredentialFile, 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{"outside projection", credential.Token, func(t *testing.T, c ContextConfig) {
			outside := filepath.Join(t.TempDir(), "token")
			if err := os.WriteFile(outside, []byte(credential.Token), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(c.CredentialFile); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, c.CredentialFile); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			config, ca := uiFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.WriteHeader(http.StatusInternalServerError)
			}))
			uiProjection(t, config, "..valid", tt.token, ca)
			if tt.alter != nil {
				tt.alter(t, config)
			}
			reader := newUIFixtureReader(t, config)
			_, err := reader.Read(context.Background(), "/v1/servers", &adminv1.ServerList{})
			if !errors.Is(err, ErrUICredentialUpdating) || calls.Load() != 0 {
				t.Fatalf("error = %v, upstream calls = %d", err, calls.Load())
			}
		})
	}
}

func TestUIReaderRejectsUnverifiedIdentity(t *testing.T) {
	credential := uiCredential(t)
	for name, alter := range map[string]func(*adminv1.Self){
		"wrong principal": func(self *adminv1.Self) { self.PrincipalID = "different" },
		"wrong namespace": func(self *adminv1.Self) { self.Namespace = "other-games" },
		"invalid ID":      func(self *adminv1.Self) { self.CredentialID = "arbitrary-id" },
		"expired":         func(self *adminv1.Self) { self.ExpiresAt = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano) },
	} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			config, ca := uiFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path != "/v1/auth/self" {
					t.Error("unverified token reached a list route")
				}
				self := uiSelf(credential)
				alter(&self)
				_ = json.NewEncoder(w).Encode(self)
			}))
			uiProjection(t, config, "..valid", credential.Token, ca)
			reader := newUIFixtureReader(t, config)
			_, err := reader.Read(context.Background(), "/v1/servers", &adminv1.ServerList{})
			if err == nil || calls.Load() != 1 {
				t.Fatalf("error = %v, upstream calls = %d", err, calls.Load())
			}
		})
	}
}

func TestUIReaderFailsClosedAfterMissingTokenOrExpiry(t *testing.T) {
	credential := uiCredential(t)
	var calls atomic.Int32
	config, ca := uiFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/auth/self" {
			_ = json.NewEncoder(w).Encode(uiSelf(credential))
			return
		}
		_ = json.NewEncoder(w).Encode(adminv1.ServerList{Version: "v1"})
	}))
	uiProjection(t, config, "..valid", credential.Token, ca)
	reader := newUIFixtureReader(t, config)
	ctx := context.Background()
	list := &adminv1.ServerList{}
	if _, err := reader.Read(ctx, "/v1/servers", list); err != nil {
		t.Fatal(err)
	}
	reader.client.now = func() time.Time { return credential.Bundle.ExpiresAt }
	if _, err := reader.Read(ctx, "/v1/servers", list); !errors.Is(err, ErrUICredentialUpdating) {
		t.Fatalf("expiry error = %v", err)
	}
	if err := os.Remove(config.CredentialFile); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.Read(ctx, "/v1/servers", list); !errors.Is(err, ErrUICredentialUpdating) {
		t.Fatalf("missing error = %v", err)
	}
	if calls.Load() != 2 || reader.client != nil {
		t.Fatalf("calls = %d, cached client present = %t", calls.Load(), reader.client != nil)
	}
}

func TestCLIRejectsUIProjectionAndRawToken(t *testing.T) {
	credential := uiCredential(t)
	config, ca := uiFixture(t, http.NotFoundHandler())
	uiProjection(t, config, "..valid", credential.Token, ca)
	if _, err := Load(config); err == nil {
		t.Fatal("CLI accepted projected symlink")
	}
	config.CredentialFile = filepath.Join(privateTemp(t), "raw-token")
	if err := os.WriteFile(config.CredentialFile, []byte(credential.Token), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(config); err == nil {
		t.Fatal("CLI accepted a raw token file")
	}
}

func TestUIReaderEnforcesExpiryAtTLSBoundary(t *testing.T) {
	credential := uiCredential(t)
	var expireDuringHandshake, expired atomic.Bool
	var calls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/auth/self" {
			_ = json.NewEncoder(w).Encode(uiSelf(credential))
			return
		}
		_ = json.NewEncoder(w).Encode(adminv1.ServerList{Version: "v1"})
	}))
	server.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		if expireDuringHandshake.Load() {
			expired.Store(true)
		}
		return nil, nil
	}}
	server.StartTLS()
	config := uiFixtureConfig(t, server)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	uiProjection(t, config, "..valid", credential.Token, ca)
	reader := newUIFixtureReader(t, config)
	ctx := context.Background()
	list := &adminv1.ServerList{}
	if _, err := reader.Read(ctx, "/v1/servers", list); err != nil {
		t.Fatal(err)
	}
	reader.client.now = func() time.Time {
		if expired.Load() {
			return credential.Bundle.ExpiresAt
		}
		return time.Now()
	}
	expireDuringHandshake.Store(true)
	_, err := reader.Read(ctx, "/v1/servers", list)
	if !errors.Is(err, ErrUICredentialUpdating) || !expired.Load() || calls.Load() != 2 {
		t.Fatalf("error = %v, expiry observed = %t, HTTP calls = %d", err, expired.Load(), calls.Load())
	}
}

func TestUIReaderEnforcesExpiryAfterTLSHandshake(t *testing.T) {
	credential := uiCredential(t)
	var calls atomic.Int32
	config, ca := uiFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/auth/self" {
			_ = json.NewEncoder(w).Encode(uiSelf(credential))
			return
		}
		_ = json.NewEncoder(w).Encode(adminv1.ServerList{Version: "v1"})
	}))
	uiProjection(t, config, "..valid", credential.Token, ca)
	reader := newUIFixtureReader(t, config)
	ctx := context.Background()
	list := &adminv1.ServerList{}
	if _, err := reader.Read(ctx, "/v1/servers", list); err != nil {
		t.Fatal(err)
	}
	var expired atomic.Bool
	reader.client.now = func() time.Time {
		if expired.Load() {
			return credential.Bundle.ExpiresAt
		}
		return time.Now()
	}
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { expired.Store(true) },
	})
	_, err := reader.Read(ctx, "/v1/servers", list)
	if !errors.Is(err, ErrUICredentialUpdating) || !expired.Load() || calls.Load() != 2 {
		t.Fatalf("error = %v, expiry observed = %t, HTTP calls = %d", err, expired.Load(), calls.Load())
	}
}

func TestUIReaderReverifiesAfterNonJSONUnauthorized(t *testing.T) {
	credential := uiCredential(t)
	var reject atomic.Bool
	var identityCalls atomic.Int32
	config, ca := uiFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/self" {
			identityCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(uiSelf(credential))
			return
		}
		if reject.Load() {
			http.Error(w, "Temporarily unavailable.", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(adminv1.ServerList{Version: "v1"})
	}))
	uiProjection(t, config, "..valid", credential.Token, ca)
	reader := newUIFixtureReader(t, config)
	ctx := context.Background()
	list := &adminv1.ServerList{}
	if _, err := reader.Read(ctx, "/v1/servers", list); err != nil {
		t.Fatal(err)
	}
	reject.Store(true)
	if _, err := reader.Read(ctx, "/v1/servers", list); !errors.Is(err, ErrUICredentialUpdating) {
		t.Fatalf("unclassified credential rejection: %v", err)
	}
	reject.Store(false)
	if _, err := reader.Read(ctx, "/v1/servers", list); err != nil || identityCalls.Load() != 2 {
		t.Fatalf("recovery error = %v, self reads = %d", err, identityCalls.Load())
	}
}

func uiTLSFixture(t *testing.T, serial int64) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := x509.Certificate{
		SerialNumber: big.NewInt(serial),
		NotBefore:    time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true,
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &cert, &cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestUIReaderAcceptsVerifiedCAReplacement(t *testing.T) {
	credential := uiCredential(t)
	first, firstCA := uiTLSFixture(t, 1)
	next, nextCA := uiTLSFixture(t, 2)
	var rotate atomic.Bool
	var calls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/auth/self" {
			_ = json.NewEncoder(w).Encode(uiSelf(credential))
			return
		}
		_ = json.NewEncoder(w).Encode(adminv1.ServerList{Version: "v1"})
	}))
	server.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		certificate := first
		if rotate.Load() {
			certificate = next
		}
		return &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}, nil
	}}
	server.StartTLS()
	config := uiFixtureConfig(t, server)
	uiProjection(t, config, "..first", credential.Token, firstCA)
	reader := newUIFixtureReader(t, config)
	ctx := context.Background()
	list := &adminv1.ServerList{}
	if _, err := reader.Read(ctx, "/v1/servers", list); err != nil {
		t.Fatal(err)
	}
	rotate.Store(true)
	if _, err := reader.Read(ctx, "/v1/servers", list); err == nil || calls.Load() != 2 {
		t.Fatalf("mismatched CA error = %v, HTTP calls = %d", err, calls.Load())
	}
	uiProjection(t, config, "..next", credential.Token, nextCA)
	if _, err := reader.Read(ctx, "/v1/servers", list); err != nil || calls.Load() != 4 {
		t.Fatalf("CA recovery error = %v, HTTP calls = %d", err, calls.Load())
	}
}

func TestUIReaderReadsSaveListWithProjectedCredential(t *testing.T) {
	credential := uiCredential(t)
	const serverETag = "\"server:original:7\""
	var calls []string
	payload := adminv1.SaveList{Version: "v1", Items: []adminv1.SaveListItem{{Name: "world.zip", Bytes: 4}}}
	config, ca := uiFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.URL.Path)
		if r.Method != http.MethodGet || r.URL.RawQuery != "" ||
			r.Header.Get("Authorization") != "Bearer "+credential.Token {
			t.Error("unexpected projected request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/auth/self":
			_ = json.NewEncoder(w).Encode(uiSelf(credential))
		case "/v1/servers/factory/saves":
			if r.Header.Get("If-Match") != serverETag {
				t.Error("missing exact server precondition")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set(adminv1.SaveServerETagHeader, serverETag)
			_ = json.NewEncoder(w).Encode(payload)
		default:
			t.Errorf("unexpected API path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	uiProjection(t, config, "first", credential.Token, ca)
	reader := newUIFixtureReader(t, config)
	if _, err := reader.ReadSaveList(context.Background(), "", serverETag); err == nil {
		t.Fatal("empty server accepted")
	}
	if len(calls) != 0 {
		t.Fatal("invalid server contacted the API")
	}
	result, err := reader.ReadSaveList(context.Background(), "factory", serverETag)
	if err != nil || !reflect.DeepEqual(result, payload) {
		t.Fatalf("list = %#v, error = %v", result, err)
	}
	if !reflect.DeepEqual(calls, []string{"/v1/auth/self", "/v1/servers/factory/saves"}) {
		t.Fatalf("API calls = %v", calls)
	}
}
