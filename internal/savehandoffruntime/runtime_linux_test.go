// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package savehandoffruntime

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	arcadev1 "github.com/gobha-me/arcadectl/api/v1alpha1"
	"github.com/gobha-me/arcadectl/internal/adminauth"
	"github.com/gobha-me/arcadectl/internal/apiserver"
	"github.com/gobha-me/arcadectl/internal/controller"
	"github.com/gobha-me/arcadectl/internal/operations"
	"github.com/gobha-me/arcadectl/internal/privatefs"
	"github.com/gobha-me/arcadectl/internal/savehandoff"
	"github.com/gobha-me/arcadectl/internal/saveworker"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	namespace = "fixture"
	saveName  = "world save.zip"
	serverTag = `"server:original-server:7"`
	savePath  = "/v1/servers/game/saves"
	archive   = "PK\x03\x04synthetic-private-payload"
	token     = "synthetic-admin-token"
)

type fixtureReader struct{ client.Reader }

func (fixtureReader) Get(_ context.Context, key client.ObjectKey, object client.Object, _ ...client.GetOption) error {
	if key.Namespace != namespace || key.Name != "game" {
		return errors.New("unknown fixture server")
	}
	object.(*arcadev1.GameServer).ObjectMeta = metav1.ObjectMeta{Namespace: namespace, Name: "game", UID: "original-server", Generation: 7}
	return nil
}

type fixtureAuth struct{}

func (fixtureAuth) Authenticate(_ context.Context, bearer string) (adminauth.Principal, error) {
	if bearer != token {
		return adminauth.Principal{}, errors.New("invalid fixture token")
	}
	return adminauth.Principal{ID: "admin", CredentialID: "fixture-credential-id",
		Roles: []adminauth.Role{adminauth.RoleAdministrator}, ExpiresAt: time.Now().Add(time.Hour)}, nil
}

func fixtureGrant(operation string) controller.StoppedSaveGrant {
	return controller.StoppedSaveGrant{
		Claim: saveworker.StoppedSaveClaim{Operation: operation, Namespace: namespace, ServerName: "game", ServerUID: "original-server",
			Generation: 7, ClaimName: "original-claim", ClaimUID: "claim-uid", LeaseUID: "lease-uid", Fence: "fence"},
		DataIdentity: "data", PVName: "original-volume", PVUID: "volume-uid",
		CSIDriver: "fixture-driver", CSIVolumeHandle: "volume-handle",
	}
}

func fixtureTransport(t *testing.T, dir string, timeout time.Duration, release func() error, resolve SaveHandoffResolver) (*savehandoff.Client, *http.Client, string) {
	t.Helper()
	reader := apiserver.SaveReadSource{Reader: fixtureReader{}, Pin: func(_ context.Context, identity apiserver.SaveReadIdentity) (apiserver.PinnedSaveRead, error) {
		root, err := os.OpenRoot(dir)
		if err != nil {
			return apiserver.PinnedSaveRead{}, err
		}
		closeSnapshot := root.Close
		if release != nil {
			closeSnapshot = func() error { return errors.Join(root.Close(), release()) }
		}
		return apiserver.PinnedSaveRead{
			Identity: identity, Root: root, Release: closeSnapshot,
			Provenance: func(_ context.Context, name string) (saveworker.FrozenSaveSelection, error) {
				if name != "retained.zip" {
					return saveworker.FrozenSaveSelection{}, errors.New("archive provenance unavailable")
				}
				return saveworker.FrozenSaveSelection{Name: name, Origin: saveworker.PreexistingSaveOrigin}, nil
			},
		}, nil
	}}
	backend, err := NewSaveHandoffBackend(reader, resolve, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	trust, leaf := fixtureCertificates(t)
	dns, _ := savehandoff.ServiceDNSName(namespace)
	identity, _ := savehandoff.APIIdentity(namespace)
	wrong, _ := savehandoff.APIIdentity("other")
	server, err := apiserver.NewSaveHandoffServer(namespace, leaf(dns, "", x509.ExtKeyUsageServerAuth), trust, backend, timeout)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	connect := func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", listener.Addr().String())
	}
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Log("loopback unavailable; testing TLS and HTTP over in-memory connections")
		pipe := &fixtureListener{connections: make(chan net.Conn), closed: make(chan struct{})}
		listener, connect = pipe, pipe.dial
	} else if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	go func() { _ = server.ServeTLS(listener, "", "") }()
	authority := net.JoinHostPort(dns, savehandoff.Port)
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != authority {
			return nil, errors.New("unexpected fixture destination")
		}
		return connect(ctx)
	}
	apiCert := leaf("", identity, x509.ExtKeyUsageClientAuth)
	handoff, err := savehandoff.NewClient(namespace, apiCert, trust, dial)
	if err != nil {
		t.Fatal(err)
	}
	wrongPeer, err := savehandoff.NewClient(namespace, leaf("", wrong, x509.ExtKeyUsageClientAuth), trust, dial)
	if err != nil {
		t.Fatal(err)
	}
	if response, err := wrongPeer.Do(t.Context(), savehandoff.List, savehandoff.Request{Name: "game"}); err == nil {
		response.Body.Close()
		t.Fatal("wrong mTLS peer accepted")
	}
	cfg, err := savehandoff.ClientTLS(namespace, apiCert, trust)
	if err != nil {
		t.Fatal(err)
	}
	raw := &http.Client{
		Transport:     &http.Transport{DialContext: dial, TLSClientConfig: cfg},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       5 * time.Second,
	}
	t.Cleanup(raw.CloseIdleConnections)
	return handoff, raw, "https://" + authority
}

func fixtureCertificates(t *testing.T) ([]byte, func(string, string, x509.ExtKeyUsage) tls.Certificate) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageCertSign}
	encoded, err := x509.CreateCertificate(rand.Reader, ca, ca, public, key)
	if err != nil {
		t.Fatal(err)
	}
	serial := int64(1)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: encoded}), func(dns, identity string, usage x509.ExtKeyUsage) tls.Certificate {
		serial++
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		peer := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		if dns != "" {
			peer.DNSNames = []string{dns}
		}
		if identity != "" {
			uri, err := url.Parse(identity)
			if err != nil {
				t.Fatal(err)
			}
			peer.URIs = []*url.URL{uri}
		}
		leaf, err := x509.CreateCertificate(rand.Reader, peer, ca, public, key)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{leaf}, PrivateKey: private}
	}
}

func TestPrivateSaveHandoffRoundTrip(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := root.WriteFile("retained.zip", []byte(archive), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := privatefs.Open(filepath.Join(t.TempDir(), "receipts"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var resolved, released atomic.Int32
	handoff, raw, base := fixtureTransport(t, dir, 30*time.Second, nil, func(_ context.Context, action apiserver.Action, intent apiserver.SaveMutationRequest) (*SaveHandoffWork, error) {
		resolved.Add(1)
		if intent.Namespace != namespace || intent.ServerName != "game" || intent.Principal.ID != "admin" ||
			intent.Principal.CredentialID != "" || intent.ExpectedServer.UID != "original-server" ||
			intent.ExpectedServer.Generation != 7 || len(intent.RequestID) != 32 {
			return nil, errors.New("unexpected fixture intent")
		}
		grant := fixtureGrant(intent.OperationID)
		work := &SaveHandoffWork{
			Grant:          grant,
			ObserveStopped: func(context.Context) (controller.StoppedSaveGrant, error) { return grant, nil },
			Cleanup: func(context.Context) (SaveHandoffCleanup, error) {
				return SaveHandoffCleanup{Grant: grant, WorkerGone: true, VolumeDetached: true}, nil
			},
			Release: func(context.Context, controller.StoppedSaveGrant) error { released.Add(1); return nil },
		}
		if action == apiserver.ActionSaveUpload {
			upload := apiserver.ResolvedSaveUpload{Resolution: apiserver.SaveUploadFresh, Claim: grant.Claim,
				Saves: root, Recorder: saveworker.NewLocalUploadCompletionRecorder(store),
				Observe: func(context.Context) (saveworker.StoppedSaveClaim, error) { return grant.Claim, nil }}
			work.Upload = upload.Upload
		} else {
			work.Remove = func(_ context.Context, request apiserver.SaveMutationRequest) error {
				return root.Remove(request.SaveName)
			}
		}
		return work, nil
	})
	var audit bytes.Buffer
	api, err := apiserver.New(apiserver.Config{Namespace: namespace, Authenticator: fixtureAuth{},
		Authorizer: apiserver.AdministratorAuthorizer{}, Audit: apiserver.NewJSONAudit(&audit)})
	if err != nil {
		t.Fatal(err)
	}
	if err := api.RegisterSaveHandoff(handoff); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path, body, want string
		status                   int
	}{
		{"POST", savePath + "/world%20save.zip/upload", archive, "operationID", 202},
		{"GET", savePath, "", saveName, 200},
		{"GET", savePath + "/retained.zip/download", "", archive, 200},
		{"DELETE", savePath + "/world%20save.zip", "", "operationID", 202},
	} {
		var body io.Reader
		if tc.body != "" {
			body = strings.NewReader(tc.body)
		}
		request := httptest.NewRequest(tc.method, tc.path, body)
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("If-Match", serverTag)
		request.Header.Set("Idempotency-Key", "original-secret-key-"+tc.method)
		w := httptest.NewRecorder()
		api.ServeHTTP(w, request)
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.want) {
			t.Fatalf("%s %s: got %d %q", tc.method, tc.path, w.Code, w.Body.String())
		}
		if tc.method == http.MethodPost {
			if body, err := root.ReadFile(saveName); err != nil || string(body) != archive {
				t.Fatalf("uploaded archive mismatch: %v", err)
			}
		}
	}
	if _, err := root.Stat(saveName); !os.IsNotExist(err) || resolved.Load() != 2 || released.Load() != 2 {
		t.Fatalf("unexpected final save or fence state: %v, %d resolutions, %d releases", err, resolved.Load(), released.Load())
	}
	for _, fragment := range []string{`"action":"save.upload"`, `"action":"save.remove"`, `"credentialId":"fixture-credential-id"`} {
		if !strings.Contains(audit.String(), fragment) {
			t.Fatalf("missing audit field %s", fragment)
		}
	}
	if strings.Count(audit.String(), `"phase":"intent"`) != 2 || strings.Count(audit.String(), `"phase":"outcome"`) != 4 {
		t.Fatalf("unexpected audit records: %s", &audit)
	}
	for _, line := range bytes.Split(bytes.TrimSpace(audit.Bytes()), []byte("\n")) {
		var event apiserver.AuditEvent
		if err := json.Unmarshal(line, &event); err != nil || (event.Action == apiserver.ActionSaveDownload && event.Outcome != "succeeded") {
			t.Fatalf("unexpected audit event %s: %v", line, err)
		}
	}
	for _, secret := range []string{token, archive, saveName, "original-secret-key-"} {
		if strings.Contains(audit.String(), secret) {
			t.Fatal("audit contains unsanitized request material")
		}
	}

	for _, tc := range []struct{ method, path, host string }{
		{"GET", "/v1/auth/self", ""},
		{"GET", savePath + "?other=true", ""},
		{"POST", savePath + "/../saves/world.zip/upload", ""},
		{"GET", "/v1/servers/%67ame/saves", ""},
		{"GET", savePath, "other.fixture.svc:" + savehandoff.Port},
		{"HEAD", savePath, ""},
		{"OPTIONS", "*", ""},
	} {
		address := base + tc.path
		if tc.path == "*" {
			address = base
		}
		req, err := http.NewRequestWithContext(t.Context(), tc.method, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		if tc.path == "*" {
			req.URL.Path = "*"
		}
		if tc.host != "" {
			req.Host = tc.host
		}
		response, err := raw.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != 404 || (tc.method != "HEAD" && !strings.Contains(string(body), "not_found")) {
			t.Fatalf("invalid route %s returned %d %q", tc.path, response.StatusCode, body)
		}
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, base+savePath+"/world.zip/upload", strings.NewReader("small"))
	req.Header.Set("If-Match", serverTag)
	req.Header.Set("X-Arcadectl-Stopped", "true")
	req.Header.Set("X-Arcadectl-Volume", "caller-volume")
	response, err := raw.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest || resolved.Load() != 2 {
		t.Fatal("caller storage and stopped declarations granted access")
	}
}

func TestPrivateSaveHandoffDownloadAuditsSnapshotReleaseFailure(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "retained.zip"), []byte(archive), 0600); err != nil {
		t.Fatal(err)
	}
	var releases atomic.Int32
	const releaseError = "synthetic snapshot release failure"
	handoff, _, _ := fixtureTransport(t, dir, 3*time.Second, func() error {
		releases.Add(1)
		return errors.New(releaseError)
	}, func(context.Context, apiserver.Action, apiserver.SaveMutationRequest) (*SaveHandoffWork, error) {
		return nil, errors.New("unexpected mutation")
	})
	var audit bytes.Buffer
	api, err := apiserver.New(apiserver.Config{Namespace: namespace, Authenticator: fixtureAuth{},
		Authorizer: apiserver.AdministratorAuthorizer{}, Audit: apiserver.NewJSONAudit(&audit)})
	if err != nil {
		t.Fatal(err)
	}
	if err := api.RegisterSaveHandoff(handoff); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, savePath+"/retained.zip/download", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("If-Match", serverTag)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, request)
	response := w.Result()
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || w.Body.String() != archive || response.ContentLength != int64(len(archive)) ||
		response.Header.Get(adminv1.SaveServerETagHeader) != serverTag || response.Header.Get("Content-Type") != "application/zip" ||
		response.Header.Get("Content-Disposition") != "attachment; filename=retained.zip" || releases.Load() != 1 {
		t.Fatalf("expected a complete public archive and one release: %d %v %q, %d releases", response.StatusCode, response.Header, w.Body, releases.Load())
	}
	if response.Header.Get("Trailer") != "" || len(response.Trailer) != 0 ||
		response.Header.Get("X-Arcadectl-Download-Outcome") != "" || response.Header.Get("X-Arcadectl-Download-Length") != "" {
		t.Fatalf("private download framing reached the public response: %v %v", response.Header, response.Trailer)
	}
	var event apiserver.AuditEvent
	if strings.Contains(audit.String(), releaseError) || json.Unmarshal(audit.Bytes(), &event) != nil ||
		event.Action != apiserver.ActionSaveDownload || event.Outcome != "unavailable" || event.Status != http.StatusOK {
		t.Fatalf("unexpected audit for committed download: %s", &audit)
	}
}

func TestPrivateSaveHandoffBoundsUnreadRejectedBodies(t *testing.T) {
	const timeout = 200 * time.Millisecond
	var resolved atomic.Bool
	_, raw, base := fixtureTransport(t, t.TempDir(), timeout, nil, func(context.Context, apiserver.Action, apiserver.SaveMutationRequest) (*SaveHandoffWork, error) {
		resolved.Store(true)
		return nil, errors.New("unexpected mutation")
	})
	transport := raw.Transport.(*http.Transport)
	authority := strings.TrimPrefix(base, "https://")
	for _, tc := range []struct {
		name, host, path, headers string
		status                    int
	}{
		{"authority", "other.fixture.svc:" + savehandoff.Port, savePath + "/world.zip/upload", "", http.StatusNotFound},
		{"route", authority, "/unmatched", "", http.StatusNotFound},
		{"header", authority, savePath + "/world.zip/upload", "Content-Encoding: gzip\r\n", http.StatusBadRequest},
		{"mutation intent", authority, savePath + "/world.zip/upload", "", http.StatusBadRequest},
		{"expect continue", authority, "/unmatched", "Expect: 100-continue\r\n", http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := transport.DialContext(t.Context(), "tcp", authority)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			peer := tls.Client(conn, transport.TLSClientConfig)
			// Leave a small body unread so HTTP/1.1 attempts to drain it at handler return.
			if _, err := fmt.Fprintf(peer, "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 12\r\n%s\r\n", tc.path, tc.host, tc.headers); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(peer)
			response, err := http.ReadResponse(reader, nil)
			if err != nil {
				t.Fatalf("rejection stalled with an unread body: %v", err)
			}
			defer response.Body.Close()
			if _, err := io.Copy(io.Discard, response.Body); err != nil || response.StatusCode != tc.status {
				t.Fatalf("rejection status %d, want %d, body error %v", response.StatusCode, tc.status, err)
			}
			if response.Close {
				if _, err := reader.ReadByte(); err != io.EOF {
					t.Fatalf("rejected connection did not finish cleanup: %v", err)
				}
			}
		})
	}
	if resolved.Load() {
		t.Fatal("rejected request reached the controller resolver")
	}
}

func TestPrivateSaveHandoffBoundsRejectedWrites(t *testing.T) {
	trust, leaf := fixtureCertificates(t)
	dns, _ := savehandoff.ServiceDNSName(namespace)
	identity, _ := savehandoff.APIIdentity(namespace)
	stub := apiserver.SaveReadSource{}
	backend := apiserver.SaveHandoffBackend{
		List: stub.List, Download: stub.Download,
		Upload: func(context.Context, apiserver.SaveUploadRequest) error { return saveworker.ErrUnconfirmed },
		Remove: func(context.Context, apiserver.SaveMutationRequest) error { return saveworker.ErrUnconfirmed },
	}
	server, err := apiserver.NewSaveHandoffServer(namespace, leaf(dns, "", x509.ExtKeyUsageServerAuth), trust, backend, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if server.WriteTimeout <= 0 {
		t.Fatal("private listener has no response write deadline")
	}
	server.WriteTimeout = 200 * time.Millisecond
	listener := &fixtureListener{connections: make(chan net.Conn), closed: make(chan struct{})}
	t.Cleanup(func() { _ = server.Close() })
	go func() { _ = server.ServeTLS(listener, "", "") }()
	config, err := savehandoff.ClientTLS(namespace, leaf("", identity, x509.ExtKeyUsageClientAuth), trust)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	conn, err := listener.dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	peer := tls.Client(conn, config)
	if _, err := io.WriteString(peer, "GET /unmatched HTTP/1.1\r\nHost: wrong.fixture.svc\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	// Leave the response write blocked until after its deadline. Reading then
	// lets TLS finish closing the connection and must not return response bytes.
	time.Sleep(3 * server.WriteTimeout)
	var first [1]byte
	if n, err := peer.Read(first[:]); n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("stalled rejection returned %d bytes with error %v", n, err)
	}
}

func TestPrivateSaveHandoffCancellationAndTimeout(t *testing.T) {
	for _, expire := range []bool{false, true} {
		name, timeout, want := "disconnect", 5*time.Second, context.Canceled
		if expire {
			name, timeout, want = "deadline", 150*time.Millisecond, context.DeadlineExceeded
		}
		t.Run(name, func(t *testing.T) {
			started := make(chan struct{})
			workerResult := make(chan error, 1)
			cleanupResult := make(chan error, 1)
			var release atomic.Bool
			handoff, _, _ := fixtureTransport(t, t.TempDir(), timeout, nil, func(_ context.Context, _ apiserver.Action, intent apiserver.SaveMutationRequest) (*SaveHandoffWork, error) {
				grant := fixtureGrant(intent.OperationID)
				return &SaveHandoffWork{
					Grant:          grant,
					ObserveStopped: func(context.Context) (controller.StoppedSaveGrant, error) { return grant, nil },
					Remove: func(ctx context.Context, _ apiserver.SaveMutationRequest) error {
						close(started)
						<-ctx.Done()
						workerResult <- ctx.Err()
						return ctx.Err()
					},
					Cleanup: func(ctx context.Context) (SaveHandoffCleanup, error) {
						deadline, ok := ctx.Deadline()
						if !ok || time.Until(deadline) > time.Second || ctx.Err() != nil {
							cleanupResult <- errors.New("cleanup context is canceled or unbounded")
						} else {
							cleanupResult <- nil
						}
						return SaveHandoffCleanup{Grant: grant, WorkerGone: expire, VolumeDetached: !expire}, nil
					},
					Release: func(context.Context, controller.StoppedSaveGrant) error { release.Store(true); return nil },
				}, nil
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			requestDone := make(chan error, 1)
			request := fixtureMutation(t)
			go func() {
				response, err := handoff.Do(ctx, savehandoff.Remove, request)
				if response != nil {
					body, readErr := io.ReadAll(response.Body)
					response.Body.Close()
					if readErr != nil || response.StatusCode != 503 || !strings.Contains(string(body), "commit_unknown") {
						err = errors.New("expected bounded uncertain result")
					}
				}
				requestDone <- err
			}()
			select {
			case <-started:
			case <-time.After(2 * time.Second):
				t.Fatal("worker did not start")
			}
			if !expire {
				cancel()
			}
			select {
			case err := <-workerResult:
				if !errors.Is(err, want) {
					t.Fatalf("worker context: %v, want %v", err, want)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("worker did not observe cancellation")
			}
			select {
			case err := <-cleanupResult:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("cleanup did not run")
			}
			if err := <-requestDone; (!expire && !errors.Is(err, context.Canceled)) || (expire && err != nil) {
				t.Fatalf("client received %v", err)
			}
			if release.Load() {
				t.Fatal("released an unresolved worker or attachment fence")
			}
		})
	}
}

func fixtureMutation(t *testing.T) savehandoff.Request {
	t.Helper()
	digest, err := operations.KeyDigest(namespace, "admin", "synthetic-private-request")
	if err != nil {
		t.Fatal(err)
	}
	return savehandoff.Request{Name: "game", Save: saveName, IfMatch: serverTag, KeyDigest: digest,
		Principal: "admin", RequestID: "0123456789abcdef0123456789abcdef"}
}

type zeroStream struct{}

func (zeroStream) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestPrivateSaveHandoffIngressLimit(t *testing.T) {
	var resolved atomic.Int32
	began := make(chan struct{}, 1)
	handoff, _, _ := fixtureTransport(t, t.TempDir(), 30*time.Second, nil, func(_ context.Context, _ apiserver.Action, intent apiserver.SaveMutationRequest) (*SaveHandoffWork, error) {
		resolved.Add(1)
		grant := fixtureGrant(intent.OperationID)
		return &SaveHandoffWork{
			Grant:          grant,
			ObserveStopped: func(context.Context) (controller.StoppedSaveGrant, error) { return grant, nil },
			Upload: func(_ context.Context, request apiserver.SaveUploadRequest) error {
				var prefix [1]byte
				if _, err := io.ReadFull(request.Body, prefix[:]); err != nil {
					return err
				}
				began <- struct{}{}
				_, err := io.Copy(io.Discard, request.Body)
				return err
			},
			Cleanup: func(context.Context) (SaveHandoffCleanup, error) {
				return SaveHandoffCleanup{Grant: grant, WorkerGone: true, VolumeDetached: true}, nil
			},
			Release: func(context.Context, controller.StoppedSaveGrant) error { return nil },
		}, nil
	})
	check := func(response *http.Response, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		body, readErr := io.ReadAll(response.Body)
		response.Body.Close()
		if readErr != nil || response.StatusCode != 413 || !strings.Contains(string(body), "save_too_large") {
			t.Fatalf("expected bounded 413: %d %s (%v)", response.StatusCode, body, readErr)
		}
	}
	request := fixtureMutation(t)
	request.ContentLength = adminv1.MaxSaveUploadBytes + 1
	request.Body = io.LimitReader(zeroStream{}, request.ContentLength)
	check(handoff.Do(t.Context(), savehandoff.Upload, request))
	if resolved.Load() != 0 {
		t.Fatal("oversized Content-Length reached controller resolver")
	}

	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	request.ContentLength = -1
	request.Body = reader
	responseDone := make(chan *http.Response, 1)
	errorDone := make(chan error, 1)
	go func() {
		response, err := handoff.Do(t.Context(), savehandoff.Upload, request)
		responseDone <- response
		errorDone <- err
	}()
	feedDone := make(chan error, 1)
	go func() {
		_, err := writer.Write(make([]byte, 8<<10))
		feedDone <- err
	}()
	select {
	case <-began:
	case <-time.After(3 * time.Second):
		t.Fatal("upload was not streamed before the producer finished")
	}
	if err := <-feedDone; err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = io.Copy(writer, io.LimitReader(zeroStream{}, adminv1.MaxSaveUploadBytes+1-(8<<10)))
		_ = writer.Close()
	}()
	check(<-responseDone, <-errorDone)
	if resolved.Load() != 1 {
		t.Fatalf("got %d resolutions for one streamed request", resolved.Load())
	}
}

func TestPublicSaveHandoffChunkedUploadLimitWithUnconfirmedCleanup(t *testing.T) {
	var resolved, released atomic.Int32
	cleaned := make(chan struct{}, 1)
	handoff, _, _ := fixtureTransport(t, t.TempDir(), 30*time.Second, nil, func(_ context.Context, _ apiserver.Action, intent apiserver.SaveMutationRequest) (*SaveHandoffWork, error) {
		resolved.Add(1)
		grant := fixtureGrant(intent.OperationID)
		return &SaveHandoffWork{
			Grant:          grant,
			ObserveStopped: func(context.Context) (controller.StoppedSaveGrant, error) { return grant, nil },
			Upload: func(_ context.Context, request apiserver.SaveUploadRequest) error {
				_, err := io.Copy(io.Discard, request.Body)
				return err
			},
			Cleanup: func(context.Context) (SaveHandoffCleanup, error) {
				cleaned <- struct{}{}
				return SaveHandoffCleanup{Grant: grant, WorkerGone: true}, nil
			},
			Release: func(context.Context, controller.StoppedSaveGrant) error { released.Add(1); return nil },
		}, nil
	})
	api, err := apiserver.New(apiserver.Config{Namespace: namespace, Authenticator: fixtureAuth{},
		Authorizer: apiserver.AdministratorAuthorizer{}, Audit: apiserver.NewJSONAudit(io.Discard)})
	if err != nil {
		t.Fatal(err)
	}
	if err := api.RegisterSaveHandoff(handoff); err != nil {
		t.Fatal(err)
	}
	const key = "synthetic-public-oversize-upload"
	operation, err := operations.ReceiptName(namespace, "admin", key)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, code, operationID string
		length, wantUnread      int64
		status                  int
	}{
		{"known length", "save_too_large", "", adminv1.MaxSaveUploadBytes + 2, adminv1.MaxSaveUploadBytes + 2, http.StatusRequestEntityTooLarge},
		{"chunked", "commit_unknown", operation, -1, 1, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := &io.LimitedReader{R: zeroStream{}, N: adminv1.MaxSaveUploadBytes + 2}
			request := httptest.NewRequest(http.MethodPost, savePath+"/world.zip/upload", body)
			request.ContentLength = tc.length
			if tc.length == -1 {
				request.TransferEncoding = []string{"chunked"}
			}
			request.Header.Set("Authorization", "Bearer "+token)
			request.Header.Set("If-Match", serverTag)
			request.Header.Set("Idempotency-Key", key)
			w := httptest.NewRecorder()
			api.ServeHTTP(w, request)
			var failure adminv1.Error
			if err := json.Unmarshal(w.Body.Bytes(), &failure); err != nil || w.Code != tc.status ||
				failure.Code != tc.code || failure.OperationID != tc.operationID || body.N != tc.wantUnread {
				t.Fatalf("status %d, body %s, %d unread bytes, decode error %v", w.Code, w.Body, body.N, err)
			}
			if tc.length >= 0 && resolved.Load() != 0 {
				t.Fatal("known oversized request reached the controller")
			}
		})
	}
	select {
	case <-cleaned:
	case <-time.After(2 * time.Second):
		t.Fatal("controller did not attempt cleanup")
	}
	if resolved.Load() != 1 || released.Load() != 0 {
		t.Fatalf("expected controller to retain the fence: %d resolutions, %d releases", resolved.Load(), released.Load())
	}
}

type fixtureListener struct {
	connections chan net.Conn
	closed      chan struct{}
	closeOnce   sync.Once
}

func (l *fixtureListener) Accept() (net.Conn, error) {
	select {
	case connection := <-l.connections:
		return connection, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *fixtureListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func (*fixtureListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

func (l *fixtureListener) dial(ctx context.Context) (net.Conn, error) {
	local, remote := net.Pipe()
	select {
	case l.connections <- remote:
		return local, nil
	case <-l.closed:
	case <-ctx.Done():
	}
	_ = local.Close()
	_ = remote.Close()
	return nil, net.ErrClosed
}

func TestSaveHandoffGrantAndCleanupMustMatchOriginal(t *testing.T) {
	for _, tc := range []struct {
		name        string
		change      func(*controller.StoppedSaveGrant)
		observing   bool
		wantWork    bool
		wantRelease bool
	}{
		{"replacement backing volume", func(g *controller.StoppedSaveGrant) { g.PVUID = "replacement" }, true, false, true},
		{"replacement cleanup lease", func(g *controller.StoppedSaveGrant) { g.Claim.LeaseUID = "replacement" }, false, true, false},
		{"replacement cleanup CSI handle", func(g *controller.StoppedSaveGrant) { g.CSIVolumeHandle = "replacement" }, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			grant := fixtureGrant("original-operation")
			observed, cleaned := grant, grant
			if tc.observing {
				tc.change(&observed)
			} else {
				tc.change(&cleaned)
			}
			var ran, released bool
			resolve := func(context.Context, apiserver.Action, apiserver.SaveMutationRequest) (*SaveHandoffWork, error) {
				return &SaveHandoffWork{
					Grant:          grant,
					ObserveStopped: func(context.Context) (controller.StoppedSaveGrant, error) { return observed, nil },
					Remove:         func(context.Context, apiserver.SaveMutationRequest) error { ran = true; return nil },
					Cleanup: func(context.Context) (SaveHandoffCleanup, error) {
						return SaveHandoffCleanup{Grant: cleaned, WorkerGone: true, VolumeDetached: true}, nil
					},
					Release: func(context.Context, controller.StoppedSaveGrant) error { released = true; return nil },
				}, nil
			}
			intent := apiserver.SaveMutationRequest{Namespace: namespace, ServerName: "game", OperationID: grant.Claim.Operation,
				ExpectedServer: operations.Precondition{Kind: "server", UID: "original-server", Generation: 7}}
			err := executeSaveHandoff(t.Context(), resolve, time.Second, apiserver.ActionSaveRemove, apiserver.SaveUploadRequest{SaveMutationRequest: intent})
			if err == nil || ran != tc.wantWork || released != tc.wantRelease {
				t.Fatalf("err=%v worker=%t release=%t", err, ran, released)
			}
		})
	}
}
