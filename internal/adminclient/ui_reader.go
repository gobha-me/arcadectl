// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package adminclient

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/adminauth"
	"golang.org/x/sys/unix"
)

// ErrUICredentialUpdating describes an unavailable, rejected or expired projected token.
var ErrUICredentialUpdating = errors.New("administrator credential is updating")

// UIReader is the projected-credential client for fixed UI routes.
type UIReader struct {
	config    ContextConfig
	namespace string
	serial    chan struct{}

	client *Client
	caHash [sha256.Size]byte
}

// NewUIReader takes the API identity and projected file paths from trusted deployment
// settings. It validates their contents on each request so rotation needs no restart.
func NewUIReader(config ContextConfig, namespace string) (*UIReader, error) {
	normalized, err := NormalizeContext(config)
	if err != nil {
		return nil, err
	}
	if !labelPattern.MatchString(namespace) {
		return nil, problem("context_unavailable")
	}
	return &UIReader{config: normalized, namespace: namespace, serial: make(chan struct{}, 1)}, nil
}

// Read returns status from a fixed UI route. Credential observations and
// upstream calls are serialized so an older bearer cannot be sent after a new
// one has been observed.
func (r *UIReader) Read(ctx context.Context, path string, out any) (string, error) {
	route, ok := fixedRoute(http.MethodGet, path)
	if !ok || !destinationMatches(route.ResponseSchema, out) {
		return "", problem("invalid_request")
	}
	switch route.Path {
	case "/v1/servers", "/v1/servers/{name}", "/v1/operations", "/v1/operations/{operationID}":
	default:
		return "", problem("invalid_request")
	}
	if err := r.acquire(ctx); err != nil {
		return "", err
	}
	defer r.release()
	etag, err := r.client.Read(ctx, path, out)
	return etag, r.checkedError(err)
}

// ReadSaveList returns archive metadata through the same projected API credential.
func (r *UIReader) ReadSaveList(ctx context.Context, server, etag string) (adminv1.SaveList, error) {
	if !labelPattern.MatchString(server) || !validConditional("/v1/servers/{name}/saves", etag) {
		return adminv1.SaveList{}, problem("invalid_request")
	}
	if err := r.acquire(ctx); err != nil {
		return adminv1.SaveList{}, err
	}
	defer r.release()
	var list adminv1.SaveList
	_, err := r.client.read(ctx, "/v1/servers/"+server+"/saves", &list, Conditional{IfMatch: etag})
	return list, r.checkedError(err)
}

// Submit exposes only the v1 UI mutations and never retries a submission.
func (r *UIReader) Submit(ctx context.Context, path string, body []byte, key string, condition Conditional) (adminv1.Operation, error) {
	route, ok := fixedRoute(http.MethodPost, path)
	if !ok {
		return adminv1.Operation{}, problem("invalid_request")
	}
	switch route.Action {
	case "server.create", "server.start", "server.stop", "server.decommission":
	default:
		return adminv1.Operation{}, problem("invalid_request")
	}
	if err := r.acquire(ctx); err != nil {
		return adminv1.Operation{}, err
	}
	defer r.release()
	operation, err := r.client.Submit(ctx, route.Method, path, body, key, condition)
	return operation, r.checkedError(err)
}

func (r *UIReader) acquire(ctx context.Context) error {
	if ctx == nil {
		return problem("invalid_request")
	}
	select {
	case r.serial <- struct{}{}:
	case <-ctx.Done():
		return requestFailure(ctx.Err(), false)
	}
	if err := ctx.Err(); err != nil {
		r.release()
		return requestFailure(err, false)
	}
	if err := r.refresh(ctx); err != nil {
		r.release()
		return err
	}
	return nil
}

func (r *UIReader) release() { <-r.serial }

func (r *UIReader) checkedError(err error) error {
	var apiError *Error
	if errors.As(err, &apiError) && (apiError.HTTPStatus == http.StatusUnauthorized || apiError.Code == "credential_expired") {
		r.discard()
		if !apiError.Ambiguous {
			return ErrUICredentialUpdating
		}
	}
	return err
}

func (r *UIReader) discard() {
	if r.client != nil {
		r.client.Close()
		r.client = nil
	}
}

func (r *UIReader) refresh(ctx context.Context) error {
	length := base64.RawURLEncoding.EncodedLen(adminauth.GeneratedTokenBytes)
	raw, err := readUIProjection(r.config.CredentialFile, int64(length))
	if err != nil || len(raw) != length {
		r.discard()
		return ErrUICredentialUpdating
	}
	token := string(raw)
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(decoded) != adminauth.GeneratedTokenBytes {
		r.discard()
		return ErrUICredentialUpdating
	}

	ca, err := readUIProjection(r.config.CAFile, 1024*1024)
	if err != nil {
		r.discard()
		return problem("tls_unavailable")
	}
	caHash := sha256.Sum256(ca)
	if r.client != nil && r.client.credential.Token == token && r.caHash == caHash {
		return nil
	}
	r.discard()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return problem("tls_unavailable")
	}
	client := &Client{
		config: r.config, credential: adminauth.ClientCredential{Token: token},
		roots: roots, now: time.Now, uiCredential: true,
	}
	var self adminv1.Self
	if _, err := client.Read(ctx, "/v1/auth/self", &self); err != nil {
		client.Close()
		if unauthorized(err) {
			return ErrUICredentialUpdating
		}
		return err
	}
	if self.PrincipalID != adminauth.AdminPrincipalID || self.Namespace != r.namespace ||
		!adminauth.ValidCredentialID(self.CredentialID) {
		client.Close()
		return problem("context_changed")
	}
	expiry, err := time.Parse(time.RFC3339Nano, self.ExpiresAt)
	if err != nil || !client.now().Before(expiry) {
		client.Close()
		return ErrUICredentialUpdating
	}
	client.credential.CredentialID = self.CredentialID
	client.credential.ExpiresAt = expiry
	client.identity = Identity{PrincipalID: self.PrincipalID, Namespace: self.Namespace}
	client.verified = true
	r.client, r.caHash = client, caHash
	return nil
}

func unauthorized(err error) bool {
	var apiError *Error
	return errors.As(err, &apiError) && apiError.HTTPStatus == http.StatusUnauthorized
}

// readUIProjection follows in-volume Kubernetes projection links and validates
// the opened descriptor. os.Root keeps link resolution inside the mount.
func readUIProjection(path string, limit int64) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, problem("context_unavailable")
	}
	defer root.Close()
	file, err := root.OpenFile(filepath.Base(path), os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, problem("context_unavailable")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, problem("context_unavailable")
	}
	contents, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(contents)) > limit {
		return nil, problem("context_unavailable")
	}
	return contents, nil
}
