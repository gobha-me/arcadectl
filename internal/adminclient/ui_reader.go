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

// UIReader reads only the two UI lists through the existing admin client transport.
type UIReader struct {
	config    ContextConfig
	namespace string
	serial    chan struct{}

	client *Client
	caHash [sha256.Size]byte
}

// NewUIReader takes the API identity and projected file paths from trusted deployment
// settings. It validates their contents on each read so rotation needs no restart.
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

// Read returns one list from a fixed UI route. Credential observations and
// upstream calls are serialized so an older bearer cannot be sent after a new
// one has been observed.
func (r *UIReader) Read(ctx context.Context, path string, out any) (string, error) {
	route, ok := fixedRoute(http.MethodGet, path)
	if ctx == nil || !ok || (path != "/v1/servers" && path != "/v1/operations") || !destinationMatches(route.ResponseSchema, out) {
		return "", problem("invalid_request")
	}
	select {
	case r.serial <- struct{}{}:
		defer func() { <-r.serial }()
	case <-ctx.Done():
		return "", requestFailure(ctx.Err(), false)
	}
	if err := ctx.Err(); err != nil {
		return "", requestFailure(err, false)
	}

	if err := r.refresh(ctx); err != nil {
		return "", err
	}
	etag, err := r.client.Read(ctx, path, out)
	if unauthorized(err) {
		r.discard()
		return "", ErrUICredentialUpdating
	}
	var apiError *Error
	if errors.As(err, &apiError) && apiError.Code == "credential_expired" {
		return "", ErrUICredentialUpdating
	}
	return etag, err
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
