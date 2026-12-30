// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package savehandoff

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"k8s.io/apimachinery/pkg/util/validation"
)

const (
	Port = "9444"

	ListPath     = "/v1/servers/{name}/saves"
	DownloadPath = ListPath + "/{save}/download"
	UploadPath   = ListPath + "/{save}/upload"
	RemovePath   = ListPath + "/{save}"

	KeyDigestHeader = "X-Arcadectl-Key-Digest"
	PrincipalHeader = "X-Arcadectl-Principal-Id"
	RequestIDHeader = "X-Request-Id"
)

type Action uint8

const (
	List Action = iota + 1
	Download
	Upload
	Remove
)

func (action Action) route(name, save string) (string, string) {
	base := "/v1/servers/" + name + "/saves"
	switch action {
	case List:
		return http.MethodGet, base
	case Download:
		return http.MethodGet, base + "/" + save + "/download"
	case Upload:
		return http.MethodPost, base + "/" + save + "/upload"
	case Remove:
		return http.MethodDelete, base + "/" + save
	default:
		return "", ""
	}
}

// Match recognizes only literal, canonical save routes and installs their path values.
func Match(request *http.Request) (Action, bool) {
	path := request.URL.Path
	if request.RequestURI != (&url.URL{Path: path}).EscapedPath() || request.URL.IsAbs() || request.URL.Host != "" {
		return 0, false
	}
	parts := strings.Split(path, "/")
	if len(parts) < 5 || parts[1] != "v1" || parts[2] != "servers" || parts[4] != "saves" ||
		len(validation.IsDNS1123Subdomain(parts[3])) != 0 {
		return 0, false
	}
	name, save := parts[3], ""
	if len(parts) > 5 {
		save = parts[5]
		if !adminv1.ValidSaveName(save) {
			return 0, false
		}
	}
	for _, action := range []Action{List, Download, Upload, Remove} {
		method, expected := action.route(name, save)
		if request.Method == method && path == expected {
			request.SetPathValue("name", name)
			request.SetPathValue("save", save)
			return action, true
		}
	}
	return 0, false
}

type DialContext func(context.Context, string, string) (net.Conn, error)

type Client struct {
	namespace string
	authority string
	http      *http.Client
}

// NewClient fixes the authority and TLS name to this installation. An optional
// dialer provides trusted connection plumbing for local fixtures.
func NewClient(namespace string, certificate tls.Certificate, trustPEM []byte, dial DialContext) (*Client, error) {
	config, err := ClientTLS(namespace, certificate, trustPEM)
	if err != nil {
		return nil, err
	}
	if dial == nil {
		dial = (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport := &http.Transport{
		DialContext: dial, TLSClientConfig: config, Protocols: protocols,
		DisableCompression: true, TLSHandshakeTimeout: 5 * time.Second,
		IdleConnTimeout: 30 * time.Second, MaxIdleConnsPerHost: 4,
		ExpectContinueTimeout:  time.Second,
		MaxResponseHeaderBytes: 16 << 10,
	}
	return &Client{
		namespace: namespace,
		authority: net.JoinHostPort(config.ServerName, Port),
		http: &http.Client{
			Transport: transport, Timeout: 5 * time.Minute,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (client *Client) Namespace() string { return client.namespace }

// Request carries only the original binding and correlation metadata. The
// digest is derived at the audited API boundary from the original key.
type Request struct {
	Name, Save, IfMatch             string
	KeyDigest, Principal, RequestID string
	Body                            io.Reader
	ContentLength                   int64
}

func (client *Client) Do(ctx context.Context, action Action, input Request) (*http.Response, error) {
	method, path := action.route(input.Name, input.Save)
	if method == "" || len(validation.IsDNS1123Subdomain(input.Name)) != 0 ||
		(action != List && !adminv1.ValidSaveName(input.Save)) {
		return nil, errors.New("invalid save handoff request")
	}
	endpoint := url.URL{Scheme: "https", Host: client.authority, Path: path}
	request, err := http.NewRequestWithContext(ctx, method, endpoint.String(), input.Body)
	if err != nil {
		return nil, err
	}
	request.ContentLength = input.ContentLength
	if action == Upload {
		request.Header.Set("Expect", "100-continue")
	}
	for key, value := range map[string]string{
		"If-Match": input.IfMatch, KeyDigestHeader: input.KeyDigest,
		PrincipalHeader: input.Principal, RequestIDHeader: input.RequestID,
	} {
		if value != "" {
			request.Header.Set(key, value)
		}
	}
	return client.http.Do(request)
}

// NewServer creates the private TLS listener configuration. Serve with ServeTLS
// on the dedicated listener after the controller backend is installed.
func NewServer(namespace string, certificate tls.Certificate, trustPEM []byte, timeout time.Duration, handler http.Handler, reject http.HandlerFunc) (*http.Server, error) {
	config, err := ServerTLS(namespace, certificate, trustPEM)
	if err != nil {
		return nil, err
	}
	if handler == nil || reject == nil {
		return nil, errors.New("missing save handoff handler")
	}
	if timeout <= 0 || timeout > 5*time.Minute {
		return nil, errors.New("invalid save handoff timeout")
	}
	name, _ := ServiceDNSName(namespace)
	authority := net.JoinHostPort(name, Port)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &http.Server{
		Addr: ":" + Port, TLSConfig: config, Protocols: protocols,
		// These listener deadlines also cover rejection and net/http's final body drain and flush.
		ReadTimeout: timeout, WriteTimeout: timeout + 10*time.Second,
		ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: 16 << 10, DisableGeneralOptionsHandler: true,
		Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if request.TLS == nil || request.TLS.NegotiatedProtocol != "http/1.1" ||
				request.Proto != "HTTP/1.1" || request.Host != authority {
				reject(writer, request)
				return
			}
			handler.ServeHTTP(writer, request)
		}),
	}, nil
}
