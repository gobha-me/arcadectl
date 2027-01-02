// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/adminclient"
)

type browserDownloadFixture struct {
	saveListFixture
	stream func(context.Context, string, string, string, func(int64) io.Writer) error
}

func (fixture browserDownloadFixture) StreamSaveDownload(ctx context.Context, server, save, etag string, open func(int64) io.Writer) error {
	return fixture.stream(ctx, server, save, etag, open)
}

func TestBrowserDownloadUsesAttestedListIdentity(t *testing.T) {
	const server = "factory"
	const save = "world save.zip"
	const tag = "\"server:uid:7\""
	const contents = "example save"
	for _, scenario := range []string{"success", "stale", "interrupted"} {
		t.Run(scenario, func(t *testing.T) {
			calls := 0
			fixture := browserDownloadFixture{
				saveListFixture: saveListFixture{
					readFunc: func(_ context.Context, path string, out any) (string, error) {
						if path != "/v1/servers/factory" {
							t.Errorf("unexpected status path %q", path)
						}
						*out.(*adminv1.Server) = adminv1.Server{Name: server, Game: "factorio"}
						return tag, nil
					},
					saves: func(_ context.Context, name, etag string) (adminv1.SaveList, error) {
						if name != server || etag != tag {
							t.Errorf("unbound save list")
						}
						return adminv1.SaveList{Version: "v1", Items: []adminv1.SaveListItem{{Name: save, Bytes: int64(len(contents))}}}, nil
					},
				},
				stream: func(_ context.Context, name, filename, etag string, open func(int64) io.Writer) error {
					calls++
					if name != server || filename != save || etag != tag {
						t.Errorf("unbound archive download")
					}
					if scenario == "stale" {
						return &adminclient.Error{HTTPStatus: http.StatusPreconditionFailed, Code: "fixture-internal"}
					}
					dst := open(int64(len(contents)))
					if scenario == "interrupted" {
						_, _ = io.WriteString(dst, "example")
						return errors.New("fixture-internal")
					}
					_, err := io.WriteString(dst, contents)
					return err
				},
			}
			handler := testHandler(t, fixture, "example.com")
			page := httptest.NewRecorder()
			handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/servers/factory", nil))
			href := regexp.MustCompile("href=\"(/downloads/[A-Za-z0-9_-]+)\"").FindStringSubmatch(page.Body.String())
			if len(href) != 2 {
				t.Fatal("missing download link")
			}
			cookies := page.Result().Cookies()
			if len(cookies) != 1 {
				t.Fatalf("form cookie count %d", len(cookies))
			}

			for _, tc := range []struct {
				method string
				cookie bool
				status int
			}{
				{http.MethodHead, true, http.StatusMethodNotAllowed},
				{http.MethodGet, false, http.StatusNotFound},
			} {
				request := httptest.NewRequest(tc.method, href[1], nil)
				if tc.cookie {
					request.AddCookie(cookies[0])
				}
				result := httptest.NewRecorder()
				handler.ServeHTTP(result, request)
				if result.Code != tc.status || calls != 0 {
					t.Fatalf("invalid download status %d, calls %d", result.Code, calls)
				}
			}
			result := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, href[1], nil)
			request.AddCookie(cookies[0])
			if scenario == "interrupted" {
				defer func() {
					if got := recover(); got != http.ErrAbortHandler {
						t.Fatalf("stream abort = %v", got)
					}
					if result.Body.String() != "example" {
						t.Fatalf("partial archive = %q", result.Body.String())
					}
				}()
			}
			handler.ServeHTTP(result, request)
			switch scenario {
			case "success":
				if result.Code != http.StatusOK || result.Body.String() != contents ||
					result.Header().Get("Content-Type") != "application/zip" ||
					!strings.Contains(result.Header().Get("Content-Disposition"), save) {
					t.Fatalf("unexpected archive %d, %q, %v", result.Code, result.Body.String(), result.Header())
				}
			case "stale":
				if result.Code != http.StatusPreconditionFailed || strings.Contains(result.Body.String(), "fixture-internal") ||
					result.Header().Get("Content-Disposition") != "" {
					t.Fatalf("unexpected stale response %d, %q", result.Code, result.Body.String())
				}
			}
			if calls != 1 {
				t.Fatalf("stream called %d times", calls)
			}
		})
	}
}
