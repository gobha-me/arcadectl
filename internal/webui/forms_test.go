// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package webui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/adminclient"
	"golang.org/x/net/html"
)

const uiTestHost = "ui.example.test:8080"

var uiTestReceipt = "ao-" + strings.Repeat("a", 52)

type formFixture struct {
	readFunc
	submit func(string, []byte, string, adminclient.Conditional) (adminv1.Operation, error)
}

func (f formFixture) Submit(_ context.Context, path string, body []byte, key string, c adminclient.Conditional) (adminv1.Operation, error) {
	return f.submit(path, body, key, c)
}

func loadForm(t *testing.T, handler http.Handler, page, action string, cookie *http.Cookie) (string, *http.Cookie) {
	t.Helper()
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "http://"+uiTestHost+page, nil)
	if cookie != nil {
		request.AddCookie(cookie)
	}
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("form page status = %d", response.Code)
	}
	if cookie == nil {
		cookies := response.Result().Cookies()
		if len(cookies) != 1 || !cookies[0].HttpOnly ||
			cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].Domain != "" || cookies[0].Path != "/" {
			t.Fatal("expected a host-only form session cookie")
		}
		cookie = cookies[0]
	}
	return extractForm(t, response.Body.String(), action), cookie
}

func extractForm(t *testing.T, body, action string) string {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for _, form := range elements(doc, "form") {
		if attribute(form, "action") == "/actions/"+action && attribute(form, "method") == "post" {
			for _, input := range elements(form, "input") {
				if attribute(input, "name") == "form" && attribute(input, "type") == "hidden" && attribute(input, "value") != "" {
					return attribute(input, "value")
				}
			}
		}
	}
	t.Fatalf("missing %s form", action)
	return ""
}

func formPost(action, body string, cookie *http.Cookie) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "/actions/"+action, strings.NewReader(body))
	request.Host = uiTestHost
	request.Header.Set("Origin", "http://"+uiTestHost)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookie != nil {
		request.AddCookie(cookie)
	}
	return request
}

func TestV1FormsSubmitFixedDurableRequests(t *testing.T) {
	for _, tc := range []struct {
		action, page, apiPath, desired string
		fields                         url.Values
	}{
		{"create", "/", "/v1/servers", "", url.Values{"name": {"factory"}}},
		{"start", "/servers/factory", "/v1/servers/factory/start", "Stopped", url.Values{}},
		{"stop", "/servers/factory", "/v1/servers/factory/stop", "Running", url.Values{}},
		{"delete", "/servers/factory", "/v1/servers/factory/decommission", "Running", url.Values{"confirm": {"factory"}}},
	} {
		t.Run(tc.action, func(t *testing.T) {
			const etag = `"server:original-uid:7"`
			var priorKey string
			reads, submits := 0, 0
			handler := testHandler(t, formFixture{
				readFunc: func(_ context.Context, path string, out any) (string, error) {
					reads++
					switch path {
					case "/v1/servers":
						return "", nil
					case "/v1/servers/factory":
						*out.(*adminv1.Server) = adminv1.Server{Name: "factory", Game: "factorio", DesiredState: tc.desired}
						return etag, nil
					case "/v1/operations/" + uiTestReceipt:
						*out.(*adminv1.Operation) = adminv1.Operation{OperationID: uiTestReceipt, Phase: "Pending"}
						return "", nil
					default:
						t.Fatalf("unexpected read %q", path)
						return "", nil
					}
				},
				submit: func(path string, body []byte, key string, c adminclient.Conditional) (adminv1.Operation, error) {
					submits++
					if path != tc.apiPath || key == "" || key == "browser-key" || (priorKey != "" && key != priorKey) {
						t.Fatalf("incorrect mutation route or replay key")
					}
					priorKey = key
					if tc.action == "create" {
						var create adminv1.CreateRequest
						if err := json.Unmarshal(body, &create); err != nil {
							t.Fatal(err)
						}
						if c != (adminclient.Conditional{IfNoneMatch: true}) ||
							create.Name != "factory" || create.Game != "factorio" || create.DesiredState != "Running" ||
							create.Version != "v1" || create.Image != (adminv1.Image{Version: "2.0.76"}) ||
							create.Compute != (adminv1.Compute{CPURequest: "100m", CPULimit: "1", MemoryRequest: "256Mi", MemoryLimit: "1Gi"}) ||
							create.Storage.Size != "1Gi" || create.Storage.StorageClassName != nil ||
							string(create.Settings) != `{"name":"factory","visibility":"lan"}` || create.RetainedWorld != nil {
							t.Fatal("create request differs from the built-in preset")
						}
					} else if c != (adminclient.Conditional{IfMatch: etag}) || string(body) != `{"version":"v1"}` {
						t.Fatal("unexpected lifecycle request or precondition")
					}
					return adminv1.Operation{OperationID: uiTestReceipt}, nil
				},
			}, uiTestHost)

			token, cookie := loadForm(t, handler, tc.page, tc.action, nil)
			tc.fields.Set("form", token)
			for range 2 {
				response := httptest.NewRecorder()
				request := formPost(tc.action, tc.fields.Encode(), cookie)
				request.Header.Set("If-Match", `"server:browser-uid:8"`)
				request.Header.Set("If-None-Match", `"browser-condition"`)
				request.Header.Set("Idempotency-Key", "browser-key")
				handler.ServeHTTP(response, request)
				if response.Code != 303 || response.Header().Get("Location") != "/operations/"+uiTestReceipt {
					t.Fatalf("submission response = %d", response.Code)
				}
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest("GET", "http://"+uiTestHost+"/operations/"+uiTestReceipt, nil))
			if response.Code != 200 || !strings.Contains(response.Body.String(), "Pending") || reads != 2 || submits != 2 {
				t.Fatalf("receipt response = %d, reads = %d, submissions = %d", response.Code, reads, submits)
			}
		})
	}
}

func TestV1FormRejectionsDoNotTouchAPI(t *testing.T) {
	reads := 0
	handler := testHandler(t, formFixture{
		readFunc: func(_ context.Context, path string, out any) (string, error) {
			reads++
			if path == "/v1/servers/factory" {
				*out.(*adminv1.Server) = adminv1.Server{Name: "factory", Game: "factorio", DesiredState: "Running"}
				return `"server:uid:7"`, nil
			}
			return "", nil
		},
		submit: func(_ string, _ []byte, _ string, _ adminclient.Conditional) (adminv1.Operation, error) {
			t.Fatal("rejected form reached upstream")
			return adminv1.Operation{}, nil
		},
	}, uiTestHost)
	token, cookie := loadForm(t, handler, "/", "create", nil)
	other, otherCookie := loadForm(t, handler, "/", "create", nil)
	deleteToken, _ := loadForm(t, handler, "/servers/factory", "delete", cookie)
	expired := handler.(*uiHandler).sealForm(cookie.Value, formIntent{Action: "create", Expires: time.Now().Add(-time.Second).Unix()})
	before := reads
	create := "name=factory&form=" + token
	for _, tc := range []struct {
		name, action, body string
		alter              func(*http.Request)
		status             int
	}{
		{"no origin", "create", create, func(r *http.Request) { r.Header.Del("Origin") }, 403},
		{"null origin", "create", create, func(r *http.Request) { r.Header.Set("Origin", "null") }, 403},
		{"foreign origin", "create", create, func(r *http.Request) { r.Header.Set("Origin", "http://foreign.example.test") }, 403},
		{"wrong scheme", "create", create, func(r *http.Request) { r.Header.Set("Origin", "https://"+uiTestHost) }, 403},
		{"wrong port", "create", create, func(r *http.Request) { r.Header.Set("Origin", "http://ui.example.test") }, 403},
		{"duplicate origin", "create", create, func(r *http.Request) { r.Header.Add("Origin", "http://"+uiTestHost) }, 403},
		{"forwarded host", "create", create, func(r *http.Request) { r.Host = "foreign.example.test"; r.Header.Set("X-Forwarded-Host", uiTestHost) }, 421},
		{"GET mutation", "create", create, func(r *http.Request) { r.Method = "GET" }, 405},
		{"destructive route", "destroy", create, nil, 404},
		{"JSON body", "create", create, func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }, 415},
		{"duplicate media type", "create", create, func(r *http.Request) { r.Header.Add("Content-Type", "text/plain") }, 415},
		{"query fields", "create?name=factory", create, nil, 400},
		{"absolute target", "create", create, func(r *http.Request) { r.URL.Scheme = "http"; r.URL.Host = uiTestHost }, 400},
		{"oversized form", "create", strings.Repeat("x", formBodyLimit+1), nil, 413},
		{"duplicate name", "create", create + "&name=other", nil, 400},
		{"unknown field", "create", create + "&image=other", nil, 400},
		{"invalid form encoding", "create", create + "%zz", nil, 400},
		{"invalid server name", "create", "name=bad%2Fpath&form=" + token, nil, 400},
		{"missing session", "create", create, func(r *http.Request) { r.Header.Del("Cookie") }, 403},
		{"duplicate session", "create", create, func(r *http.Request) { r.AddCookie(otherCookie) }, 403},
		{"other session", "create", "name=factory&form=" + other, nil, 403},
		{"wrong action token", "stop", "form=" + token, nil, 403},
		{"altered token", "create", create + "x", nil, 403},
		{"expired token", "create", "name=factory&form=" + expired, nil, 403},
		{"wrong typed name", "delete", "confirm=Factory&form=" + deleteToken, nil, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := formPost(tc.action, tc.body, cookie)
			if tc.alter != nil {
				tc.alter(request)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != tc.status || reads != before {
				t.Fatalf("response = %d, want %d, upstream reads = %d", response.Code, tc.status, reads-before)
			}
		})
	}
}

func TestV1UnconfirmedRetryPreservesOriginalCreate(t *testing.T) {
	var key, canonicalBody string
	submits := 0
	handler := testHandler(t, formFixture{
		readFunc: func(context.Context, string, any) (string, error) { return "", nil },
		submit: func(path string, body []byte, attempt string, condition adminclient.Conditional) (adminv1.Operation, error) {
			submits++
			if submits == 1 {
				key, canonicalBody = attempt, string(body)
				return adminv1.Operation{}, &adminclient.Error{Code: "commit_unknown", Ambiguous: true, OperationID: uiTestReceipt}
			}
			if path != "/v1/servers" || key != attempt || canonicalBody != string(body) || !condition.IfNoneMatch {
				t.Fatal("retry changed the original submission")
			}
			return adminv1.Operation{OperationID: uiTestReceipt}, nil
		},
	}, uiTestHost)
	token, cookie := loadForm(t, handler, "/", "create", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, formPost("create", "name=factory&form="+token, cookie))
	if response.Code != 503 || !strings.Contains(response.Body.String(), "/operations/"+uiTestReceipt) {
		t.Fatalf("unconfirmed response = %d", response.Code)
	}
	retry := extractForm(t, response.Body.String(), "create")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, formPost("create", "name=other&form="+retry, cookie))
	if response.Code != 400 || submits != 1 {
		t.Fatal("retry accepted a changed name")
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, formPost("create", "name=factory&form="+retry, cookie))
	if response.Code != 303 || submits != 2 {
		t.Fatal("retry did not submit the original intent")
	}
}

func TestV1DisplaysOnlyCurrentFactorioPlayerEndpoint(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*adminv1.Server)
		want string
	}{
		{"ready IPv6", nil, "[fd00::2]:34197"},
		{"stale server generation", func(s *adminv1.Server) { s.ObservedGeneration-- }, ""},
		{"stale Ready condition", func(s *adminv1.Server) { s.Conditions[0].ObservedGeneration-- }, ""},
		{"false Ready condition", func(s *adminv1.Server) { s.Conditions[0].Status = "False" }, ""},
		{"stopped intent", func(s *adminv1.Server) { s.DesiredState = "Stopped" }, ""},
		{"wrong game", func(s *adminv1.Server) { s.Game = "other" }, ""},
		{"wrong port", func(s *adminv1.Server) { s.Endpoints[1].Port++ }, ""},
		{"wrong protocol", func(s *adminv1.Server) { s.Endpoints[1].Protocol = "TCP" }, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := adminv1.Server{
				Game: "factorio", DesiredState: "Running", Generation: 7, ObservedGeneration: 7,
				Conditions: []adminv1.Condition{{Type: "Ready", Status: "True", ObservedGeneration: 7}},
				Endpoints: []adminv1.Endpoint{
					{Name: "rcon", Address: "fd00::1", Port: 27015, Protocol: "TCP"},
					{Name: "game", Address: "fd00::2", Port: 34197, Protocol: "UDP"},
				},
			}
			if tc.edit != nil {
				tc.edit(&server)
			}
			if got := factorioServerView(server).Endpoint; got != tc.want {
				t.Fatalf("endpoint = %q, want %q", got, tc.want)
			}
		})
	}
}
