// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	arcade "github.com/gobha-me/arcadectl/api/v1alpha1"
	"github.com/gobha-me/arcadectl/internal/adminauth"
	"github.com/gobha-me/arcadectl/internal/apiserver"
	"github.com/gobha-me/arcadectl/internal/catalog"
	"github.com/gobha-me/arcadectl/internal/cli"
	platformimage "github.com/gobha-me/arcadectl/internal/platform/image"
	platformkube "github.com/gobha-me/arcadectl/internal/platform/kube"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

type configureRepairAuth struct{ credential adminauth.Credential }

func (a configureRepairAuth) Authenticate(_ context.Context, token string) (adminauth.Principal, error) {
	if token != a.credential.Token {
		return adminauth.Principal{}, adminauth.ErrUnauthorized
	}
	bundle := a.credential.Bundle
	return adminauth.Principal{ID: "admin", CredentialID: bundle.CredentialID, ExpiresAt: bundle.ExpiresAt, Roles: []adminauth.Role{adminauth.RoleAdministrator}}, nil
}

func TestCLIConfigureRepairsInvalidStoredSettings(t *testing.T) {
	const valid = `{"maxPlayers":8,"name":"world","visibility":"private"}`
	for _, tt := range []struct {
		name, stored, replacement, failure string
	}{
		{"invalid adapter value", `{"maxPlayers":0,"name":"world","visibility":"private"}`, valid, ""},
		{"oversized property name", fmt.Sprintf(`{"name":"world","visibility":"private","%s":true}`, strings.Repeat("x", 129)), valid, ""},
		{"invalid replacement", `{"maxPlayers":0,"name":"world","visibility":"private"}`, `{"maxPlayers":0,"name":"world","visibility":"private"}`, "validation_failed"},
		{"replaced claim", `{"maxPlayers":0,"name":"world","visibility":"private"}`, valid, "invalid_reference"},
		{"foreign claim", `{"maxPlayers":0,"name":"world","visibility":"private"}`, valid, "invalid_reference"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			r, placeholder, original := newOperationTest(t, arcade.OperationServerConfigure)
			if err := r.Delete(ctx, placeholder); err != nil {
				t.Fatal(err)
			}
			server := operationTestGetServer(t, r, original)
			server.Spec.Settings.Raw = []byte(tt.stored)
			if err := r.Update(ctx, server); err != nil {
				t.Fatal(err)
			}
			data := server.Status.ObservedData.DeepCopy()
			claimKey := client.ObjectKey{Namespace: server.Namespace, Name: data.Claims[0].ClaimRef.Name}
			claim := &corev1.PersistentVolumeClaim{}
			if err := r.Get(ctx, claimKey, claim); err != nil {
				t.Fatal(err)
			}
			originalClaim := claim.DeepCopy()
			switch tt.name {
			case "replaced claim":
				if err := r.Delete(ctx, claim); err != nil {
					t.Fatal(err)
				}
				claim.ResourceVersion = ""
				claim.UID = "replacement-uid"
				if err := r.Create(ctx, claim); err != nil {
					t.Fatal(err)
				}
				if err := r.Status().Update(ctx, claim); err != nil {
					t.Fatal(err)
				}
			case "foreign claim":
				claim.Labels[platformkube.LabelDataIdentity] = "foreign-world"
				if err := r.Update(ctx, claim); err != nil {
					t.Fatal(err)
				}
			}

			patchPreconditions := make(chan string, 4)
			options, base := configureRepairCLI(t, r, server.Namespace, func(req *http.Request) {
				if req.Method == http.MethodPatch {
					patchPreconditions <- req.Header.Get("If-Match")
				}
			})
			settings := filepath.Join(base, "settings.json")
			if err := os.WriteFile(settings, []byte(tt.replacement), 0600); err != nil {
				t.Fatal(err)
			}
			var out, stderr bytes.Buffer
			options.Out, options.Err = &out, &stderr
			code := cli.Run(ctx, []string{"--no-wait", "--output", "json", "--timeout", "5s", "server", "configure", server.Name, "--settings-file", settings}, options)
			wantTag := fmt.Sprintf("\"server:%s:%d\"", server.UID, server.Generation)
			var patchPrecondition string
			select {
			case patchPrecondition = <-patchPreconditions:
			default:
			}
			if patchPrecondition != wantTag {
				t.Fatalf("PATCH If-Match = %q, want %q (CLI exit %d, %s%s)", patchPrecondition, wantTag, code, out.String(), stderr.String())
			}
			if tt.name == "invalid replacement" {
				if code == 0 || !strings.Contains(out.String()+stderr.String(), tt.failure) {
					t.Fatalf("invalid replacement returned %d, %s%s", code, out.String(), stderr.String())
				}
				list := &arcade.ArcadeOperationList{}
				if err := r.List(ctx, list); err != nil || len(list.Items) != 0 {
					t.Fatalf("invalid replacement admitted a receipt: %v, count %d", err, len(list.Items))
				}
			} else {
				var receipt adminv1.Operation
				if code != 0 || json.Unmarshal(out.Bytes(), &receipt) != nil || receipt.OperationID == "" {
					t.Fatalf("configure admission returned %d, %s%s", code, out.String(), stderr.String())
				}
				o := &arcade.ArcadeOperation{}
				if err := r.Get(ctx, client.ObjectKey{Namespace: server.Namespace, Name: receipt.OperationID}, o); err != nil {
					t.Fatal(err)
				}
				target := o.Spec.Request.Target
				if o.Spec.Request.Precondition != wantTag || !operationExactServer(server, target) {
					t.Fatalf("receipt lost exact precondition: %#v", o.Spec.Request)
				}
				for i := 0; i < 8 && !operationTerminal(o.Status.Phase); i++ {
					o = operationTestStep(t, r, o)
					current := operationTestGetServer(t, r, server)
					if current.Generation == server.Generation+1 && current.Status.ObservedGeneration != current.Generation {
						operationTestObserve(t, r, current)
					}
				}
				if tt.failure != "" {
					if o.Status.Phase != arcade.OperationPhaseFailed || o.Status.Failure == nil || o.Status.Failure.Code != tt.failure {
						t.Fatalf("receipt phase %s, failure %#v, want %s", o.Status.Phase, o.Status.Failure, tt.failure)
					}
				} else if o.Status.Phase != arcade.OperationPhaseSucceeded || o.Status.Plan == nil || !sameDataSelection(data, o.Status.Plan.Data) {
					t.Fatalf("receipt phase %s, failure %#v, plan %#v", o.Status.Phase, o.Status.Failure, o.Status.Plan)
				}
			}
			current := operationTestGetServer(t, r, server)
			wantSettings, wantGeneration := tt.stored, server.Generation
			if tt.failure == "" {
				wantSettings, wantGeneration = valid, server.Generation+1
				if err := r.Get(ctx, claimKey, claim); err != nil {
					t.Fatal(err)
				}
				if claim.UID != originalClaim.UID || claim.Spec.VolumeName != originalClaim.Spec.VolumeName || claim.ResourceVersion != originalClaim.ResourceVersion {
					t.Fatal("repair changed the bound claim")
				}
			}
			if current.UID != server.UID || current.Generation != wantGeneration || string(current.Spec.Settings.Raw) != wantSettings {
				t.Fatalf("unexpected server after configure: UID %s, generation %d, settings %s", current.UID, current.Generation, current.Spec.Settings.Raw)
			}
		})
	}
}

func configureRepairCLI(t *testing.T, r *ArcadeOperationReconciler, namespace string, observe func(*http.Request)) (cli.Options, string) {
	t.Helper()
	credential, err := adminauth.GenerateCredential(time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	api, err := apiserver.New(apiserver.Config{Authenticator: configureRepairAuth{credential}, Authorizer: apiserver.AdministratorAuthorizer{}, Audit: apiserver.NewJSONAudit(&bytes.Buffer{}), Namespace: namespace})
	if err != nil {
		t.Fatal(err)
	}
	definitions, err := catalog.Builtins()
	if err != nil {
		t.Fatal(err)
	}
	if err := api.RegisterOperations(apiserver.OperationsConfig{Store: apiserver.NewKubernetesReceiptStore(r.Client, r.Client), Catalog: definitions, Resolver: &platformimage.RegistryResolver{}}); err != nil {
		t.Fatal(err)
	}
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		observe(req)
		api.ServeHTTP(w, req)
	}))
	t.Cleanup(tls.Close)
	base := t.TempDir()
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	ca, creds := filepath.Join(base, "ca.pem"), filepath.Join(base, "credential.json")
	b := credential.Bundle
	serialized, err := adminauth.MarshalClientCredential(adminauth.ClientCredential{Version: "v1", CredentialID: b.CredentialID, Serial: b.Serial, ExpiresAt: b.ExpiresAt, Token: credential.Token})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tls.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(creds, serialized, 0600); err != nil {
		t.Fatal(err)
	}
	options := cli.Options{ConfigDir: filepath.Join(base, "config"), StateDir: filepath.Join(base, "state")}
	var diagnostic bytes.Buffer
	options.Out, options.Err = &diagnostic, &diagnostic
	if code := cli.Run(context.Background(), []string{"--timeout", "5s", "login", "fixture", "--api", tls.URL, "--ca-file", ca, "--credential-file", creds}, options); code != 0 {
		t.Fatalf("login returned %d, %s", code, diagnostic.String())
	}
	return options, base
}
