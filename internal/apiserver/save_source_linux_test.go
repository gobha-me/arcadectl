// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	arcadev1 "github.com/gobha-me/arcadectl/api/v1alpha1"
	"github.com/gobha-me/arcadectl/internal/saveworker"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

type saveReadFixtureReader struct {
	client.Reader
	read func(context.Context, client.ObjectKey, *arcadev1.GameServer) error
}

func (r saveReadFixtureReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	return r.read(ctx, key, obj.(*arcadev1.GameServer))
}

func TestBoundSaveSnapshotServesListAndDownload(t *testing.T) {
	api, _, _ := testBoundary(t)
	namespace := api.namespace
	uid := "server-original"
	data := "PK\x03\x04fixture"
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "world.zip"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}

	var releases, pins, resolutions int
	source := SaveReadSource{
		Reader: saveReadFixtureReader{read: func(_ context.Context, key client.ObjectKey, object *arcadev1.GameServer) error {
			if key != (client.ObjectKey{Namespace: namespace, Name: "factory"}) {
				t.Fatalf("wrong server: %v", key)
			}
			object.ObjectMeta = metav1.ObjectMeta{Namespace: namespace, Name: "factory", UID: "server-original", Generation: 7}
			return nil
		}},
		Pin: func(_ context.Context, identity SaveReadIdentity) (PinnedSaveRead, error) {
			pins++
			if identity != (SaveReadIdentity{Namespace: namespace, Name: "factory", UID: uid, Generation: 7}) {
				t.Fatalf("wrong identity: %#v", identity)
			}
			root, err := os.OpenRoot(directory)
			if err != nil {
				return PinnedSaveRead{}, err
			}
			return PinnedSaveRead{
				Identity: identity, Root: root,
				Release: func() error { releases++; return root.Close() },
				Provenance: func(_ context.Context, name string) (saveworker.FrozenSaveSelection, error) {
					resolutions++
					return saveworker.FrozenSaveSelection{Name: name, Origin: saveworker.PreexistingSaveOrigin}, nil
				},
			}, nil
		},
	}
	if err := api.RegisterSaveList(source.List); err != nil {
		t.Fatal(err)
	}
	if err := api.RegisterSaveDownload(source.Download); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ path, want string }{
		{saveListPath, "world.zip"},
		{saveListPath + "/world.zip/download", data},
	} {
		request := authorizedRequest(http.MethodGet, tc.path)
		request.Header.Set("If-Match", `"server:server-original:7"`)
		response := httptest.NewRecorder()
		api.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), tc.want) {
			t.Fatalf("%s: %d %q", tc.path, response.Code, response.Body.String())
		}
	}
	if pins != 2 || releases != 2 || resolutions != 1 {
		t.Fatalf("pins=%d releases=%d resolutions=%d", pins, releases, resolutions)
	}
}

func TestBoundSaveSnapshotReleasesRejectedOwnership(t *testing.T) {
	lookupErr := errors.New("provenance is unavailable")
	releaseErr := errors.New("snapshot cleanup failed")
	for _, tc := range []struct {
		name                                                           string
		mismatch, replaced, cancelled, misnamed, managedWithoutReceipt bool
		provenanceFailure                                              bool
		want                                                           error
	}{
		{name: "wrong pinned identity", mismatch: true},
		{name: "server replaced while pinned", replaced: true},
		{name: "cancellation during pin", cancelled: true, want: context.Canceled},
		{name: "unavailable provenance", provenanceFailure: true, want: lookupErr},
		{name: "wrong provenance name", misnamed: true},
		{name: "managed archive without receipt", managedWithoutReceipt: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = root.Close() })
			var reads, releases int
			source := SaveReadSource{
				Reader: saveReadFixtureReader{read: func(_ context.Context, key client.ObjectKey, object *arcadev1.GameServer) error {
					reads++
					object.ObjectMeta = metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name, UID: "original", Generation: 7}
					if tc.replaced && reads > 1 {
						object.UID = "replacement"
					}
					return nil
				}},
				Pin: func(_ context.Context, identity SaveReadIdentity) (PinnedSaveRead, error) {
					if tc.mismatch {
						identity.Generation++
					}
					if tc.cancelled {
						cancel()
					}
					return PinnedSaveRead{
						Identity: identity, Root: root,
						Release: func() error { releases++; return errors.Join(releaseErr, root.Close()) },
						Provenance: func(_ context.Context, name string) (saveworker.FrozenSaveSelection, error) {
							selection := saveworker.FrozenSaveSelection{Name: name, Origin: saveworker.PreexistingSaveOrigin}
							if tc.misnamed {
								selection.Name = "other.zip"
							}
							if tc.managedWithoutReceipt {
								selection.Origin = saveworker.ManagedSaveOrigin
							}
							if tc.provenanceFailure {
								return saveworker.FrozenSaveSelection{}, lookupErr
							}
							return selection, nil
						},
					}, nil
				},
			}
			snapshot, err := source.Download(ctx, "games", "factory", "world.zip")
			if !errors.Is(err, releaseErr) || (tc.want != nil && !errors.Is(err, tc.want)) || snapshot.Root != nil || releases != 1 {
				t.Fatalf("snapshot root=%v, releases=%d, err=%v", snapshot.Root, releases, err)
			}
		})
	}
}
