// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package catalog

import (
	"slices"
	"strings"
	"testing"

	"github.com/gobha-me/arcadectl/internal/games/factorio"
	"github.com/gobha-me/arcadectl/internal/games/synthetic"
	"github.com/gobha-me/arcadectl/internal/platform/game"
)

func TestBuiltinsContainsOnlyCertifiedAdapters(t *testing.T) {
	t.Parallel()

	catalog, err := Builtins()
	if err != nil {
		t.Fatalf("Builtins() error = %v", err)
	}
	definitions := catalog.List()
	if len(definitions) != 1 || definitions[0].ID != "factorio" {
		t.Fatalf("Builtins() = %#v, want only factorio", definitions)
	}
}

func TestCatalogRejectsReservedPersistentPathName(t *testing.T) {
	t.Parallel()

	builtin, fixture := factorio.Definition(), synthetic.Definition()
	if _, err := New(builtin, fixture); err != nil {
		t.Fatalf("New() rejected valid adapters: %v", err)
	}

	invalid := fixture.Clone()
	invalid.PersistentPaths[0].Name = "arcadectl-configuration"
	catalog, err := New(builtin, invalid)
	if err == nil || !strings.Contains(err.Error(), invalid.ID) || !strings.Contains(err.Error(), `"arcadectl-configuration" is reserved`) {
		t.Fatalf("New() error = %v, want game ID and reserved path name", err)
	}
	if catalog != nil {
		t.Fatal("New() returned a partial catalog")
	}
}

func TestCatalogSettingsSchema(t *testing.T) {
	t.Parallel()

	builtin, fixture := factorio.Definition(), synthetic.Definition()
	fixture.SettingsSchema = []byte(`{"type":"object","required":["name"]}`)
	if _, err := New(builtin, fixture); err != nil {
		t.Fatalf("New() rejected valid settings schema: %v", err)
	}

	fixture.SettingsSchema = []byte(`{"type":"object","required":"name"}`)
	catalog, err := New(builtin, fixture)
	if err == nil || !strings.Contains(err.Error(), fixture.ID) || !strings.Contains(err.Error(), "compile settings schema") {
		t.Fatalf("New() error = %v, want game ID and settings schema compilation error", err)
	}
	if catalog != nil {
		t.Fatal("New() returned a partial catalog")
	}
}

func TestCatalogRejectsDuplicates(t *testing.T) {
	t.Parallel()

	definition := factorio.Definition()
	if _, err := New(definition, definition); err == nil {
		t.Fatal("New() accepted duplicate game identifiers")
	}
}

func TestCatalogValidatesEndpointPortsPerDefinition(t *testing.T) {
	t.Parallel()

	first := synthetic.Definition()
	port := first.Endpoints[0].ContainerPort
	first.Endpoints = append(first.Endpoints, game.Endpoint{
		Name: "datagrams", Protocol: game.ProtocolUDP, ContainerPort: port, Scope: game.ScopePlayer,
	})
	second := first.Clone()
	second.ID = "another-game"

	catalog, err := New(first, second)
	if err != nil {
		t.Fatalf("New() rejected shared TCP/UDP ports in separate definitions: %v", err)
	}
	for _, definition := range []game.Definition{first, second} {
		installed, err := catalog.Get(definition.ID)
		if err != nil {
			t.Fatalf("Get(%q) error = %v", definition.ID, err)
		}
		if !slices.Equal(installed.Endpoints, definition.Endpoints) {
			t.Errorf("Get(%q) endpoints = %#v, want %#v", definition.ID, installed.Endpoints, definition.Endpoints)
		}
	}

	for _, test := range []struct {
		name     string
		endpoint game.Endpoint
	}{
		{
			name: "UDP collision with player endpoint",
			endpoint: game.Endpoint{
				Name: "duplicate", Protocol: game.ProtocolUDP, ContainerPort: port, Scope: game.ScopeInternal,
			},
		},
		{
			name: "16-character admin name",
			endpoint: game.Endpoint{
				Name: "admin-control-v2", Protocol: game.ProtocolTCP, ContainerPort: port + 1, Scope: game.ScopeAdmin,
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			invalid := second.Clone()
			invalid.Endpoints = append(invalid.Endpoints, test.endpoint)
			catalog, err := New(first, invalid)
			if err == nil || !strings.Contains(err.Error(), invalid.ID) || !strings.Contains(err.Error(), test.endpoint.Name) {
				t.Fatalf("New() error = %v, want it to identify game %q and endpoint %q", err, invalid.ID, test.endpoint.Name)
			}
			if catalog != nil {
				t.Fatal("New() returned a partial catalog for an invalid definition")
			}
		})
	}
}

func TestCatalogReturnsIsolatedDefinitions(t *testing.T) {
	t.Parallel()

	catalog, err := Builtins()
	if err != nil {
		t.Fatalf("Builtins() error = %v", err)
	}
	first, err := catalog.Get("factorio")
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	first.Endpoints[0].Name = "changed"

	second, err := catalog.Get("factorio")
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if second.Endpoints[0].Name == "changed" {
		t.Fatal("Get() exposed mutable catalog state")
	}
}
