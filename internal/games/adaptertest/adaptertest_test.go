// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package adaptertest

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/gobha-me/arcadectl/internal/games/synthetic"
	"github.com/gobha-me/arcadectl/internal/platform/game"
)

func fixture() Case {
	return Case{
		Definition: synthetic.Definition(),
		Valid:      []json.RawMessage{json.RawMessage(`{}`)},
		Equivalent: [][2]json.RawMessage{{json.RawMessage(`{}`), json.RawMessage(`{ }`)}},
		Invalid:    []json.RawMessage{json.RawMessage(`{"seed":false}`)},
	}
}

func TestCheckRenderer(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ want, accept string }{
		{"unknown field", `{"unknown":1}`},
		{"trailing value", `{} {}`},
		{"invalid sample", `{"seed":false}`},
		{"different bytes", ""},
		{"omitted declared target", ""},
		{"different digests", ""},
	} {
		t.Run(tt.want, func(t *testing.T) {
			c := fixture()
			render := c.Definition.RenderSettings
			calls := 0
			c.Definition.RenderSettings = func(raw json.RawMessage) (map[string][]byte, error) {
				calls++
				if string(raw) == tt.accept {
					return render(json.RawMessage(`{}`))
				}
				files, err := render(raw)
				if err != nil {
					return nil, err
				}
				switch tt.want {
				case "different bytes":
					if calls == 2 {
						files["motd"] = []byte("changed")
					}
				case "omitted declared target":
					files["other"] = files["motd"]
					delete(files, "motd")
				case "different digests":
					files["motd"] = raw
				}
				return files, nil
			}
			requireError(t, Check(c), tt.want)
		})
	}
}

func TestCheckClone(t *testing.T) {
	t.Parallel()
	for _, field := range []string{"Endpoints", "PersistentPaths", "ConfigurationTargets", "SettingsSchema", "VersionPolicy"} {
		t.Run(field, func(t *testing.T) {
			c := fixture()
			errs := check(c, func(d game.Definition) game.Definition {
				clone := d.Clone()
				switch field {
				case "Endpoints":
					clone.Endpoints = d.Endpoints
				case "PersistentPaths":
					clone.PersistentPaths = d.PersistentPaths
				case "ConfigurationTargets":
					clone.ConfigurationTargets = d.ConfigurationTargets
				case "SettingsSchema":
					clone.SettingsSchema = d.SettingsSchema
				case "VersionPolicy":
					clone.VersionPolicy = d.VersionPolicy
				}
				return clone
			})
			requireError(t, errs, field)
			if err := c.Definition.Validate(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func requireError(t *testing.T, errs []error, want string) {
	t.Helper()
	if !slices.ContainsFunc(errs, func(err error) bool { return strings.Contains(err.Error(), want) }) {
		t.Fatalf("expected %q in %v", want, errs)
	}
}

func TestCheckInputs(t *testing.T) {
	t.Parallel()
	c := fixture()
	c.Definition.RenderSettings = nil
	requireError(t, Check(c), "invalid definition")

	c = fixture()
	c.Equivalent[0][1] = json.RawMessage(`{"seed":false}`)
	requireError(t, Check(c), "digest errors")

	c = fixture()
	c.Valid[0] = json.RawMessage(`{"seed":"a"}`)
	render := c.Definition.RenderSettings
	c.Definition.RenderSettings = func(raw json.RawMessage) (map[string][]byte, error) {
		if string(raw) == `{"unknown":1,"seed":"a"}` {
			return render(c.Valid[0])
		}
		return render(raw)
	}
	requireError(t, Check(c), "unknown field")
}
