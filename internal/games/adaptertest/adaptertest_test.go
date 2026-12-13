// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package adaptertest

import (
	"encoding/json"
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

func TestCheck(t *testing.T) {
	if errs := Check(fixture()); len(errs) != 0 {
		t.Fatal(errs)
	}
}

func TestCheckRenderer(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ name, accept, want string }{
		{"unknown field", `{"unknown":1}`, "valid sample 0: accepted unknown field"},
		{"trailing value", `{} {}`, "valid sample 0: accepted trailing value"},
		{"invalid sample", `{"seed":false}`, "accepted invalid sample 0"},
		{"different bytes", "", `valid sample 0: second render produced different bytes for "motd"`},
		{"omitted declared target", "", `valid sample 0: second render: settings renderer omitted declared target "motd"`},
		{"different digests", "", "equivalent pair 0: different digests"},
	} {
		t.Run(tt.name, func(t *testing.T) {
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
				switch tt.name {
				case "different bytes":
					if calls == 2 {
						files["motd"] = []byte("changed")
					}
				case "omitted declared target":
					if calls != 2 {
						return files, nil
					}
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

func TestCompareFiles(t *testing.T) {
	first := []game.ConfigurationFile{{Name: "a", Contents: []byte("same")}}
	if err := compareFiles(first, nil); err == nil || err.Error() != "second render produced 0 files, expected 1" {
		t.Fatalf("unexpected count comparison: %v", err)
	}
	second := []game.ConfigurationFile{{Name: "b", Contents: []byte("same")}}
	if err := compareFiles(first, second); err == nil || err.Error() != `second render produced file "b", expected "a"` {
		t.Fatalf("unexpected name comparison: %v", err)
	}
}

func TestCloneFidelity(t *testing.T) {
	for name, drop := range map[string]func(*game.Definition){
		"empty":     func(d *game.Definition) { *d = game.Definition{} },
		"endpoints": func(d *game.Definition) { d.Endpoints = nil },
		"paths":     func(d *game.Definition) { d.PersistentPaths = nil },
		"targets":   func(d *game.Definition) { d.ConfigurationTargets = nil },
		"schema":    func(d *game.Definition) { d.SettingsSchema = nil },
		"policy":    func(d *game.Definition) { d.VersionPolicy = nil },
		"renderer":  func(d *game.Definition) { d.RenderSettings = nil },
		"id":        func(d *game.Definition) { d.ID = "" },
	} {
		t.Run(name, func(t *testing.T) {
			errs := check(fixture(), func(d game.Definition) game.Definition {
				copyDef := d.Clone()
				drop(&copyDef)
				return copyDef
			})
			requireError(t, errs, "clone differs from original definition")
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
			if len(errs) != 2 || errs[0].Error() != "clone aliases "+field ||
				!strings.HasPrefix(errs[1].Error(), "original invalid after clone mutation: ") {
				t.Fatalf("expected alias and validation errors for %s, got %v", field, errs)
			}
			if err := c.Definition.Validate(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func requireError(t *testing.T, errs []error, want string) {
	t.Helper()
	if len(errs) != 1 || errs[0].Error() != want {
		t.Fatalf("expected only %q, got %v", want, errs)
	}
}

func TestCheckInputs(t *testing.T) {
	t.Parallel()
	c := fixture()
	c.Valid[0] = json.RawMessage(`null`)
	requireError(t, Check(c), "valid sample 0 must be a JSON object")

	c = fixture()
	c.Definition.RenderSettings = nil
	requireError(t, Check(c), "invalid definition: settings renderer is required")

	c = fixture()
	c.Equivalent[0][1] = json.RawMessage(`{"seed":false}`)
	_, err := c.Definition.SettingsDigest(c.Equivalent[0][1])
	if err == nil {
		t.Fatal("expected invalid seed to fail rendering")
	}
	requireError(t, Check(c), "equivalent pair 0: digest errors (<nil>, "+err.Error()+")")

	c = fixture()
	c.Valid[0] = json.RawMessage(`{"seed":"a"}`)
	render := c.Definition.RenderSettings
	c.Definition.RenderSettings = func(raw json.RawMessage) (map[string][]byte, error) {
		if string(raw) == `{"unknown":1,"seed":"a"}` {
			return render(c.Valid[0])
		}
		return render(raw)
	}
	requireError(t, Check(c), "valid sample 0: accepted unknown field")
}

func TestUnknownFieldProbe(t *testing.T) {
	c := fixture()
	c.Definition.SettingsSchema = json.RawMessage(`{"type":"object","properties":{"unknown":{"type":"integer"}}}`)
	c.Valid[0] = json.RawMessage(`{"unknown_":null}`)
	render := c.Definition.RenderSettings
	c.Definition.RenderSettings = func(raw json.RawMessage) (map[string][]byte, error) {
		switch string(raw) {
		case `{"unknown_":null}`, `{"unknown__":1,"unknown_":null}`:
			return render(json.RawMessage(`{}`))
		}
		return render(raw)
	}
	requireError(t, Check(c), "valid sample 0: accepted unknown field")
}
