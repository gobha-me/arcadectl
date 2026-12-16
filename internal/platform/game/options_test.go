// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package game

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func optionFixture() Definition {
	d := validDefinition()
	d.VersionPolicy = &VersionPolicy{Pattern: `^[0-9]+\.[0-9]+\.[0-9]+$`}
	d.SettingsSchema = []byte(`{"type":"object","additionalProperties":false,"required":["mode"],"properties":{
 "mode":{"type":"string","enum":["easy","hard"]},
 "fog":{"type":"boolean"},
 "size":{"type":"integer","minimum":0,"maximum":10}}}`)
	d.Options = &OptionSet{Version: 1, Supported: []Option{
		{ID: "mode", Label: "Mode", Help: "World mode", Group: "World", Type: "string", Enum: []string{"easy", "hard"}, Lifecycle: CreateOnly, Omission: Required, Since: "1.2.0", Through: "1.10.0"},
		{ID: "fog", Label: "Fog", Help: "Enable fog", Group: "World", Type: "boolean", Lifecycle: Restart, Omission: UseDefault, Default: json.RawMessage("false")},
		{ID: "size", Label: "Size", Help: "Map size", Group: "World", Type: "integer", Maximum: 10, Lifecycle: CreateOnly, Omission: RendererDefined},
	}, Unsupported: map[string]string{"weather": "Unavailable in this build"}}
	return d
}

func TestOptionContract(t *testing.T) {
	if err := optionFixture().Validate(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		want   string
		change func(*OptionSet)
	}{
		{"enum", func(s *OptionSet) { s.Supported[0].Enum = []string{"easy", "easy"} }},
		{"enum", func(s *OptionSet) { s.Supported[0].Enum = make([]string, 65) }},
		{"enum", func(s *OptionSet) { s.Supported[2].Enum = []string{"one"} }},
		{"bounds", func(s *OptionSet) { s.Supported[0].Maximum = 3 }},
		{"bounds", func(s *OptionSet) { s.Supported[1].Minimum = -1 }},
		{"bounds", func(s *OptionSet) { s.Supported[0].Enum = nil }},
		{"bounds", func(s *OptionSet) { s.Supported[0].Enum = nil; s.Supported[0].Minimum = -1; s.Supported[0].Maximum = 1 }},
		{"default", func(s *OptionSet) { s.Supported[1].Default = []byte(strings.Repeat(" ", 1021) + "true") }},
		{"version interval", func(s *OptionSet) { s.Supported[0].Since = "01.2.0" }},
		{"reason", func(s *OptionSet) { s.Unsupported["?"] = "Unavailable" }},
		{"text", func(s *OptionSet) { s.Supported[0].Label = "line\nbreak" }},
		{"metadata version", func(s *OptionSet) { s.Version = 2 }},
		{"duplicate", func(s *OptionSet) { s.Supported = append(s.Supported, s.Supported[0]) }},
		{"unknown property", func(s *OptionSet) { s.Supported[0].ID = "other" }},
		{"missing description", func(s *OptionSet) { s.Supported = s.Supported[:2] }},
		{"bounds", func(s *OptionSet) { s.Supported[2].Minimum = 11 }},
		{"constraints", func(s *OptionSet) { s.Supported[2].Maximum = 9 }},
		{"constraints", func(s *OptionSet) { s.Supported[0].Enum[1] = "medium" }},
		{"constraints", func(s *OptionSet) { s.Supported[1].Type = "string"; s.Supported[1].Maximum = 10 }},
		{"type", func(s *OptionSet) { s.Supported[1].Type = "array" }},
		{"lifecycle", func(s *OptionSet) { s.Supported[0].Lifecycle = "live" }},
		{"version interval", func(s *OptionSet) { s.Supported[0].Since = "1.11.0" }},
		{"version interval", func(s *OptionSet) { s.Supported[0].Through = "latest" }},
		{"required", func(s *OptionSet) { s.Supported[0].Omission = RendererDefined }},
		{"omission", func(s *OptionSet) { s.Supported[2].Omission = "guess" }},
		{"default", func(s *OptionSet) { s.Supported[1].Default = nil }},
		{"default", func(s *OptionSet) { s.Supported[1].Default = []byte("1") }},
		{"default", func(s *OptionSet) { s.Supported[2].Default = []byte("1") }},
		{"reason", func(s *OptionSet) { s.Unsupported["weather"] = " " }},
		{"also supported", func(s *OptionSet) { s.Unsupported["mode"] = "unsupported" }},
		{"text", func(s *OptionSet) { s.Supported[0].Help = strings.Repeat("a", 257) }},
		{"text", func(s *OptionSet) { s.Supported[0].Group = "" }},
		{"ID", func(s *OptionSet) { s.Supported[0].ID = "bad.id" }},
		{"limit", func(s *OptionSet) { s.Supported = make([]Option, 129) }},
	} {
		t.Run(tc.want, func(t *testing.T) {
			d := optionFixture()
			tc.change(d.Options)
			if err := d.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
	for _, expr := range []string{`"dependentRequired":{"fog":["size"]},`, `"if":{"required":["size"]},`, `"dependencies":{"mode":["fog"]},`} {
		d := optionFixture()
		d.SettingsSchema = []byte("{" + expr + string(d.SettingsSchema[1:]))
		if err := d.Validate(); err == nil || !strings.Contains(err.Error(), "keyword") {
			t.Fatalf("dependency accepted or wrong refusal: %v", err)
		}
	}
}

func TestOptionSingleLine(t *testing.T) {
	for _, sep := range "\x00\r\n\v\f\u0085\u2028\u2029" {
		d := optionFixture()
		d.Options.Supported[0].Help = "line" + string(sep) + "break"
		if err := d.Validate(); err == nil || !strings.Contains(err.Error(), "display text") {
			t.Errorf("expected display text error for %U, got %v", sep, err)
		}
	}
}

func TestOptionNumericBounds(t *testing.T) {
	for _, tc := range []struct {
		maximum string
		match   bool
	}{
		{"10.0", true}, {"1e1", true}, {"100e-1", true},
		{"10.000000000000000001", false}, {"9.99", false},
	} {
		d := optionFixture()
		d.SettingsSchema = []byte(strings.Replace(string(d.SettingsSchema),
			`"minimum":0,"maximum":10`, `"minimum":-0.0,"maximum":`+tc.maximum, 1))
		err := d.Validate()
		if tc.match && err != nil {
			t.Errorf("equivalent maximum %s rejected: %v", tc.maximum, err)
		}
		if !tc.match && (err == nil || !strings.Contains(err.Error(), "constraints")) {
			t.Errorf("expected constraints error for %s, got %v", tc.maximum, err)
		}
	}
}

func TestOptionBoundaries(t *testing.T) {
	d := optionFixture()
	for i := range 124 {
		d.Options.Unsupported[fmt.Sprintf("item%d", i)] = "Unavailable"
	}
	o := &d.Options.Supported[0]
	o.Through = o.Since
	o.Help = strings.Repeat("x", 256)
	d.Options.Supported[1].Default = []byte(strings.Repeat(" ", 1020) + "true")
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ from, to, want string }{
		{`"additionalProperties":false`, `"additionalProperties":true`, "forbid"},
		{`["mode"]`, `["mode","ghost"]`, "unknown required"},
		{`"type":"boolean"`, `"type":"boolean","x-dependency":"unknown"`, "constraints"},
	} {
		d := optionFixture()
		d.SettingsSchema = []byte(strings.Replace(string(d.SettingsSchema), tc.from, tc.to, 1))
		if err := d.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("want %s, got %v", tc.want, err)
		}
	}
}

func TestOptionClone(t *testing.T) {
	d := optionFixture()
	c := d.Clone()
	c.Options.Supported[0].Enum[0] = "new"
	c.Options.Supported[1].Default[0] = '!'
	c.Options.Supported[2].ID = "changed"
	c.Options.Unsupported["weather"] = "changed"
	c.Options.Version++
	if !reflect.DeepEqual(d.Options, optionFixture().Options) {
		t.Fatal("clone aliases metadata")
	}
}

func TestOptionStringLimits(t *testing.T) {
	d := optionFixture()
	o := &d.Options.Supported[0]
	o.Enum = make([]string, 64)
	for i := range o.Enum {
		o.Enum[i] = fmt.Sprintf("mode%d", i)
	}
	values, err := json.Marshal(o.Enum)
	if err != nil {
		t.Fatal(err)
	}
	original := string(d.SettingsSchema)
	d.SettingsSchema = []byte(strings.Replace(original, `["easy","hard"]`, string(values), 1))
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	o.Enum = nil
	o.Maximum = 1
	for _, min := range []int{0, 1} {
		o.Minimum = min
		bounds := `"maxLength":1`
		if min == 1 {
			bounds += `,"minLength":1`
		}
		d.SettingsSchema = []byte(strings.Replace(original, `"enum":["easy","hard"]`, bounds, 1))
		if err := d.Validate(); err != nil {
			t.Fatal(err)
		}
	}
}
