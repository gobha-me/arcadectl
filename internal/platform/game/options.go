// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package game

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
	"k8s.io/apimachinery/pkg/util/version"
)

// OptionSet describes an entire closed settings object. Nil means no discovery.
type OptionSet struct {
	Version     int
	Supported   []Option
	Unsupported map[string]string // unavailable ID to reason
}

type Lifecycle string

const (
	Restart    Lifecycle = "restart"
	CreateOnly Lifecycle = "create-only"
)

type Omission string

const (
	Required        Omission = "required"
	RendererDefined Omission = "renderer-defined"
	UseDefault      Omission = "use-default"
)

// Option uses the exact schema property name as its stable ID. Bounds are
// inclusive integer values or string lengths. Version endpoints are inclusive.
type Option struct {
	ID, Label, Help, Group string
	Type                   string
	Minimum, Maximum       int
	Enum                   []string
	Lifecycle              Lifecycle
	Omission               Omission
	Default                json.RawMessage
	Since, Through         string
}

func (s *OptionSet) clone() *OptionSet {
	if s == nil {
		return nil
	}
	out := *s
	out.Unsupported = maps.Clone(s.Unsupported)
	out.Supported = slices.Clone(s.Supported)
	for i, o := range s.Supported {
		out.Supported[i].Enum = slices.Clone(o.Enum)
		out.Supported[i].Default = bytes.Clone(o.Default)
	}
	return &out
}

var optionID = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,62}$`)
var release = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

func optionText(s string) bool {
	return len(s) <= 256 && strings.TrimSpace(s) != "" && utf8.ValidString(s) &&
		!strings.ContainsAny(s, "\x00\r\n\v\f\u0085\u2028\u2029")
}

func (d Definition) validateOptions(root map[string]any, schema *jsonschema.Schema) error {
	s := d.Options
	if s == nil {
		return nil
	}
	if s.Version != 1 {
		return errors.New("unsupported option metadata version")
	}
	if len(s.Supported)+len(s.Unsupported) > 128 {
		return errors.New("option inventory exceeds limit")
	}
	for key := range root {
		switch key {
		case "type", "properties", "required", "additionalProperties":
		default:
			return fmt.Errorf("unsupported option schema keyword %q", key)
		}
	}
	if root["additionalProperties"] != false {
		return errors.New("option schema must forbid additional properties")
	}
	props, _ := root["properties"].(map[string]any)
	seen := make(map[string]bool)
	for _, o := range s.Supported {
		if !optionID.MatchString(o.ID) {
			return errors.New("invalid option ID")
		}
		if seen[o.ID] {
			return fmt.Errorf("duplicate option %q", o.ID)
		}
		seen[o.ID] = true
		property, ok := props[o.ID]
		if !ok {
			return fmt.Errorf("unknown property %q", o.ID)
		}
		if err := o.validate(property, schema, d); err != nil {
			return fmt.Errorf("option %q: %w", o.ID, err)
		}
	}
	if len(seen) != len(props) {
		return errors.New("missing description for schema property")
	}
	for _, id := range schema.Required {
		if !seen[id] {
			return errors.New("unknown required property")
		}
	}
	for id, reason := range s.Unsupported {
		if seen[id] {
			return errors.New("unsupported option is also supported")
		}
		if !optionID.MatchString(id) || !optionText(reason) {
			return errors.New("invalid unsupported option ID or reason")
		}
	}
	return nil
}

func (o Option) validate(property any, schema *jsonschema.Schema, d Definition) error {
	if !optionText(o.Label) || !optionText(o.Group) || !optionText(o.Help) {
		return errors.New("invalid display text")
	}
	if o.Lifecycle != Restart && o.Lifecycle != CreateOnly {
		return errors.New("unknown lifecycle")
	}
	if !o.validInterval(d) {
		return errors.New("invalid version interval")
	}
	if err := o.constraints(property); err != nil {
		return err
	}
	if (o.Omission == Required) != slices.Contains(schema.Required, o.ID) {
		return errors.New("required status disagrees with schema")
	}
	switch o.Omission {
	case Required, RendererDefined:
		if o.Default != nil {
			return errors.New("unexpected default")
		}
	case UseDefault:
		if len(o.Default) > 1024 {
			return errors.New("default exceeds limit")
		}
		value, err := jsonschema.UnmarshalJSON(bytes.NewReader(o.Default))
		if err != nil || schema.Properties[o.ID].Validate(value) != nil {
			return errors.New("invalid explicit default")
		}
	default:
		return errors.New("unknown omission policy")
	}
	return nil
}

func (o Option) validInterval(d Definition) bool {
	var since *version.Version
	for _, v := range []string{o.Since, o.Through} {
		if v == "" {
			continue
		}
		if _, err := ResolveVersionTag(d, v); err != nil || !release.MatchString(v) {
			return false
		}
		parsed, err := version.ParseSemantic(v)
		if err != nil || since != nil && parsed.LessThan(since) {
			return false
		}
		since = parsed
	}
	return true
}

// Match the complete property so an unrepresented constraint or expression
// cannot be silently discarded. Preserve exact JSON numbers in the comparison.
func (o Option) constraints(property any) error {
	want := map[string]any{"type": o.Type}
	if o.Minimum > o.Maximum {
		return errors.New("invalid bounds")
	}
	switch o.Type {
	case "integer":
		want["minimum"], want["maximum"] = o.Minimum, o.Maximum
	case "string":
		if len(o.Enum) == 0 {
			if o.Minimum < 0 || o.Maximum < 1 {
				return errors.New("invalid string bounds")
			}
			if o.Minimum != 0 {
				want["minLength"] = o.Minimum
			}
			want["maxLength"] = o.Maximum
		}
	case "boolean":
	default:
		return errors.New("unsupported type")
	}
	if len(o.Enum) > 0 {
		if o.Type != "string" || len(o.Enum) > 64 {
			return errors.New("invalid enum")
		}
		values := make([]any, len(o.Enum))
		for i, v := range o.Enum {
			if !optionText(v) || slices.Contains(o.Enum[:i], v) {
				return errors.New("invalid enum value")
			}
			values[i] = v
		}
		want["enum"] = values
	}
	if (len(o.Enum) > 0 || o.Type == "boolean") && (o.Minimum != 0 || o.Maximum != 0) {
		return errors.New("unexpected bounds")
	}
	got, ok := property.(map[string]any)
	if !ok || !maps.EqualFunc(want, got, sameConstraint) {
		return errors.New("constraints disagree with schema")
	}
	return nil
}

func sameConstraint(want, got any) bool {
	bound, ok := want.(int)
	if !ok {
		return reflect.DeepEqual(want, got)
	}
	// Compare JSON numbers by value without rounding fractional mismatches.
	n, ok := got.(json.Number)
	if !ok {
		return false
	}
	value, ok := new(big.Rat).SetString(n.String())
	return ok && value.Cmp(big.NewRat(int64(bound), 1)) == 0
}
