// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

// Package adaptertest checks the shared game adapter contract in tests.
package adaptertest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/gobha-me/arcadectl/internal/platform/game"
)

// Case supplies valid settings objects, equivalent encodings and inputs
// that the renderer itself must reject without schema validation.
type Case struct {
	Definition game.Definition
	Valid      []json.RawMessage
	Equivalent [][2]json.RawMessage
	Invalid    []json.RawMessage
}

// Run reports each conformance failure independently.
func Run(t *testing.T, c Case) {
	t.Helper()
	for _, err := range Check(c) {
		t.Error(err)
	}
}

// Check returns the contract violations found for c.
func Check(c Case) []error {
	return check(c, game.Definition.Clone)
}

func check(c Case, clone func(game.Definition) game.Definition) []error {
	d := c.Definition
	if err := d.Validate(); err != nil {
		return []error{fmt.Errorf("invalid definition: %w", err)}
	}
	var schema struct {
		Properties map[string]json.RawMessage
	}
	if err := json.Unmarshal(d.SettingsSchema, &schema); err != nil {
		return []error{fmt.Errorf("read settings properties: %w", err)}
	}
	errs := checkClone(d, clone)
	for i, raw := range c.Valid {
		if err := checkRender(d, raw); err != nil {
			errs = append(errs, fmt.Errorf("valid sample %d: %w", i, err))
		}
		// Preserve the original keys and number representations.
		object := bytes.TrimSpace(raw)
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(object, &fields); err != nil || fields == nil {
			errs = append(errs, fmt.Errorf("valid sample %d must be a JSON object", i))
			continue
		}
		key := "unknown"
		for fields[key] != nil || schema.Properties[key] != nil {
			key += "_"
		}
		extra := json.RawMessage(`{"` + key + `":1`)
		if len(fields) > 0 {
			extra = append(extra, ',')
		}
		extra = append(extra, object[1:]...)
		if _, err := d.RenderSettings(extra); err == nil {
			errs = append(errs, fmt.Errorf("valid sample %d: accepted unknown field", i))
		}
		if _, err := d.RenderSettings(append(bytes.Clone(raw), " {}"...)); err == nil {
			errs = append(errs, fmt.Errorf("valid sample %d: accepted trailing value", i))
		}
	}
	for i, pair := range c.Equivalent {
		a, errA := d.SettingsDigest(pair[0])
		b, errB := d.SettingsDigest(pair[1])
		if errA != nil || errB != nil {
			errs = append(errs, fmt.Errorf("equivalent pair %d: digest errors (%v, %v)", i, errA, errB))
		} else if a != b {
			errs = append(errs, fmt.Errorf("equivalent pair %d: different digests", i))
		}
	}
	for i, raw := range c.Invalid {
		if _, err := d.RenderSettings(bytes.Clone(raw)); err == nil {
			errs = append(errs, fmt.Errorf("accepted invalid sample %d", i))
		}
	}
	return errs
}

func checkRender(d game.Definition, raw json.RawMessage) error {
	// RenderSettingsFiles enforces the exact declared target names and
	// returns independent buffers sorted by name.
	first, err := d.RenderSettingsFiles(raw)
	if err != nil {
		return err
	}
	second, err := d.RenderSettingsFiles(raw)
	if err != nil {
		return fmt.Errorf("second render: %w", err)
	}
	return compareFiles(first, second)
}

func compareFiles(first, second []game.ConfigurationFile) error {
	if len(first) != len(second) {
		return fmt.Errorf("second render produced %d files, expected %d", len(second), len(first))
	}
	for i, file := range first {
		if file.Name != second[i].Name {
			return fmt.Errorf("second render produced file %q, expected %q", second[i].Name, file.Name)
		}
		if !bytes.Equal(file.Contents, second[i].Contents) {
			return fmt.Errorf("second render produced different bytes for %q", file.Name)
		}
	}
	return nil
}

func matchesDefinition(got, want game.Definition) bool {
	// Functions cannot be compared for equality. Check renderer presence separately.
	if (got.RenderSettings == nil) != (want.RenderSettings == nil) {
		return false
	}
	got.RenderSettings, want.RenderSettings = nil, nil
	return reflect.DeepEqual(got, want)
}

// Aliasing probes cover populated slices and a non-nil policy only. Their
// elements currently contain only values. If nested mutable fields are added,
// isolate and mutate those fields too.
func checkClone(d game.Definition, clone func(game.Definition) game.Definition) []error {
	// Work on independent storage so even a shallow Clone cannot damage
	// the caller's fixture. Keep d as the reference for field comparisons.
	original := d
	original.Endpoints = slices.Clone(d.Endpoints)
	original.PersistentPaths = slices.Clone(d.PersistentPaths)
	original.ConfigurationTargets = slices.Clone(d.ConfigurationTargets)
	original.SettingsSchema = bytes.Clone(d.SettingsSchema)
	if d.VersionPolicy != nil {
		policy := *d.VersionPolicy
		original.VersionPolicy = &policy
	}
	copyDef := clone(original)
	if !matchesDefinition(copyDef, d) {
		return []error{fmt.Errorf("clone differs from original definition")}
	}
	for i := range copyDef.Endpoints {
		copyDef.Endpoints[i].Name += "!"
	}
	for i := range copyDef.PersistentPaths {
		copyDef.PersistentPaths[i].Name += "!"
	}
	for i := range copyDef.ConfigurationTargets {
		copyDef.ConfigurationTargets[i].Name += "!"
	}
	for i := range copyDef.SettingsSchema {
		copyDef.SettingsSchema[i] ^= 1
	}
	if copyDef.VersionPolicy != nil {
		copyDef.VersionPolicy.Pattern += "!"
	}
	var errs []error
	if !slices.Equal(original.Endpoints, d.Endpoints) {
		errs = append(errs, fmt.Errorf("clone aliases Endpoints"))
	}
	if !slices.Equal(original.PersistentPaths, d.PersistentPaths) {
		errs = append(errs, fmt.Errorf("clone aliases PersistentPaths"))
	}
	if !slices.Equal(original.ConfigurationTargets, d.ConfigurationTargets) {
		errs = append(errs, fmt.Errorf("clone aliases ConfigurationTargets"))
	}
	if !bytes.Equal(original.SettingsSchema, d.SettingsSchema) {
		errs = append(errs, fmt.Errorf("clone aliases SettingsSchema"))
	}
	if d.VersionPolicy != nil && *original.VersionPolicy != *d.VersionPolicy {
		errs = append(errs, fmt.Errorf("clone aliases VersionPolicy"))
	}
	if err := original.Validate(); err != nil {
		errs = append(errs, fmt.Errorf("original invalid after clone mutation: %w", err))
	}
	return errs
}
