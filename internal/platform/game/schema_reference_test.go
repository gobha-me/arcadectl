// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package game

import (
	"encoding/json"
	"strings"
	"testing"
)

// The interrupted pre-stop mutation log reported the recursive array branch
// uncovered. These boundary cases test real validation; no mutation is run.
func TestSchemaReferencesRejectedInEveryContainerShape(t *testing.T) {
	t.Parallel()
	for _, keyword := range []string{"$ref", "$dynamicRef", "$id", "$schema"} {
		for _, shape := range []string{"root", "object", "array", "nested-arrays"} {
			t.Run(keyword+"/"+shape, func(t *testing.T) {
				remote := "https://example.invalid/never-fetch-this-schema"
				node := map[string]any{keyword: remote}
				var document map[string]any
				switch shape {
				case "root":
					document = map[string]any{"type": "object", keyword: remote}
				case "object":
					document = map[string]any{"type": "object", "properties": map[string]any{"value": node}}
				case "array":
					document = map[string]any{"type": "object", "allOf": []any{node}}
				case "nested-arrays":
					document = map[string]any{"type": "object", "allOf": []any{map[string]any{"anyOf": []any{map[string]any{"properties": map[string]any{"value": node}}}}}}
				default:
					t.Fatal("unknown test shape")
				}
				schema, err := json.Marshal(document)
				if err != nil {
					t.Fatal(err)
				}
				d := validDefinition()
				d.SettingsSchema = schema
				err = d.Validate()
				if err == nil || !strings.Contains(err.Error(), `keyword "`+keyword+`" is not allowed`) {
					t.Fatalf("reference keyword %s in %s was not rejected at definition admission: %v", keyword, shape, err)
				}
				if strings.Contains(err.Error(), remote) {
					t.Fatal("definition diagnostic reflected remote schema contents")
				}
			})
		}
	}
}

func TestSchemaTraversalAcceptsReferenceFreeMapsAndArrays(t *testing.T) {
	t.Parallel()
	for _, schema := range []string{
		`{"type":"object","required":[]}`,
		`{"type":"object","allOf":[{"properties":{"value":{"type":"string","enum":["one","two"]}}}]}`,
		`{"type":"object","allOf":[{"anyOf":[{"type":"object"},{"type":"object","properties":{"enabled":{"type":"boolean"}}}]}]}`,
	} {
		d := validDefinition()
		d.SettingsSchema = json.RawMessage(schema)
		if err := d.Validate(); err != nil {
			t.Fatalf("reference-free schema structure rejected: %v", err)
		}
	}
}
