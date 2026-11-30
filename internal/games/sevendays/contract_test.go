// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package sevendays_test

import (
	"testing"

	"github.com/gobha-me/arcadectl/internal/catalog"
	"github.com/gobha-me/arcadectl/internal/games/sevendays"
	"github.com/gobha-me/arcadectl/internal/platform/game"
)

func TestReleaseVersionSegmentBoundaries(t *testing.T) {
	definition := sevendays.Definition()
	for _, tc := range []struct {
		name    string
		version string
		valid   bool
	}{
		{name: "three-digit major and minor", version: "V999.999", valid: true},
		{name: "three-digit patch", version: "V999.999.999", valid: true},
		{name: "four-digit minor", version: "V2.1000"},
		{name: "four-digit patch", version: "V2.5.1000"},
		{name: "missing minor", version: "V2"},
		{name: "empty minor", version: "V2..5"},
		{name: "empty patch", version: "V2.5."},
		{name: "extra segment", version: "V2.5.1.0"},
		{name: "lowercase prefix", version: "v2.5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tag, err := game.ResolveVersionTag(definition, tc.version)
			if tc.valid {
				if err != nil || tag != tc.version {
					t.Fatalf("ResolveVersionTag(%q) = %q, %v, want %q", tc.version, tag, err, tc.version)
				}
				return
			}
			if err == nil || tag != "" {
				t.Fatalf("ResolveVersionTag(%q) = %q, %v, want empty tag and an error", tc.version, tag, err)
			}
		})
	}
}

func TestExperimentalAdapterUnavailableFromBuiltinsLookup(t *testing.T) {
	builtins, err := catalog.Builtins()
	if err != nil {
		t.Fatal(err)
	}
	id := sevendays.Definition().ID
	if _, err := builtins.Get(id); err == nil {
		t.Fatalf("Builtins().Get(%q) exposed the experimental adapter", id)
	}
}
