// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package factorio

import (
	"strings"
	"testing"

	"github.com/gobha-me/arcadectl/internal/platform/game"
)

func TestOptionInventoryAndRenderBytes(t *testing.T) {
	d := Definition()
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	s := d.Options
	if s == nil || len(s.Supported) != 4 || len(s.Unsupported) != 1 || s.Unsupported["public"] == "" {
		t.Fatalf("inventory: %+v", s)
	}
	for i, id := range []string{"name", "description", "maxPlayers", "visibility"} {
		o := s.Supported[i]
		if o.ID != id || o.Lifecycle != game.Restart {
			t.Fatalf("unexpected option %+v", o)
		}
	}
	desc, limit := s.Supported[1], s.Supported[2]
	if desc.Omission != game.UseDefault || string(desc.Default) != `""` || limit.Omission != game.RendererDefined || limit.Default != nil || limit.Minimum != 1 || limit.Maximum != 65535 {
		t.Fatalf("omission mismatch: %+v %+v", desc, limit)
	}
	for _, tc := range []struct{ input, want string }{
		{`{"name":"Factory","visibility":"private"}`, `{
  "name": "Factory",
  "description": "",
  "max_players": 0,
  "visibility": {
    "public": false,
    "lan": false
  }
}
`},
		{`{"name":"Factory","description":"safe","maxPlayers":16,"visibility":"lan"}`, `{
  "name": "Factory",
  "description": "safe",
  "max_players": 16,
  "visibility": {
    "public": false,
    "lan": true
  }
}
`},
	} {
		files, err := d.RenderSettingsFiles([]byte(tc.input))
		if err != nil || len(files) != 1 || string(files[0].Contents) != tc.want {
			t.Fatalf("render: %s %v", files, err)
		}
	}
}

func TestRejectTrailingSettings(t *testing.T) {
	for _, tc := range []struct{ suffix, want string }{
		{" {}", "must contain one JSON value"},
		{" {", "decode trailing Factorio settings"},
	} {
		_, err := Definition().RenderSettingsFiles([]byte(`{"name":"Factory","visibility":"private"}` + tc.suffix))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("want %q, got %v", tc.want, err)
		}
	}
}
