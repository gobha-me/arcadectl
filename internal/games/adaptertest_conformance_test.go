// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package games_test

import (
	"encoding/json"
	"testing"

	"github.com/gobha-me/arcadectl/internal/games/adaptertest"
	"github.com/gobha-me/arcadectl/internal/games/factorio"
	"github.com/gobha-me/arcadectl/internal/games/synthetic"
)

func TestAdapterConformance(t *testing.T) {
	t.Parallel()
	private := json.RawMessage(`{"name":"test","visibility":"private"}`)
	echo := json.RawMessage(`{"seed":"alpha","motd":"Welcome"}`)
	for _, c := range []adaptertest.Case{
		{
			Definition: factorio.Definition(),
			Valid:      []json.RawMessage{private, json.RawMessage(`{"name":"local","visibility":"lan"}`)},
			Equivalent: [][2]json.RawMessage{{private, json.RawMessage(`{ "visibility": "private", "name": "test" }`)}},
			Invalid:    []json.RawMessage{json.RawMessage(`{}`), json.RawMessage(`{"name":"test","visibility":"invalid"}`)},
		},
		{
			Definition: synthetic.Definition(),
			Valid:      []json.RawMessage{json.RawMessage(`{}`), echo},
			Equivalent: [][2]json.RawMessage{{echo, json.RawMessage(`{ "motd": "Welcome", "seed": "alpha" }`)}},
			Invalid:    []json.RawMessage{json.RawMessage(`{"seed":"!"}`), json.RawMessage(`{"motd":42}`)},
		},
	} {
		t.Run(c.Definition.ID, func(t *testing.T) {
			t.Parallel()
			adaptertest.Run(t, c)
		})
	}
}
