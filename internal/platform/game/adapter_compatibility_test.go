// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package game_test

import (
	"testing"

	"github.com/gobha-me/arcadectl/internal/games/factorio"
	"github.com/gobha-me/arcadectl/internal/games/synthetic"
	"github.com/gobha-me/arcadectl/internal/platform/game"
)

func TestExistingAdapterDefinitionsValidate(t *testing.T) {
	t.Parallel()

	for _, definition := range []game.Definition{factorio.Definition(), synthetic.Definition()} {
		t.Run(definition.ID, func(t *testing.T) {
			if err := definition.Validate(); err != nil {
				t.Fatalf("Validate() rejected adapter %q: %v", definition.ID, err)
			}
		})
	}
}
