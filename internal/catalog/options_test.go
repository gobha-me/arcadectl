// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package catalog

import (
	"reflect"
	"testing"

	"github.com/gobha-me/arcadectl/internal/games/factorio"
	"github.com/gobha-me/arcadectl/internal/platform/game"
)

func TestIsolatedOptions(t *testing.T) {
	d := factorio.Definition()
	c, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	get := func() game.Definition {
		v, err := c.Get(d.ID)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for i, v := range []game.Definition{d.Clone(), get(), c.List()[0], d} {
		v.Options.Version++
		v.Options.Supported[0].Label = "changed"
		v.Options.Supported[1].Default[0] = '!'
		v.Options.Supported[3].Enum[0] = "changed"
		v.Options.Unsupported["public"] = "changed"
		if !reflect.DeepEqual(get().Options, factorio.Definition().Options) {
			t.Fatal("catalog metadata aliased")
		}
		if i < 3 && !reflect.DeepEqual(d.Options, factorio.Definition().Options) {
			t.Fatal("source metadata aliased")
		}
	}
}
