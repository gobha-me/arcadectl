// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package catalog

import (
	"encoding/json"

	"github.com/gobha-me/arcadectl/internal/games/factorio"
	"github.com/gobha-me/arcadectl/internal/platform/game"
)

// WebPreset identifies the built-in one-click deployment and its player endpoint.
type WebPreset struct {
	GameID         string
	ImageVersion   string
	PlayerEndpoint game.Endpoint
}

// DefaultWebPreset selects the current v1 Web UI deployment and its LAN game port.
func DefaultWebPreset() WebPreset {
	definition := factorio.Definition()
	preset := WebPreset{GameID: definition.ID, ImageVersion: "2.0.76"}
	for _, endpoint := range definition.Endpoints {
		if endpoint.Name == "game" && endpoint.Scope == game.ScopePlayer && endpoint.Protocol == game.ProtocolUDP {
			preset.PlayerEndpoint = endpoint
			break
		}
	}
	return preset
}

// DefaultWebSettings supplies the selected adapter's default server settings.
func DefaultWebSettings(name string) json.RawMessage {
	settings, _ := json.Marshal(map[string]string{"name": name, "visibility": "lan"})
	return settings
}
