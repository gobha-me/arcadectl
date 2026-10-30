// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

// Package sevendaystodie provides experimental, offline-tested adapter data.
// No game image or graceful-save behavior is certified; this definition is
// deliberately absent from the production catalog.
package sevendaystodie

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gobha-me/arcadectl/internal/platform/game"
)

const (
	dataRoot   = "/srv/sevendays"
	configPath = dataRoot + "/config/serverconfig.xml"
)

// Definition returns the restricted contract fixture. Its repository names the
// intended reviewed image, not a claim that an image has been published. Every
// workload must still select a separately verified digest.
func Definition() game.Definition {
	return game.Definition{
		Contract: game.ContractMetadata{Version: game.ContractVersion{Major: 1}, Revision: 1},
		ID:       "seven-days-to-die", DisplayName: "Seven Days to Die (experimental)",
		ImageRepository: "ghcr.io/gobha-me/arcadectl-sevendaystodie",
		// No tag/version policy: there is no curated image release to resolve yet.
		Endpoints: []game.Endpoint{
			{Name: "game-tcp", Protocol: game.ProtocolTCP, ContainerPort: 26900, Scope: game.ScopePlayer},
			{Name: "game-udp", Protocol: game.ProtocolUDP, ContainerPort: 26900, Scope: game.ScopePlayer},
			{Name: "peer-udp", Protocol: game.ProtocolUDP, ContainerPort: 26901, Scope: game.ScopePlayer},
			{Name: "query-udp", Protocol: game.ProtocolUDP, ContainerPort: 26902, Scope: game.ScopePlayer},
			{Name: "web-admin", Protocol: game.ProtocolTCP, ContainerPort: 8080, Scope: game.ScopeAdmin},
			{Name: "console-admin", Protocol: game.ProtocolTCP, ContainerPort: 8081, Scope: game.ScopeAdmin},
		},
		PersistentPaths:   []game.PersistentPath{{Name: "state", MountPath: dataRoot}},
		ReadinessEndpoint: "game-tcp", ReadinessMode: game.ReadinessTCP,
		SettingsSchema: json.RawMessage(`{
 "type":"object","additionalProperties":false,
 "properties":{
   "name":{"type":"string","minLength":1,"maxLength":80},
   "description":{"type":"string","maxLength":200},
   "maxPlayers":{"type":"integer","minimum":1,"maximum":16}
 },"required":["name"]
 }`),
		ConfigurationTargets: []game.ConfigurationTarget{{Name: "server-config", MountPath: configPath}},
		RenderSettings:       renderSettings,
		RuntimeIdentity:      game.RuntimeIdentity{UserID: 1000, GroupID: 1000, FSGroup: 1000},
		// These select generic cold data operations, not a certification result.
		// GracefulShutdown stays false until the exact image proves save-on-stop.
		Capabilities: game.Capabilities{ColdBackup: true, Restore: true, GracefulShutdown: false},
	}
}

type settings struct {
	name, description string
	maxPlayers        int
}
type property struct {
	Name  string `xml:"name,attr"`
	Value string `xml:"value,attr"`
}
type configuration struct {
	XMLName    xml.Name   `xml:"ServerSettings"`
	Properties []property `xml:"property"`
}

func renderSettings(raw json.RawMessage) (map[string][]byte, error) {
	input, err := decodeSettings(raw)
	if err != nil {
		return nil, err
	}
	config := configuration{Properties: []property{
		{"ServerName", input.name}, {"ServerDescription", input.description},
		{"ServerMaxPlayerCount", strconv.Itoa(input.maxPlayers)},
		{"ServerPort", "26900"}, {"ServerVisibility", "0"},
		{"ServerDisabledNetworkProtocols", "SteamNetworking"},
		{"WebDashboardEnabled", "false"}, {"ControlPanelEnabled", "false"}, {"TelnetEnabled", "false"},
		{"UserDataFolder", dataRoot + "/data"}, {"SaveGameFolder", dataRoot + "/data/Saves"},
		{"AdminFileName", "serveradmin.xml"}, {"GameWorld", "Navezgane"}, {"GameName", "Arcadectl"},
	}}
	contents, err := xml.MarshalIndent(config, "", "  ")
	if err != nil {
		return nil, errors.New("configuration could not be encoded")
	}
	contents = append([]byte(xml.Header), contents...)
	contents = append(contents, '\n')
	return map[string][]byte{"server-config": contents}, nil
}

// Decode exact keys and reject duplicates, nulls and trailing documents. The
// standard struct decoder's case-insensitive field matching is too permissive
// for an adapter's direct renderer entry point.
func decodeSettings(raw json.RawMessage) (settings, error) {
	if len(raw) > 64*1024 || !utf8.Valid(raw) {
		return settings{}, errors.New("settings must be bounded UTF-8 JSON")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return settings{}, errors.New("settings must be an object")
	}
	result := settings{maxPlayers: 8}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return settings{}, errors.New("settings keys must be unique")
		}
		seen[key] = true
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil || bytes.Equal(value, []byte("null")) {
			return settings{}, errors.New("settings value is invalid")
		}
		switch key {
		case "name":
			err = json.Unmarshal(value, &result.name)
		case "description":
			err = json.Unmarshal(value, &result.description)
		case "maxPlayers":
			err = json.Unmarshal(value, &result.maxPlayers)
		default:
			return settings{}, errors.New("unsupported setting")
		}
		if err != nil {
			return settings{}, errors.New("settings value has an invalid type")
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return settings{}, errors.New("settings object is incomplete")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return settings{}, errors.New("settings must contain one JSON document")
	}
	if strings.TrimSpace(result.name) == "" || utf8.RuneCountInString(result.name) > 80 || !safeXMLText(result.name) {
		return settings{}, errors.New("name must be bounded non-empty XML text")
	}
	if utf8.RuneCountInString(result.description) > 200 || !safeXMLText(result.description) {
		return settings{}, errors.New("description must be bounded XML text")
	}
	if result.maxPlayers < 1 || result.maxPlayers > 16 {
		return settings{}, errors.New("maxPlayers must be between 1 and 16")
	}
	return result, nil
}

func safeXMLText(value string) bool {
	for _, character := range value {
		if character < 0x20 || character == 0x7f || character == 0xfffd || character == 0xfffe || character == 0xffff {
			return false
		}
	}
	return true
}
