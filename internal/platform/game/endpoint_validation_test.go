// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package game

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

func TestDefinitionRejectsDuplicateProtocolPortPairs(t *testing.T) {
	for _, protocol := range []Protocol{ProtocolTCP, ProtocolUDP} {
		for _, scope := range []EndpointScope{ScopePlayer, ScopeAdmin, ScopeInternal} {
			t.Run(string(protocol)+"/"+string(scope), func(t *testing.T) {
				definition := validDefinition()
				definition.ReadinessEndpoint, definition.ReadinessMode = "", ""
				definition.Endpoints[0].Protocol = protocol
				definition.Endpoints = append(definition.Endpoints, Endpoint{
					Name: "shadow", Protocol: protocol, ContainerPort: 8080, Scope: scope,
				})
				err := definition.Validate()
				if err == nil || !strings.Contains(err.Error(), "shadow") || !strings.Contains(err.Error(), "duplicat") {
					t.Fatalf("duplicate %s port across %s scope: got %v", protocol, scope, err)
				}
			})
		}
	}
}

func TestDefinitionAllowsSamePortAcrossProtocols(t *testing.T) {
	for _, reversed := range []bool{false, true} {
		definition := validDefinition()
		definition.Endpoints = append(definition.Endpoints, Endpoint{
			Name: "datagrams", Protocol: ProtocolUDP, ContainerPort: 8080, Scope: ScopePlayer,
		})
		if reversed {
			definition.Endpoints[0], definition.Endpoints[1] = definition.Endpoints[1], definition.Endpoints[0]
		}
		if err := definition.Validate(); err != nil {
			t.Fatalf("distinct TCP/UDP endpoints on the same port (reversed=%v): %v", reversed, err)
		}
	}
}

func TestDefinitionRejectsUnsupportedSharedPortEndpoints(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name     string
		protocol Protocol
		scope    EndpointScope
		want     string
	}{
		{"third transport", "SCTP", ScopePlayer, `unsupported protocol "SCTP"`},
		{"lowercase transport", "udp", ScopePlayer, `unsupported protocol "udp"`},
		{"unknown scope", ProtocolUDP, "public", `unsupported scope "public"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			definition := validDefinition()
			endpoint := Endpoint{
				Name:          "secondary",
				Protocol:      test.protocol,
				ContainerPort: definition.Endpoints[0].ContainerPort,
				Scope:         test.scope,
			}
			definition.Endpoints = append(definition.Endpoints, endpoint)
			err := definition.Validate()
			if err == nil || !strings.Contains(err.Error(), strconv.Quote(endpoint.Name)) || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Validate() error = %v, want endpoint %q and %q", err, endpoint.Name, test.want)
			}
		})
	}
}

func TestDefinitionRejectsDuplicatePortAcrossPrivateEndpoints(t *testing.T) {
	t.Parallel()

	for _, scopes := range [][2]EndpointScope{
		{ScopeAdmin, ScopeAdmin},
		{ScopeAdmin, ScopeInternal},
		{ScopeInternal, ScopeAdmin},
		{ScopeInternal, ScopeInternal},
	} {
		tcpScope, udpScope := scopes[0], scopes[1]
		for _, duplicate := range []Protocol{ProtocolTCP, ProtocolUDP} {
			t.Run(string(tcpScope)+"/"+string(udpScope)+"/"+string(duplicate), func(t *testing.T) {
				const port = 8081
				definition := validDefinition()
				tcp := Endpoint{Name: "private-tcp", Protocol: ProtocolTCP, ContainerPort: port, Scope: tcpScope}
				udp := Endpoint{Name: "private-udp", Protocol: ProtocolUDP, ContainerPort: port, Scope: udpScope}
				definition.Endpoints = []Endpoint{tcp, definition.Endpoints[0], udp}
				if err := definition.Validate(); err != nil {
					t.Fatalf("Validate() rejected distinct protocols on shared port %d: %v", port, err)
				}

				definition.Endpoints[0].Protocol = duplicate
				definition.Endpoints[2].Protocol = duplicate
				err := definition.Validate()
				if err == nil {
					t.Fatalf("Validate() accepted two %s endpoints on port %d", duplicate, port)
				}
				for _, detail := range []string{strconv.Quote(tcp.Name), strconv.Quote(udp.Name), string(duplicate), strconv.Itoa(port)} {
					if !strings.Contains(err.Error(), detail) {
						t.Errorf("Validate() error = %q, want it to identify %q", err, detail)
					}
				}

				definition.Endpoints[2].ContainerPort = port + 1
				if err := definition.Validate(); err != nil {
					t.Fatalf("Validate() rejected adjacent %s ports: %v", duplicate, err)
				}
			})
		}
	}
}

func TestDefinitionSharedPortRequiresDistinctNames(t *testing.T) {
	t.Parallel()

	const tcpName, udpName = "game-endpoint-a", "game-endpoint-b"
	for _, scope := range []EndpointScope{ScopePlayer, ScopeAdmin, ScopeInternal} {
		t.Run(string(scope), func(t *testing.T) {
			definition := validDefinition()
			definition.Endpoints[0].Name = tcpName
			definition.ReadinessEndpoint = tcpName
			definition.Endpoints = append(definition.Endpoints, Endpoint{
				Name: udpName, Protocol: ProtocolUDP, ContainerPort: definition.Endpoints[0].ContainerPort, Scope: scope,
			})
			if err := definition.Validate(); err != nil {
				t.Fatalf("Validate() rejected distinct 15-character names on a shared port: %v", err)
			}

			definition.Endpoints[1].Name = tcpName
			err := definition.Validate()
			if err == nil || !strings.Contains(err.Error(), strconv.Quote(tcpName)) || !strings.Contains(err.Error(), "duplicat") {
				t.Fatalf("Validate() error = %v, want duplicate name %q across TCP and UDP", err, tcpName)
			}
		})
	}
}

func TestDefinitionPortNameLimitPreservesPersistentPathNames(t *testing.T) {
	t.Parallel()

	const portName = "secondary-world"
	const longName = portName + "s"
	definition := validDefinition()
	definition.PersistentPaths[0].Name = longName
	definition.Endpoints = append(definition.Endpoints, Endpoint{
		Name: portName, Protocol: ProtocolUDP, ContainerPort: definition.Endpoints[0].ContainerPort, Scope: ScopePlayer,
	})
	if err := definition.Validate(); err != nil {
		t.Fatalf("Validate() rejected a 15-character port name or a 16-character persistent path name: %v", err)
	}

	definition.Endpoints[1].Name = longName
	err := definition.Validate()
	if err == nil || !strings.Contains(err.Error(), strconv.Quote(longName)) {
		t.Fatalf("Validate() error = %v, want rejection naming the 16-character endpoint %q", err, longName)
	}
}

func TestDefinitionPortNameRulesPreserveConfigurationTargetNames(t *testing.T) {
	t.Parallel()

	const name = "server--config"
	definition := validDefinition()
	definition.ConfigurationTargets[0].Name = name
	definition.RenderSettings = func(json.RawMessage) (map[string][]byte, error) {
		return map[string][]byte{name: []byte("enabled=true\n")}, nil
	}
	if err := definition.Validate(); err != nil {
		t.Fatalf("Validate() rejected configuration target %q: %v", name, err)
	}

	definition.Endpoints = append(definition.Endpoints, Endpoint{
		Name:          name,
		Protocol:      ProtocolUDP,
		ContainerPort: definition.Endpoints[0].ContainerPort,
		Scope:         ScopeInternal,
	})
	err := definition.Validate()
	if err == nil || !strings.Contains(err.Error(), strconv.Quote(name)) {
		t.Fatalf("Validate() error = %v, want rejection naming the internal endpoint %q", err, name)
	}
}

func TestDefinitionEndpointPortNames(t *testing.T) {
	for _, scope := range []EndpointScope{ScopePlayer, ScopeAdmin, ScopeInternal} {
		for _, test := range []struct {
			name  string
			valid bool
		}{
			{"a", true}, {strings.Repeat("a", 15), true}, {"a123456-7890123", true},
			{"a12-3456-789012", true}, {"game-tcp", true}, {"a-1-b-2-c-3-d-4", true},
			{strings.Repeat("a", 16), false}, {strings.Repeat("a", 63), false},
			{"123", false}, {"game--tcp", false}, {"a-1-b-2-c-3--d4", false}, {"-game", false}, {"game-", false},
			{"1-game", false}, {"Game", false}, {"game_tcp", false}, {"", false},
		} {
			t.Run(string(scope)+"/"+strconv.Quote(test.name), func(t *testing.T) {
				definition := validDefinition()
				definition.Endpoints = append(definition.Endpoints, Endpoint{
					Name: test.name, Protocol: ProtocolTCP, ContainerPort: 8081, Scope: scope,
				})
				err := definition.Validate()
				if test.valid {
					if err != nil {
						t.Fatalf("valid endpoint name %q: %v", test.name, err)
					}
				} else if err == nil || !strings.Contains(err.Error(), strconv.Quote(test.name)) {
					t.Fatalf("invalid endpoint name %q: got %v", test.name, err)
				}
			})
		}
	}
}
