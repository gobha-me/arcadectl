// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package game

import (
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

func TestDefinitionRejectsDuplicatePortWithinPrivateScope(t *testing.T) {
	t.Parallel()

	for _, scope := range []EndpointScope{ScopeAdmin, ScopeInternal} {
		t.Run(string(scope), func(t *testing.T) {
			definition := validDefinition()
			first := Endpoint{Name: "private-first", Protocol: ProtocolTCP, ContainerPort: 8081, Scope: scope}
			last := Endpoint{Name: "private-last", Protocol: ProtocolUDP, ContainerPort: 8081, Scope: scope}
			definition.Endpoints = []Endpoint{first, definition.Endpoints[0], last}
			if err := definition.Validate(); err != nil {
				t.Fatalf("Validate() rejected distinct protocols on a shared %s port: %v", scope, err)
			}

			definition.Endpoints[2].Protocol = first.Protocol
			err := definition.Validate()
			if err == nil || !strings.Contains(err.Error(), strconv.Quote(last.Name)) {
				t.Fatalf("Validate() error = %v, want duplicate %s port on %q", err, scope, last.Name)
			}
		})
	}
}

func TestDefinitionSharedPortRequiresDistinctNames(t *testing.T) {
	t.Parallel()

	definition := validDefinition()
	udp := definition.Endpoints[0]
	udp.Protocol = ProtocolUDP
	definition.Endpoints = append(definition.Endpoints, udp)
	err := definition.Validate()
	if err == nil || !strings.Contains(err.Error(), strconv.Quote(udp.Name)) || !strings.Contains(err.Error(), "duplicat") {
		t.Fatalf("Validate() error = %v, want duplicate name %q across TCP and UDP", err, udp.Name)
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

func TestDefinitionEndpointPortNames(t *testing.T) {
	for _, scope := range []EndpointScope{ScopePlayer, ScopeAdmin, ScopeInternal} {
		for _, test := range []struct {
			name  string
			valid bool
		}{
			{"a", true}, {strings.Repeat("a", 15), true}, {"a123456-7890123", true},
			{"a12-3456-789012", true}, {"game-tcp", true},
			{strings.Repeat("a", 16), false}, {strings.Repeat("a", 63), false},
			{"123", false}, {"game--tcp", false}, {"-game", false}, {"game-", false},
			{"Game", false}, {"game_tcp", false}, {"", false},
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
