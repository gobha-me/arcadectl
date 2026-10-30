// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package game

import (
	"strings"
	"testing"
)

// These are generic requirements from the second-game spike, not a game
// identifier/port branch in platform behavior.
func TestMixedTransportAndPrivateControlRequirements(t *testing.T) {
	t.Parallel()
	definition := validDefinition()
	definition.Endpoints = []Endpoint{
		{Name: "players-tcp", Protocol: ProtocolTCP, ContainerPort: 19000, Scope: ScopePlayer},
		{Name: "players-udp", Protocol: ProtocolUDP, ContainerPort: 19000, Scope: ScopePlayer},
		{Name: "peer-udp", Protocol: ProtocolUDP, ContainerPort: 19001, Scope: ScopePlayer},
		{Name: "query-udp", Protocol: ProtocolUDP, ContainerPort: 19002, Scope: ScopePlayer},
		{Name: "control", Protocol: ProtocolTCP, ContainerPort: 19010, Scope: ScopeInternal},
	}
	definition.ReadinessEndpoint = "players-tcp"
	if err := definition.Validate(); err != nil {
		t.Fatalf("existing contract cannot express mixed transport requirements: %v", err)
	}
	definition.ReadinessEndpoint = "control"
	definition.ReadinessMode = ReadinessPrivateExec
	if err := definition.Validate(); err != nil {
		t.Fatalf("fixed private helper cannot be expressed: %v", err)
	}
	for _, mode := range []ReadinessMode{ReadinessTCP, "TelnetCommand", "Shell"} {
		definition.ReadinessMode = mode
		if err := definition.Validate(); err == nil {
			t.Fatalf("private control endpoint accepted mode %q", mode)
		}
	}
}

func TestSecondLayoutRequirementsKeepConfigurationUnderData(t *testing.T) {
	t.Parallel()
	for _, root := range []string{"/srv/state", "/var/lib/world"} {
		definition := validDefinition()
		definition.PersistentPaths = []PersistentPath{{Name: "state", MountPath: root}}
		definition.ConfigurationTargets = []ConfigurationTarget{{Name: "config", MountPath: root + "/config/server.xml"}}
		if err := definition.Validate(); err != nil {
			t.Fatalf("static XML destination rejected: %v", err)
		}
		for _, badPath := range []string{root, root + "/../outside.xml", root + "-other/server.xml", "/etc/server.xml"} {
			definition.ConfigurationTargets[0].MountPath = badPath
			err := definition.Validate()
			if err == nil || (!strings.Contains(err.Error(), "configuration") && !strings.Contains(err.Error(), "nested")) {
				t.Fatalf("unsafe data/config destination accepted: %v", err)
			}
		}
	}
}
