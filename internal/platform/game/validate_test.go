// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package game

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func validDefinition() Definition {
	return Definition{
		ID:              "test-game",
		DisplayName:     "Test Game",
		ImageRepository: "registry.example/test/game",
		Endpoints: []Endpoint{{
			Name:          "players",
			Protocol:      ProtocolTCP,
			ContainerPort: 8080,
			Scope:         ScopePlayer,
		}},
		PersistentPaths:   []PersistentPath{{Name: "world", MountPath: "/srv/world"}},
		ReadinessEndpoint: "players",
		ReadinessMode:     ReadinessTCP,
		SettingsSchema:    []byte(`{"type":"object","additionalProperties":false}`),
		ConfigurationTargets: []ConfigurationTarget{{
			Name:      "server-config",
			MountPath: "/srv/world/config/server.conf",
		}},
		RenderSettings: func(json.RawMessage) (map[string][]byte, error) {
			return map[string][]byte{"server-config": []byte("enabled=true\n")}, nil
		},
		RuntimeIdentity: RuntimeIdentity{UserID: 1000, GroupID: 1000, FSGroup: 1000},
		Capabilities: Capabilities{
			ColdBackup: true,
			Restore:    true,
		},
	}
}

func TestPersistentMountPathLength(t *testing.T) {
	t.Parallel()

	ascii := strings.Repeat("/abc", 64)
	unicode := strings.Repeat("/abé", 64)
	backup := Capabilities{ColdBackup: true}
	recovery := Capabilities{ColdBackup: true, Restore: true}
	for _, tt := range []struct {
		name         string
		mount        string
		capabilities Capabilities
		wantError    bool
	}{
		{"256 characters", ascii, recovery, false},
		{"257 characters", ascii + "d", recovery, true},
		{"backup only", ascii + "d", backup, true},
		{"256 multibyte path characters", unicode, recovery, false},
		{"257 multibyte path characters", unicode + "é", recovery, true},
		{"without recovery", ascii + "d", Capabilities{}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := validDefinition()
			d.Capabilities = tt.capabilities
			d.PersistentPaths[0].MountPath = tt.mount
			d.ConfigurationTargets[0].MountPath = tt.mount + "/config/server.conf"
			err := d.Validate()
			if tt.wantError {
				if err == nil || !strings.Contains(err.Error(), "256") {
					t.Fatalf("expected mount path length error, got %v", err)
				}
			} else if err != nil {
				t.Fatalf("valid mount path rejected: %v", err)
			}
		})
	}
}

func TestDefinitionPersistentPathNames(t *testing.T) {
	t.Parallel()

	definition := validDefinition()
	definition.PersistentPaths[0].Name = "arcadectl-configuration"
	if err := definition.Validate(); err == nil || !strings.Contains(err.Error(), `persistent path name "arcadectl-configuration" is reserved`) {
		t.Fatalf("Validate() error = %v, want reserved persistent path name", err)
	}

	definition.PersistentPaths[0].Name = "arcadectl-configuration-data"
	definition.PersistentPaths = append(definition.PersistentPaths, PersistentPath{Name: "logs", MountPath: "/srv/logs"})
	if err := definition.Validate(); err != nil {
		t.Fatalf("Validate() rejected distinct persistent path names: %v", err)
	}
}

func TestDefinitionValidate(t *testing.T) {
	t.Parallel()

	if err := validDefinition().Validate(); err != nil {
		t.Fatalf("valid definition rejected: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*Definition)
		want   string
	}{
		{"bad id", func(d *Definition) { d.ID = "Bad ID" }, "game id"},
		{"missing image", func(d *Definition) { d.ImageRepository = "" }, "image repository"},
		{"digest in repository", func(d *Definition) { d.ImageRepository += "@sha256:deadbeef" }, "must not contain"},
		{"missing endpoints", func(d *Definition) { d.Endpoints = nil }, "at least one endpoint"},
		{"duplicate endpoint", func(d *Definition) { d.Endpoints = append(d.Endpoints, d.Endpoints[0]) }, "duplicated"},
		{"no player endpoint", func(d *Definition) { d.Endpoints[0].Scope = ScopeAdmin }, "player endpoint"},
		{"udp readiness", func(d *Definition) { d.Endpoints[0].Protocol = ProtocolUDP }, "must use TCP"},
		{"admin readiness", func(d *Definition) {
			d.Endpoints = append(d.Endpoints, Endpoint{Name: "admin", Protocol: ProtocolTCP, ContainerPort: 8081, Scope: ScopeAdmin})
			d.ReadinessEndpoint = "admin"
		}, "must be player-scoped"},
		{"private readiness on player endpoint", func(d *Definition) { d.ReadinessMode = ReadinessPrivateExec }, "administrator or internal"},
		{"unknown readiness mode", func(d *Definition) { d.ReadinessMode = "Shell" }, "unsupported readiness mode"},
		{"root persistence", func(d *Definition) { d.PersistentPaths[0].MountPath = "/" }, "non-root"},
		{"reserved persistence", func(d *Definition) { d.PersistentPaths[0].MountPath = "/arcadectl/data" }, "reserved platform mount"},
		{"overlapping persistence", func(d *Definition) {
			d.PersistentPaths = append(d.PersistentPaths, PersistentPath{Name: "nested", MountPath: "/srv/world/nested"})
		}, "overlaps"},
		{"root runtime user", func(d *Definition) { d.RuntimeIdentity.UserID = 0 }, "runtime user ID"},
		{"root runtime group", func(d *Definition) { d.RuntimeIdentity.GroupID = 0 }, "runtime group ID"},
		{"root runtime filesystem group", func(d *Definition) { d.RuntimeIdentity.FSGroup = 0 }, "filesystem group ID"},
		{"configuration outside data", func(d *Definition) { d.ConfigurationTargets[0].MountPath = "/etc/server.conf" }, "nested below"},
		{"duplicate configuration target", func(d *Definition) {
			d.ConfigurationTargets = append(d.ConfigurationTargets, d.ConfigurationTargets[0])
		}, "duplicated"},
		{"overlapping configuration target", func(d *Definition) {
			d.ConfigurationTargets = append(d.ConfigurationTargets, ConfigurationTarget{Name: "nested", MountPath: "/srv/world/config/server.conf/nested"})
		}, "overlaps"},
		{"restore without backup", func(d *Definition) { d.Capabilities.ColdBackup = false }, "requires cold backup"},
		{"missing schema", func(d *Definition) { d.SettingsSchema = nil }, "schema is required"},
		{"missing targets", func(d *Definition) { d.ConfigurationTargets = nil }, "configuration target"},
		{"missing renderer", func(d *Definition) { d.RenderSettings = nil }, "renderer is required"},
		{"non-object schema", func(d *Definition) { d.SettingsSchema = []byte(`{"type":"array"}`) }, "describe an object"},
		{"number outside OpenAPI decoder range", func(d *Definition) {
			d.SettingsSchema = []byte(`{"type":"object","examples":[{"value":1e400}]}`)
		}, "settings schema must be valid JSON"},
		{"invalid required keyword", func(d *Definition) {
			d.SettingsSchema = []byte(`{"type":"object","required":"name"}`)
		}, "compile settings schema"},
		{"nested reference", func(d *Definition) {
			d.SettingsSchema = []byte(`{"type":"object","properties":{"value":{"$ref":"https://example.invalid/schema"}}}`)
		}, "keyword \"$ref\" is not allowed"},
		{"oversized schema", func(d *Definition) { d.SettingsSchema = []byte(strings.Repeat(" ", 64*1024+1)) }, "64 KiB"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			definition := validDefinition()
			test.mutate(&definition)
			err := definition.Validate()
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Validate() error = %v, want substring %q", err, test.want)
			}
		})
	}
}

func TestDefinitionEndpointPortPairsAtBounds(t *testing.T) {
	t.Parallel()

	player := Endpoint{Name: "players", Protocol: ProtocolTCP, ContainerPort: 1, Scope: ScopePlayer}
	discovery := Endpoint{Name: "discovery", Protocol: ProtocolUDP, ContainerPort: 1, Scope: ScopePlayer}
	// These ports differ from port 1 in only the high bit.
	fallback := Endpoint{Name: "fallback", Protocol: ProtocolTCP, ContainerPort: 32769, Scope: ScopePlayer}
	broadcast := Endpoint{Name: "broadcast", Protocol: ProtocolUDP, ContainerPort: 32769, Scope: ScopePlayer}
	admin := Endpoint{Name: "control", Protocol: ProtocolTCP, ContainerPort: 65535, Scope: ScopeAdmin}
	internal := Endpoint{Name: "telemetry", Protocol: ProtocolUDP, ContainerPort: 65535, Scope: ScopeInternal}
	definition := validDefinition()
	definition.Endpoints = []Endpoint{player, admin, fallback, internal, discovery, broadcast}
	if err := definition.Validate(); err != nil {
		t.Fatalf("Validate() rejected distinct TCP and UDP endpoints on ports 1, 32769, and 65535: %v", err)
	}

	for _, test := range []struct {
		original Endpoint
		scope    EndpointScope
	}{
		{original: player, scope: ScopeAdmin},
		{original: discovery, scope: ScopeInternal},
		{original: fallback, scope: ScopeInternal},
		{original: broadcast, scope: ScopeAdmin},
		{original: admin, scope: ScopeInternal},
		{original: internal, scope: ScopeAdmin},
	} {
		t.Run(fmt.Sprintf("%s/%d", test.original.Protocol, test.original.ContainerPort), func(t *testing.T) {
			collision := definition.Clone()
			collision.Endpoints = append(collision.Endpoints, Endpoint{
				Name:          "shadow",
				Protocol:      test.original.Protocol,
				ContainerPort: test.original.ContainerPort,
				Scope:         test.scope,
			})
			err := collision.Validate()
			if err == nil {
				t.Fatalf("Validate() accepted shadow and %s sharing %s port %d", test.original.Name, test.original.Protocol, test.original.ContainerPort)
			}
			for _, detail := range []string{"shadow", test.original.Name, string(test.original.Protocol), fmt.Sprint(test.original.ContainerPort)} {
				if !strings.Contains(err.Error(), detail) {
					t.Errorf("Validate() error = %q, want it to identify %q", err, detail)
				}
			}
		})
	}
}

func TestResolvedImage(t *testing.T) {
	t.Parallel()

	digest := "sha256:" + strings.Repeat("a", 64)
	got, err := ResolvedImage("registry.example/game/server", digest)
	if err != nil {
		t.Fatalf("ResolvedImage() error = %v", err)
	}
	if want := "registry.example/game/server@" + digest; got != want {
		t.Fatalf("ResolvedImage() = %q, want %q", got, want)
	}

	if _, err := ResolvedImage("registry.example/game/server", "latest"); err == nil {
		t.Fatal("ResolvedImage() accepted a mutable tag")
	}
}

func TestCloneDoesNotAlias(t *testing.T) {
	t.Parallel()

	original := validDefinition()
	original.ShutdownGraceSeconds = new(int64(120))
	clone := original.Clone()
	*clone.ShutdownGraceSeconds = 60
	if *original.ShutdownGraceSeconds != 120 {
		t.Fatal("Clone() aliased shutdown grace")
	}
	clone.Endpoints[0].Name = "changed"
	clone.PersistentPaths[0].MountPath = "/changed"
	clone.ConfigurationTargets[0].MountPath = "/changed/config"
	clone.SettingsSchema[0] = 'x'

	if original.Endpoints[0].Name == "changed" || original.PersistentPaths[0].MountPath == "/changed" || original.ConfigurationTargets[0].MountPath == "/changed/config" || original.SettingsSchema[0] == 'x' {
		t.Fatal("Clone() returned aliased mutable data")
	}
}

func TestDefinitionPersistentPathLimit(t *testing.T) {
	t.Parallel()

	definition := validDefinition()
	for i := 2; i <= 16; i++ {
		name := fmt.Sprintf("data%d", i)
		definition.PersistentPaths = append(definition.PersistentPaths, PersistentPath{Name: name, MountPath: "/srv/" + name})
	}
	if err := definition.Validate(); err != nil {
		t.Fatalf("16 persistent paths: %v", err)
	}

	definition.PersistentPaths = append(definition.PersistentPaths, PersistentPath{Name: "extra", MountPath: "/srv/extra"})
	if err := definition.Validate(); err == nil || !strings.Contains(err.Error(), "at most 16 persistent paths") {
		t.Fatalf("17 persistent paths: got %v, want persistent path limit error", err)
	}
}

func TestDefinitionPlayerEndpointLimit(t *testing.T) {
	t.Parallel()

	definition := validDefinition()
	definition.Endpoints = append(definition.Endpoints,
		Endpoint{Name: "admin", Protocol: ProtocolTCP, ContainerPort: 8081, Scope: ScopeAdmin},
		Endpoint{Name: "internal", Protocol: ProtocolTCP, ContainerPort: 8082, Scope: ScopeInternal},
	)
	for i := 2; i <= 16; i++ {
		definition.Endpoints = append(definition.Endpoints, Endpoint{
			Name: fmt.Sprintf("player%d", i), Protocol: ProtocolUDP, ContainerPort: uint16(9000 + i), Scope: ScopePlayer,
		})
	}
	if err := definition.Validate(); err != nil {
		t.Fatalf("16 player endpoints plus admin and internal endpoints: %v", err)
	}

	definition.Endpoints = append(definition.Endpoints, Endpoint{
		Name: "extra", Protocol: ProtocolTCP, ContainerPort: 9017, Scope: ScopePlayer,
	})
	if err := definition.Validate(); err == nil || !strings.Contains(err.Error(), "at most 16 player endpoints") {
		t.Fatalf("17 player endpoints: got %v, want player endpoint limit error", err)
	}
}

func TestConfigurationDestinationComponentBytes(t *testing.T) {
	t.Parallel()

	ascii := strings.Repeat("a", 255)
	multibyte := strings.Repeat("é", 127) + "a"
	for _, tc := range []struct {
		name      string
		component string
		tooLong   bool
	}{
		{"ASCII 255", ascii, false},
		{"ASCII 256", ascii + "a", true},
		{"UTF-8 255", multibyte, false},
		{"UTF-8 256", multibyte + "a", true},
	} {
		for _, location := range []struct{ name, suffix string }{
			{"filename", ""},
			{"directory", "/nested/server.conf"},
		} {
			t.Run(location.name+"/"+tc.name, func(t *testing.T) {
				d := validDefinition()
				d.ConfigurationTargets[0].MountPath = "/srv/world/config/" + tc.component + location.suffix
				err := d.Validate()
				if !tc.tooLong {
					if err != nil {
						t.Fatalf("valid destination rejected: %v", err)
					}
					return
				}
				if err == nil || !strings.Contains(err.Error(), "server-config") ||
					!strings.Contains(err.Error(), "255 bytes") || len(err.Error()) > 200 {
					t.Fatalf("expected bounded target and component limit diagnostic, got %v", err)
				}
			})
		}
	}
}

func TestShutdownGraceSeconds(t *testing.T) {
	t.Parallel()
	for _, seconds := range []int64{-1, 0, 29, 30, 120, 300, 301} {
		d := validDefinition()
		d.ShutdownGraceSeconds = &seconds
		wantError := seconds < 30 || seconds > 300
		if err := d.Validate(); (err != nil) != wantError {
			t.Errorf("shutdown grace %d: Validate() = %v, want error %t", seconds, err, wantError)
		}
	}
}

func TestRuntimeScratch(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mount      string
		size       int64
		persistent PersistentPath
	}{
		{name: "valid", mount: "/srv/runtime", size: 512 << 20},
		{name: "unbounded", mount: "/srv/runtime"},
		{name: "negative limit", mount: "/srv/runtime", size: -1},
		{name: "relative", mount: "runtime", size: 1},
		{name: "root", mount: "/", size: 1},
		{name: "unclean", mount: "/srv/runtime/../world", size: 1},
		{name: "nul", mount: "/srv/runtime\x00", size: 1},
		{name: "reserved mount", mount: "/arcadectl/runtime", size: 1},
		{name: "same as world", mount: "/srv/world", size: 1},
		{name: "inside world", mount: "/srv/world/runtime", size: 1},
		{name: "covers world", mount: "/srv", size: 1},
		{name: "volume name collision", mount: "/srv/runtime", size: 1,
			persistent: PersistentPath{Name: RuntimeScratchVolumeName, MountPath: "/data/extra"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			definition := validDefinition()
			if tc.persistent.Name != "" {
				definition.PersistentPaths = append(definition.PersistentPaths, tc.persistent)
			}
			definition.RuntimeScratch = &RuntimeScratch{MountPath: tc.mount, SizeBytes: tc.size}
			if err := definition.Validate(); (err == nil) != (tc.name == "valid") {
				t.Fatalf("definition validation = %v", err)
			}
		})
	}
}

func TestCloneRuntimeScratch(t *testing.T) {
	definition := validDefinition()
	definition.RuntimeScratch = &RuntimeScratch{MountPath: "/srv/runtime", SizeBytes: 512 << 20}
	clone := definition.Clone()
	clone.RuntimeScratch.SizeBytes = 1
	if definition.RuntimeScratch.SizeBytes != 512<<20 {
		t.Fatal("cloning a definition aliases its runtime scratch")
	}
}
