// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package sevendaystodie_test

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"strings"
	"testing"

	"github.com/gobha-me/arcadectl/internal/catalog"
	"github.com/gobha-me/arcadectl/internal/games/conformance"
	"github.com/gobha-me/arcadectl/internal/games/sevendaystodie"
	"github.com/gobha-me/arcadectl/internal/platform/game"
)

// Inspect through an independent XML decoder rather than the renderer's structs.
func properties(t testing.TB, contents []byte) map[string]string {
	t.Helper()
	decoder := xml.NewDecoder(bytes.NewReader(contents))
	root, err := decoder.Token()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := root.(xml.ProcInst); ok {
		root, err = decoder.Token()
		if err != nil {
			t.Fatal(err)
		}
	}
	// xml.Header ends in a newline; skip insignificant whitespace.
	for {
		if _, ok := root.(xml.CharData); !ok {
			break
		}
		root, err = decoder.Token()
		if err != nil {
			t.Fatal(err)
		}
	}
	start, ok := root.(xml.StartElement)
	if !ok || start.Name.Local != "ServerSettings" || len(start.Attr) != 0 {
		t.Fatal("unexpected configuration root")
	}
	result := map[string]string{}
	for {
		token, err := decoder.Token()
		if err != nil {
			t.Fatal(err)
		}
		switch token := token.(type) {
		case xml.StartElement:
			if token.Name.Local != "property" || len(token.Attr) != 2 {
				t.Fatal("injected XML structure")
			}
			key, value := "", ""
			for _, attribute := range token.Attr {
				switch attribute.Name.Local {
				case "name":
					key = attribute.Value
				case "value":
					value = attribute.Value
				default:
					t.Fatal("injected property attribute")
				}
			}
			if key == "" {
				t.Fatal("missing property name")
			}
			if _, duplicate := result[key]; duplicate {
				t.Fatal("duplicate property")
			}
			result[key] = value
		case xml.EndElement:
			if token.Name.Local == "ServerSettings" {
				return result
			}
		case xml.CharData:
			if strings.TrimSpace(string(token)) != "" {
				t.Fatal("injected XML text")
			}
		default:
			t.Fatal("unexpected XML construct")
		}
	}
}

func TestStructuredXMLAndFixedDataPolicy(t *testing.T) {
	t.Parallel()
	d := sevendaystodie.Definition()
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	input := map[string]any{"name": `Hello "friends" & <property name="TelnetEnabled" value="true"/>`, "description": "雪 & <world>", "maxPlayers": 16}
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	before := bytes.Clone(raw)
	files, err := d.RenderSettingsFiles(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Name != "server-config" || files[0].MountPath != "/srv/sevendays/config/serverconfig.xml" {
		t.Fatalf("unexpected artifacts: %+v", files)
	}
	if !bytes.Equal(raw, before) {
		t.Fatal("renderer mutated caller input")
	}
	values := properties(t, files[0].Contents)
	expected := map[string]string{
		"ServerName": input["name"].(string), "ServerDescription": input["description"].(string), "ServerMaxPlayerCount": "16",
		"ServerPort": "26900", "ServerVisibility": "0", "ServerDisabledNetworkProtocols": "SteamNetworking",
		"WebDashboardEnabled": "false", "ControlPanelEnabled": "false", "TelnetEnabled": "false",
		"UserDataFolder": "/srv/sevendays/data", "SaveGameFolder": "/srv/sevendays/data/Saves",
		"AdminFileName": "serveradmin.xml", "GameWorld": "Navezgane", "GameName": "Arcadectl",
	}
	if len(values) != len(expected) {
		t.Fatalf("properties=%d want %d", len(values), len(expected))
	}
	for key, want := range expected {
		if got, exists := values[key]; !exists || got != want {
			t.Fatalf("property %s=%q want %q", key, got, want)
		}
	}
	if d.VersionPolicy != nil || d.Capabilities.GracefulShutdown {
		t.Fatal("uncertified version or graceful-save claim enabled")
	}
	if _, err := game.ResolveVersionTag(d, "latest"); err == nil {
		t.Fatal("unreviewed version selector accepted")
	}
	builtins, err := catalog.Builtins()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := builtins.Get(d.ID); err == nil {
		t.Fatal("experimental adapter entered production catalog")
	}
}

func TestAdversarialSettingsFailClosed(t *testing.T) {
	t.Parallel()
	d := sevendaystodie.Definition()
	cases := []string{
		``, `null`, `[]`, `{`, `{"name":"x"} {}`, `{"name":"x"} trailing`,
		`{"name":"x","name":"y"}`, `{"Name":"x"}`, `{"name":null}`, `{"name":1}`, `{"name":""}`, `{"name":"   "}`,
		`{"name":"x","description":null}`, `{"name":"x","description":true}`,
		`{"name":"x","maxPlayers":null}`, `{"name":"x","maxPlayers":0}`, `{"name":"x","maxPlayers":17}`, `{"name":"x","maxPlayers":1.5}`, `{"name":"x","maxPlayers":"8"}`, `{"name":"x","maxPlayers":1e100}`,
		`{"name":"x","password":"credential-canary"}`, `{"name":"x","telnetPassword":"credential-canary"}`,
		`{"name":"x","command":"arbitrary"}`, `{"name":"x","userDataFolder":"/etc"}`, `{"name":"x","world":"../../outside"}`,
		`{"name":"x","properties":{"TelnetEnabled":true}}`, `{"name":"x","image":"mutable:tag"}`,
		`{"name":"x\nforged-line"}`, `{"name":"x","description":"\u0000"}`, `{"name":"\ud800"}`, `{"name":"\ufffe"}`, `{"name":"\uffff"}`, `{"name":"\u007f"}`,
		`{"name":"` + strings.Repeat("x", 81) + `"}`, `{"name":"x","description":"` + strings.Repeat("x", 201) + `"}`,
		`{"name":"x","maxPlayers":8,"maxPlayers":9}`,
	}
	cases = append(cases, string([]byte{'{', '"', 'n', 'a', 'm', 'e', '"', ':', '"', 0xff, '"', '}'}), strings.Repeat(" ", 64*1024+1))
	for i, raw := range cases {
		files, err := d.RenderSettingsFiles(json.RawMessage(raw))
		if err == nil || files != nil {
			t.Fatalf("unsafe case %d accepted", i)
		}
		if strings.Contains(err.Error(), "credential-canary") {
			t.Fatal("error reflected credential canary")
		}
	}
}

func TestBoundsDefaultsAndSharedCertification(t *testing.T) {
	t.Parallel()
	d := sevendaystodie.Definition()
	for _, raw := range []json.RawMessage{json.RawMessage(`{"name":"x"}`), json.RawMessage(`{"name":"` + strings.Repeat("雪", 80) + `","description":"` + strings.Repeat("雪", 200) + `","maxPlayers":1}`)} {
		files, err := d.RenderSettingsFiles(raw)
		if err != nil {
			t.Fatal(err)
		}
		values := properties(t, files[0].Contents)
		if bytes.Equal(raw, []byte(`{"name":"x"}`)) && values["ServerMaxPlayerCount"] != "8" {
			t.Fatal("missing default player count")
		}
		r := conformance.Run(d, conformance.Candidate{PlatformRevision: strings.Repeat("a", 40), PlatformVersion: "unknown", GameVersion: "unknown", ImageDigest: "sha256:" + strings.Repeat("a", 64)}, conformance.Fixtures{Valid: []json.RawMessage{raw}, Invalid: []json.RawMessage{json.RawMessage(`{"name":"x","password":"credential-canary"}`)}}, nil)
		if r.State != conformance.Experimental || r.Lifecycle != nil {
			t.Fatalf("fast certification failed or overstated: %+v", r.Checks)
		}
	}
}

func FuzzRendererConfinesArtifacts(f *testing.F) {
	for _, seed := range []string{`{"name":"test"}`, `{"name":"<&\"","description":"world"}`, `{"name":"x","maxPlayers":0}`, `{"name":"x","command":"shutdown"}`, `null`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		d := sevendaystodie.Definition()
		files, err := d.RenderSettingsFiles(json.RawMessage(raw))
		if err != nil {
			if files != nil {
				t.Fatal("failed render returned files")
			}
			return
		}
		if len(files) != 1 || files[0].MountPath != "/srv/sevendays/config/serverconfig.xml" {
			t.Fatal("renderer escaped static artifacts")
		}
		values := properties(t, files[0].Contents)
		if len(values) != 14 || values["TelnetEnabled"] != "false" || values["WebDashboardEnabled"] != "false" || values["UserDataFolder"] != "/srv/sevendays/data" || values["GameName"] != "Arcadectl" {
			t.Fatal("user input changed static policy")
		}
	})
}
