// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package game

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestCoreNeutralityAdversarialTermsAreOrderedAndUnique(t *testing.T) {
	const source = `package core
import "example.invalid/Factorio/adapter"
const endpoints = "SDTD 7DTD Seven_Days rcon 34197 27015 26900"
// Repeated and qualified terms still have one canonical finding each.
var legacyRCONPort = endpoints
var world = game.SevenDaysWorld
const again = "/factorio/saves 34197 26900"
// These boundary lookalikes must not add a finding.
var safe = "Configure UserConfigDir InClusterConfig 1269001 341970 1270150"
`
	want := []string{"factorio", "rcon", "7dtd", "sdtd", "sevendays", "34197", "27015", "26900"}
	if got := coreAdapterTerms(source); !reflect.DeepEqual(got, want) {
		t.Fatalf("qualified identifiers, constants and imports: got %v, want %v", got, want)
	}
}

func TestCoreNeutralityAdversarialMalformedHeaderFailsClosed(t *testing.T) {
	for _, tree := range []string{"internal", "cmd", "api"} {
		t.Run(tree, func(t *testing.T) {
			root := t.TempDir()
			for _, dir := range []string{"internal", "cmd", "api"} {
				if err := os.Mkdir(filepath.Join(root, dir), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(tree, "broken.go")
			if err := os.WriteFile(filepath.Join(root, path), []byte("package\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			scan, err := scanCoreNeutrality(root)
			if err == nil {
				t.Fatal("malformed production header passed the real scanner")
			}
			if !strings.Contains(err.Error(), "scan "+tree+":") || !strings.Contains(err.Error(), filepath.ToSlash(path)) {
				t.Errorf("header error lacks tree or offending path: %v", err)
			}
			if len(scan.visited) != 0 || len(scan.findings) != 0 {
				t.Errorf("unparsed production file was counted as scanned: %+v", scan)
			}
		})
	}
}

func TestCoreNeutralityAdversarialMissingLaterRootFailsClosed(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "internal"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "internal", "safe.go"), []byte("package internal\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	scan, err := scanCoreNeutrality(root)
	if err == nil || !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "scan cmd:") {
		t.Fatalf("missing cmd tree after a successful internal scan was accepted: %v", err)
	}
	if !reflect.DeepEqual(scan.visited, []string{"internal/safe.go"}) {
		t.Errorf("successful prefix was lost or missing tree counted: %v", scan.visited)
	}
	if len(scan.findings) != 0 {
		t.Errorf("neutral prefix gained forbidden vocabulary: %v", scan.findings)
	}
}
