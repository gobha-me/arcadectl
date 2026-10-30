// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package game

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestContractCompatibility(t *testing.T) {
	t.Parallel()
	tests := []struct {
		adapter, platform ContractVersion
		want              bool
	}{
		{ContractVersion{}, ContractVersion{}, false},
		{ContractVersion{}, ContractVersion{Major: 1}, false},
		{ContractVersion{Major: 1}, ContractVersion{}, false},
		{ContractVersion{Major: 1}, ContractVersion{Major: 1}, true},
		{ContractVersion{Major: 1}, ContractVersion{Major: 1, Minor: 1}, true},
		{ContractVersion{Major: 1, Minor: 1}, ContractVersion{Major: 1, Minor: 1}, true},
		{ContractVersion{Major: 1, Minor: 2}, ContractVersion{Major: 1, Minor: 1}, false},
		{ContractVersion{Major: 1}, ContractVersion{Major: 2}, false},
		{ContractVersion{Major: 2}, ContractVersion{Major: 1}, false},
	}
	for _, test := range tests {
		if got := test.adapter.SupportedBy(test.platform); got != test.want {
			t.Errorf("%+v supported by %+v = %v, want %v", test.adapter, test.platform, got, test.want)
		}
	}
	if got := CurrentContractVersion(); got != (ContractVersion{Major: 1}) {
		t.Fatalf("current contract changed without updating compatibility fixtures: %+v", got)
	}
}

func TestUnsupportedContractNeverCallsRenderer(t *testing.T) {
	t.Parallel()
	for _, metadata := range []ContractMetadata{
		{},
		{Version: ContractVersion{Major: 1}},
		{Version: ContractVersion{Major: 1, Minor: 1}, Revision: 1},
		{Version: ContractVersion{Major: 2}, Revision: 1},
	} {
		definition := validDefinition()
		definition.Contract = metadata
		called := false
		definition.RenderSettings = func(json.RawMessage) (map[string][]byte, error) {
			called = true
			return nil, nil
		}
		if err := definition.Validate(); err == nil {
			t.Errorf("Validate accepted %+v", metadata)
		}
		if files, err := definition.RenderSettingsFiles(json.RawMessage(`{}`)); err == nil || files != nil {
			t.Errorf("RenderSettingsFiles accepted %+v: files=%v err=%v", metadata, files, err)
		}
		if digest, err := definition.SettingsDigest(json.RawMessage(`{}`)); err == nil || digest != "" {
			t.Errorf("SettingsDigest accepted %+v: digest=%q err=%v", metadata, digest, err)
		}
		if called {
			t.Fatal("incompatible adapter renderer executed")
		}
	}
	definition := validDefinition()
	definition.Contract.Revision = 0
	if err := definition.Validate(); err == nil || !strings.Contains(err.Error(), "revision") {
		t.Fatalf("missing revision error = %v", err)
	}
}
