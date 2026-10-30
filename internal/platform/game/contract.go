// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package game

import "errors"

// ContractVersion versions every part of Definition, including renderer
// semantics and safety invariants. Minor releases may only add optional typed
// capabilities; changes to existing behavior require a new major version.
type ContractVersion struct {
	Major uint16 `json:"major"`
	Minor uint16 `json:"minor"`
}

// SupportedBy reports whether a platform can implement this contract. An
// adapter must explicitly select a version; zero is never a legacy fallback.
func (v ContractVersion) SupportedBy(platform ContractVersion) bool {
	return v.Major != 0 && v.Major == platform.Major && v.Minor <= platform.Minor
}

// CurrentContractVersion returns a value, not mutable global compatibility
// state. Existing adapters retain their declared version across upgrades.
func CurrentContractVersion() ContractVersion {
	return ContractVersion{Major: 1}
}

// ContractMetadata identifies a reviewed adapter revision independently from
// the game version and OCI image digest. Any change to a definition, schema,
// renderer or certified image expectations increments Revision.
type ContractMetadata struct {
	Version  ContractVersion `json:"version"`
	Revision uint32          `json:"revision"`
}

// Validate fails closed before a definition enters a catalog or its settings
// renderer executes. Compatibility never silently downgrades a definition.
func (c ContractMetadata) Validate() error {
	if !c.Version.SupportedBy(CurrentContractVersion()) {
		return errors.New("unsupported adapter contract version")
	}
	if c.Revision == 0 {
		return errors.New("adapter revision must be positive")
	}
	return nil
}
