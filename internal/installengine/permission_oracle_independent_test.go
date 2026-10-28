// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package installengine

import (
	"encoding/json"
	"slices"
)

// R-results-1: jsonProofPermissionOracle is a synthetic in-memory oracle helper paired with the PR #129 fixture tests (newLifecycleFixturePlans, newActorFixture, lifecycleFixture, actorFixture, newFixtureWithPlans, fixture, fixtureAccess, fake.NewSimpleClientset, httptest.NewTLSServer, onExact, onProbe); results from these tests are not native admission evidence.
//
// jsonProofPermissionOracle independently deduplicates proofPermission entries
// via the pre-#129 JSON-marshaled SelfSubjectAccessReviewSpec map route, where
// the last entry with an identical JSON spec supplies the discovery kind.
func jsonProofPermissionOracle(permissions []proofPermission) []proofPermission {
	unique := make(map[string]proofPermission, len(permissions))
	for _, permission := range permissions {
		encoded, err := json.Marshal(permission.spec)
		if err != nil {
			panic(err)
		}
		unique[string(encoded)] = permission
	}
	keys := make([]string, 0, len(unique))
	for key := range unique {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	result := make([]proofPermission, 0, len(keys))
	for _, key := range keys {
		result = append(result, unique[key])
	}
	return result
}
