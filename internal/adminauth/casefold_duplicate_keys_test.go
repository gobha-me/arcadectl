// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

// Fakes/stubs/shims/fixtures used: no fakes: pure in-process parsing.
package adminauth

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const (
	testValidVersion       = "v1"
	testValidCredentialID1 = "11111111-2222-4333-8444-555555555555"
	testValidCredentialID2 = "66666666-7777-4888-9999-aaaaaaaaaaaa"
	testValidSerial1       = "1"
	testValidSerial2       = "2"
	testValidExpiresAt1    = "2026-10-02T01:02:03Z"
	testValidExpiresAt2    = "2026-10-02T02:03:04Z"
	testValidDigest1       = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testValidDigest2       = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	testValidToken1        = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	testValidToken2        = "__________________________________________8"
	testValidPriorUID1     = "secret-uid-alpha"
	testValidPriorUID2     = "secret-uid-beta"
	testValidPriorRV1      = "100"
	testValidPriorRV2      = "200"
)

type keyPair struct {
	key      string
	rawValue string
}

func baseVerifierBundlePairs() []keyPair {
	return []keyPair{
		{key: "version", rawValue: `"` + testValidVersion + `"`},
		{key: "credentialId", rawValue: `"` + testValidCredentialID1 + `"`},
		{key: "serial", rawValue: testValidSerial1},
		{key: "expiresAt", rawValue: `"` + testValidExpiresAt1 + `"`},
		{key: "tokenSha256", rawValue: `"` + testValidDigest1 + `"`},
	}
}

func baseClientCredentialPairs() []keyPair {
	return []keyPair{
		{key: "version", rawValue: `"` + testValidVersion + `"`},
		{key: "credentialId", rawValue: `"` + testValidCredentialID1 + `"`},
		{key: "serial", rawValue: testValidSerial1},
		{key: "expiresAt", rawValue: `"` + testValidExpiresAt1 + `"`},
		{key: "token", rawValue: `"` + testValidToken1 + `"`},
		{key: "priorSecretUid", rawValue: `"` + testValidPriorUID1 + `"`},
		{key: "priorResourceVersion", rawValue: `"` + testValidPriorRV1 + `"`},
	}
}

func alternateRawValueForKey(key string) string {
	switch key {
	case "version":
		return `"` + testValidVersion + `"`
	case "credentialId":
		return `"` + testValidCredentialID2 + `"`
	case "serial":
		return testValidSerial2
	case "expiresAt":
		return `"` + testValidExpiresAt2 + `"`
	case "tokenSha256":
		return `"` + testValidDigest2 + `"`
	case "token":
		return `"` + testValidToken2 + `"`
	case "priorSecretUid":
		return `"` + testValidPriorUID2 + `"`
	case "priorResourceVersion":
		return `"` + testValidPriorRV2 + `"`
	default:
		panic("unexpected key: " + key)
	}
}

func buildJSONObject(pairs []keyPair) []byte {
	parts := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		parts = append(parts, fmt.Sprintf("%q:%s", pair.key, pair.rawValue))
	}
	return []byte("{" + strings.Join(parts, ",") + "}")
}

func buildJSONWithReplacedField(base []keyPair, targetKey string, replacement []keyPair) []byte {
	out := make([]keyPair, 0, len(base)+len(replacement))
	replaced := false
	for _, pair := range base {
		if pair.key == targetKey {
			out = append(out, replacement...)
			replaced = true
		} else {
			out = append(out, pair)
		}
	}
	if !replaced {
		panic("target key not found in base pairs: " + targetKey)
	}
	return buildJSONObject(out)
}

// TestPositiveControlValidDocuments verifies (f): valid documents are accepted
// by both ParseVerifierBundle and ParseClientCredential so rejections are not vacuous.
func TestPositiveControlValidDocuments(t *testing.T) {
	t.Run("ParseVerifierBundle_valid", func(t *testing.T) {
		doc := buildJSONObject(baseVerifierBundlePairs())
		bundle, err := ParseVerifierBundle(doc)
		if err != nil {
			t.Fatalf("ParseVerifierBundle rejected valid document: %v", err)
		}
		wantExpiresAt := time.Date(2026, 10, 2, 1, 2, 3, 0, time.UTC)
		if bundle.Version != testValidVersion ||
			bundle.CredentialID != testValidCredentialID1 ||
			bundle.Serial != 1 ||
			!bundle.ExpiresAt.Equal(wantExpiresAt) ||
			bundle.TokenSHA256 != testValidDigest1 {
			t.Fatalf("ParseVerifierBundle returned unexpected bundle fields (serial=%d, id=%q)", bundle.Serial, bundle.CredentialID)
		}
	})

	t.Run("ParseClientCredential_valid_all_keys", func(t *testing.T) {
		doc := buildJSONObject(baseClientCredentialPairs())
		cred, err := ParseClientCredential(doc)
		if err != nil {
			t.Fatalf("ParseClientCredential rejected valid document: %v", err)
		}
		wantExpiresAt := time.Date(2026, 10, 2, 1, 2, 3, 0, time.UTC)
		if cred.Version != testValidVersion ||
			cred.CredentialID != testValidCredentialID1 ||
			cred.Serial != 1 ||
			!cred.ExpiresAt.Equal(wantExpiresAt) ||
			cred.Token != testValidToken1 ||
			cred.PriorSecretUID != testValidPriorUID1 ||
			cred.PriorResourceVersion != testValidPriorRV1 {
			t.Fatalf("ParseClientCredential returned unexpected credential metadata (serial=%d, id=%q)", cred.Serial, cred.CredentialID)
		}
	})

	t.Run("ParseClientCredential_valid_required_keys_only", func(t *testing.T) {
		doc := buildJSONObject(baseClientCredentialPairs()[:5])
		cred, err := ParseClientCredential(doc)
		if err != nil {
			t.Fatalf("ParseClientCredential rejected valid required-only document: %v", err)
		}
		if cred.PriorSecretUID != "" || cred.PriorResourceVersion != "" {
			t.Fatalf("expected empty prior fields, got uid=%q rv=%q", cred.PriorSecretUID, cred.PriorResourceVersion)
		}
	})
}

// TestExactDuplicateKeysRejected verifies (a): an exact duplicate of every
// accepted key is rejected by both ParseVerifierBundle and ParseClientCredential.
func TestExactDuplicateKeysRejected(t *testing.T) {
	t.Run("ParseVerifierBundle", func(t *testing.T) {
		base := baseVerifierBundlePairs()
		for _, pair := range base {
			key := pair.key
			firstVal := pair.rawValue
			secondVal := alternateRawValueForKey(key)
			t.Run("exact_dup_"+key, func(t *testing.T) {
				doc := buildJSONWithReplacedField(base, key, []keyPair{
					{key: key, rawValue: firstVal},
					{key: key, rawValue: secondVal},
				})
				if _, err := ParseVerifierBundle(doc); err == nil {
					t.Fatalf("ParseVerifierBundle accepted exact duplicate key %q", key)
				}
			})
		}
	})

	t.Run("ParseClientCredential", func(t *testing.T) {
		base := baseClientCredentialPairs()
		for _, pair := range base {
			key := pair.key
			firstVal := pair.rawValue
			secondVal := alternateRawValueForKey(key)
			t.Run("exact_dup_"+key, func(t *testing.T) {
				doc := buildJSONWithReplacedField(base, key, []keyPair{
					{key: key, rawValue: firstVal},
					{key: key, rawValue: secondVal},
				})
				if _, err := ParseClientCredential(doc); err == nil {
					t.Fatalf("ParseClientCredential accepted exact duplicate key %q", key)
				}
			})
		}
	})
}

// TestASCIICaseVariantDuplicateKeysRejected verifies (b): an ASCII upper/mixed-case
// duplicate variant for every accepted key (in both orders) is rejected.
func TestASCIICaseVariantDuplicateKeysRejected(t *testing.T) {
	verifierCases := []struct {
		canonical string
		variant   string
	}{
		{canonical: "version", variant: "Version"},
		{canonical: "credentialId", variant: "CredentialId"},
		{canonical: "serial", variant: "Serial"},
		{canonical: "expiresAt", variant: "ExpiresAt"},
		{canonical: "tokenSha256", variant: "TokenSha256"},
	}

	t.Run("ParseVerifierBundle", func(t *testing.T) {
		base := baseVerifierBundlePairs()
		for _, tc := range verifierCases {
			firstVal := ""
			for _, p := range base {
				if p.key == tc.canonical {
					firstVal = p.rawValue
				}
			}
			secondVal := alternateRawValueForKey(tc.canonical)

			t.Run(tc.canonical+"_then_"+tc.variant, func(t *testing.T) {
				doc := buildJSONWithReplacedField(base, tc.canonical, []keyPair{
					{key: tc.canonical, rawValue: firstVal},
					{key: tc.variant, rawValue: secondVal},
				})
				if _, err := ParseVerifierBundle(doc); err == nil {
					t.Fatalf("ParseVerifierBundle accepted ASCII case-variant duplicate (%q then %q)", tc.canonical, tc.variant)
				}
			})

			t.Run(tc.variant+"_then_"+tc.canonical, func(t *testing.T) {
				doc := buildJSONWithReplacedField(base, tc.canonical, []keyPair{
					{key: tc.variant, rawValue: firstVal},
					{key: tc.canonical, rawValue: secondVal},
				})
				if _, err := ParseVerifierBundle(doc); err == nil {
					t.Fatalf("ParseVerifierBundle accepted ASCII case-variant duplicate (%q then %q)", tc.variant, tc.canonical)
				}
			})
		}
	})

	clientCases := []struct {
		canonical string
		variant   string
	}{
		{canonical: "version", variant: "Version"},
		{canonical: "credentialId", variant: "CredentialId"},
		{canonical: "serial", variant: "Serial"},
		{canonical: "expiresAt", variant: "ExpiresAt"},
		{canonical: "token", variant: "Token"},
		{canonical: "priorSecretUid", variant: "PriorSecretUid"},
		{canonical: "priorResourceVersion", variant: "PriorResourceVersion"},
	}

	t.Run("ParseClientCredential", func(t *testing.T) {
		base := baseClientCredentialPairs()
		for _, tc := range clientCases {
			firstVal := ""
			for _, p := range base {
				if p.key == tc.canonical {
					firstVal = p.rawValue
				}
			}
			secondVal := alternateRawValueForKey(tc.canonical)

			t.Run(tc.canonical+"_then_"+tc.variant, func(t *testing.T) {
				doc := buildJSONWithReplacedField(base, tc.canonical, []keyPair{
					{key: tc.canonical, rawValue: firstVal},
					{key: tc.variant, rawValue: secondVal},
				})
				if _, err := ParseClientCredential(doc); err == nil {
					t.Fatalf("ParseClientCredential accepted ASCII case-variant duplicate (%q then %q)", tc.canonical, tc.variant)
				}
			})

			t.Run(tc.variant+"_then_"+tc.canonical, func(t *testing.T) {
				doc := buildJSONWithReplacedField(base, tc.canonical, []keyPair{
					{key: tc.variant, rawValue: firstVal},
					{key: tc.canonical, rawValue: secondVal},
				})
				if _, err := ParseClientCredential(doc); err == nil {
					t.Fatalf("ParseClientCredential accepted ASCII case-variant duplicate (%q then %q)", tc.variant, tc.canonical)
				}
			})
		}
	})
}

// TestLongSVariantDuplicateKeysRejected verifies (c): duplicate variants using
// LATIN SMALL LETTER LONG S U+017F ('ſ', which simple-folds to 's'/'S') are rejected.
func TestLongSVariantDuplicateKeysRejected(t *testing.T) {
	verifierLongSCases := []struct {
		name      string
		canonical string
		variant   string
	}{
		{name: "version_long_s", canonical: "version", variant: "ver\u017fion"},
		{name: "serial_long_s", canonical: "serial", variant: "\u017ferial"},
		{name: "expiresAt_long_s", canonical: "expiresAt", variant: "expire\u017fAt"},
		{name: "tokenSha256_long_s_for_S", canonical: "tokenSha256", variant: "token\u017fha256"},
	}

	t.Run("ParseVerifierBundle", func(t *testing.T) {
		base := baseVerifierBundlePairs()
		for _, tc := range verifierLongSCases {
			firstVal := ""
			for _, p := range base {
				if p.key == tc.canonical {
					firstVal = p.rawValue
				}
			}
			secondVal := alternateRawValueForKey(tc.canonical)

			t.Run(tc.name+"_canonical_then_variant", func(t *testing.T) {
				doc := buildJSONWithReplacedField(base, tc.canonical, []keyPair{
					{key: tc.canonical, rawValue: firstVal},
					{key: tc.variant, rawValue: secondVal},
				})
				if _, err := ParseVerifierBundle(doc); err == nil {
					t.Fatalf("ParseVerifierBundle accepted Long-S duplicate (%q then %q)", tc.canonical, tc.variant)
				}
			})

			t.Run(tc.name+"_variant_then_canonical", func(t *testing.T) {
				doc := buildJSONWithReplacedField(base, tc.canonical, []keyPair{
					{key: tc.variant, rawValue: firstVal},
					{key: tc.canonical, rawValue: secondVal},
				})
				if _, err := ParseVerifierBundle(doc); err == nil {
					t.Fatalf("ParseVerifierBundle accepted Long-S duplicate (%q then %q)", tc.variant, tc.canonical)
				}
			})
		}
	})

	clientLongSCases := []struct {
		name      string
		canonical string
		variant   string
	}{
		{name: "version_long_s", canonical: "version", variant: "ver\u017fion"},
		{name: "serial_long_s", canonical: "serial", variant: "\u017ferial"},
		{name: "expiresAt_long_s", canonical: "expiresAt", variant: "expire\u017fAt"},
		{name: "priorSecretUid_long_s_for_S", canonical: "priorSecretUid", variant: "prior\u017fecretUid"},
		{name: "priorResourceVersion_first_long_s", canonical: "priorResourceVersion", variant: "priorRe\u017fourceVersion"},
		{name: "priorResourceVersion_second_long_s", canonical: "priorResourceVersion", variant: "priorResourceVer\u017fion"},
	}

	t.Run("ParseClientCredential", func(t *testing.T) {
		base := baseClientCredentialPairs()
		for _, tc := range clientLongSCases {
			firstVal := ""
			for _, p := range base {
				if p.key == tc.canonical {
					firstVal = p.rawValue
				}
			}
			secondVal := alternateRawValueForKey(tc.canonical)

			t.Run(tc.name+"_canonical_then_variant", func(t *testing.T) {
				doc := buildJSONWithReplacedField(base, tc.canonical, []keyPair{
					{key: tc.canonical, rawValue: firstVal},
					{key: tc.variant, rawValue: secondVal},
				})
				if _, err := ParseClientCredential(doc); err == nil {
					t.Fatalf("ParseClientCredential accepted Long-S duplicate (%q then %q)", tc.canonical, tc.variant)
				}
			})

			t.Run(tc.name+"_variant_then_canonical", func(t *testing.T) {
				doc := buildJSONWithReplacedField(base, tc.canonical, []keyPair{
					{key: tc.variant, rawValue: firstVal},
					{key: tc.canonical, rawValue: secondVal},
				})
				if _, err := ParseClientCredential(doc); err == nil {
					t.Fatalf("ParseClientCredential accepted Long-S duplicate (%q then %q)", tc.variant, tc.canonical)
				}
			})
		}
	})
}

// TestKelvinSignVariantDuplicateKeysRejected verifies (d): duplicate variants
// using KELVIN SIGN U+212A ('K', which simple-folds to 'k') are rejected for
// every accepted key containing 'k' ("tokenSha256" in ParseVerifierBundle and
// "token" in ParseClientCredential), and explicitly asserts whether each
// accepted key contains 'k' without ever skipping via continue.
func TestKelvinSignVariantDuplicateKeysRejected(t *testing.T) {
	t.Run("ParseVerifierBundle_tokenSha256_kelvin_canonical_then_variant", func(t *testing.T) {
		base := baseVerifierBundlePairs()
		doc := buildJSONWithReplacedField(base, "tokenSha256", []keyPair{
			{key: "tokenSha256", rawValue: `"` + testValidDigest1 + `"`},
			{key: "to\u212aenSha256", rawValue: `"` + testValidDigest2 + `"`},
		})
		if _, err := ParseVerifierBundle(doc); err == nil {
			t.Fatalf("ParseVerifierBundle accepted Kelvin-sign duplicate (tokenSha256 then to\\u212aenSha256)")
		}
	})

	t.Run("ParseVerifierBundle_tokenSha256_kelvin_variant_then_canonical", func(t *testing.T) {
		base := baseVerifierBundlePairs()
		doc := buildJSONWithReplacedField(base, "tokenSha256", []keyPair{
			{key: "to\u212aenSha256", rawValue: `"` + testValidDigest1 + `"`},
			{key: "tokenSha256", rawValue: `"` + testValidDigest2 + `"`},
		})
		if _, err := ParseVerifierBundle(doc); err == nil {
			t.Fatalf("ParseVerifierBundle accepted Kelvin-sign duplicate (to\\u212aenSha256 then tokenSha256)")
		}
	})

	t.Run("ParseClientCredential_token_kelvin_canonical_then_variant", func(t *testing.T) {
		base := baseClientCredentialPairs()
		doc := buildJSONWithReplacedField(base, "token", []keyPair{
			{key: "token", rawValue: `"` + testValidToken1 + `"`},
			{key: "to\u212aen", rawValue: `"` + testValidToken2 + `"`},
		})
		if _, err := ParseClientCredential(doc); err == nil {
			t.Fatalf("ParseClientCredential accepted Kelvin-sign duplicate (token then to\\u212aen)")
		}
	})

	t.Run("ParseClientCredential_token_kelvin_variant_then_canonical", func(t *testing.T) {
		base := baseClientCredentialPairs()
		doc := buildJSONWithReplacedField(base, "token", []keyPair{
			{key: "to\u212aen", rawValue: `"` + testValidToken1 + `"`},
			{key: "token", rawValue: `"` + testValidToken2 + `"`},
		})
		if _, err := ParseClientCredential(doc); err == nil {
			t.Fatalf("ParseClientCredential accepted Kelvin-sign duplicate (to\\u212aen then token)")
		}
	})

	t.Run("AllAcceptedKeys_k_membership_explicitly_asserted", func(t *testing.T) {
		for _, pair := range baseVerifierBundlePairs() {
			hasK := strings.Contains(pair.key, "k")
			wantHasK := pair.key == "tokenSha256"
			if hasK != wantHasK {
				t.Fatalf("verifier key %q Contains('k') = %v, want %v", pair.key, hasK, wantHasK)
			}
		}
		for _, pair := range baseClientCredentialPairs() {
			hasK := strings.Contains(pair.key, "k")
			wantHasK := pair.key == "token"
			if hasK != wantHasK {
				t.Fatalf("client credential key %q Contains('k') = %v, want %v", pair.key, hasK, wantHasK)
			}
		}
	})
}

// TestStandaloneCaseVariantKeysRejected verifies (e): a case-variant key on its
// own with no exact canonical key present (e.g. only "TOKEN") is rejected by both
// ParseVerifierBundle and ParseClientCredential because rejectInvalidJSONKeys
// requires every JSON key to match the exact case-sensitive allow-list.
func TestStandaloneCaseVariantKeysRejected(t *testing.T) {
	verifierStandaloneCases := []struct {
		name      string
		canonical string
		variant   string
	}{
		{name: "VERSION_only", canonical: "version", variant: "VERSION"},
		{name: "CREDENTIALID_only", canonical: "credentialId", variant: "CREDENTIALID"},
		{name: "SERIAL_only", canonical: "serial", variant: "SERIAL"},
		{name: "EXPIRESAT_only", canonical: "expiresAt", variant: "EXPIRESAT"},
		{name: "TOKENSHA256_only", canonical: "tokenSha256", variant: "TOKENSHA256"},
		{name: "version_long_s_only", canonical: "version", variant: "ver\u017fion"},
		{name: "tokenSha256_kelvin_only", canonical: "tokenSha256", variant: "to\u212aenSha256"},
	}

	t.Run("ParseVerifierBundle", func(t *testing.T) {
		base := baseVerifierBundlePairs()
		for _, tc := range verifierStandaloneCases {
			val := ""
			for _, p := range base {
				if p.key == tc.canonical {
					val = p.rawValue
				}
			}
			t.Run(tc.name, func(t *testing.T) {
				doc := buildJSONWithReplacedField(base, tc.canonical, []keyPair{
					{key: tc.variant, rawValue: val},
				})
				if _, err := ParseVerifierBundle(doc); err == nil {
					t.Fatalf("ParseVerifierBundle accepted standalone case-variant key %q (replacing %q)", tc.variant, tc.canonical)
				}
			})
		}
	})

	clientStandaloneCases := []struct {
		name      string
		canonical string
		variant   string
	}{
		{name: "VERSION_only", canonical: "version", variant: "VERSION"},
		{name: "CREDENTIALID_only", canonical: "credentialId", variant: "CREDENTIALID"},
		{name: "SERIAL_only", canonical: "serial", variant: "SERIAL"},
		{name: "EXPIRESAT_only", canonical: "expiresAt", variant: "EXPIRESAT"},
		{name: "TOKEN_only", canonical: "token", variant: "TOKEN"},
		{name: "PRIORSECRETUID_only", canonical: "priorSecretUid", variant: "PRIORSECRETUID"},
		{name: "PRIORRESOURCEVERSION_only", canonical: "priorResourceVersion", variant: "PRIORRESOURCEVERSION"},
		{name: "version_long_s_only", canonical: "version", variant: "ver\u017fion"},
		{name: "token_kelvin_only", canonical: "token", variant: "to\u212aen"},
	}

	t.Run("ParseClientCredential", func(t *testing.T) {
		base := baseClientCredentialPairs()
		for _, tc := range clientStandaloneCases {
			val := ""
			for _, p := range base {
				if p.key == tc.canonical {
					val = p.rawValue
				}
			}
			t.Run(tc.name, func(t *testing.T) {
				doc := buildJSONWithReplacedField(base, tc.canonical, []keyPair{
					{key: tc.variant, rawValue: val},
				})
				if _, err := ParseClientCredential(doc); err == nil {
					t.Fatalf("ParseClientCredential accepted standalone case-variant key %q (replacing %q)", tc.variant, tc.canonical)
				}
			})
		}
	})
}
