// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"testing"

	"github.com/gobha-me/arcadectl/internal/adminclient"
)

func TestUIErrorCodeAllowsOnlyStableLocalVocabulary(t *testing.T) {
	for _, code := range []string{"unauthenticated", "forbidden", "credential_expired", "invalid_response", "tls_unavailable", "request_timeout"} {
		if got := uiErrorCode(&adminclient.Error{Code: code}); got != code {
			t.Errorf("stable error code %q became %q", code, got)
		}
	}
	for _, err := range []error{errors.New("PRIVATE-PATH-AND-TOKEN-CANARY"), &adminclient.Error{Code: "PRIVATE-PATH-AND-TOKEN-CANARY"}, &adminclient.Error{Code: `<script>alert(1)</script>`}} {
		if got := uiErrorCode(err); got != "api_unavailable" {
			t.Errorf("untrusted diagnostic became UI code %q", got)
		}
	}
}
