// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/gobha-me/arcadectl/internal/adminauth"
)

func TestUIReceiptReadsRecoverWhenUpstreamAcceptsCredentialAgain(t *testing.T) {
	fixture := newUIFixture(t)
	code, output, stderr := fixture.run(t, "--context", "ui-fixture", "--output", "json", "--no-wait", "server", "stop", "factory")
	if code != 0 || stderr != "" {
		t.Fatal("receipt setup failed")
	}
	id := integrationField(t, output, "operationID")
	receipts := fixture.store.receipts()
	if len(receipts) != 1 || receipts[0].UID == "" {
		t.Fatal("expected one receipt with a private UID")
	}
	canaries := []string{fixture.caFile, fixture.credentialFile, string(receipts[0].UID)}

	origin := strings.TrimSuffix(fixture.start(t, false), "/")
	mutations := fixture.mutationCount()
	listPath, detailPath := "/operations", "/operations/"+id
	read := func(t *testing.T, path string, wantStatus int) string {
		t.Helper()
		before := len(fixture.snapshot())
		status, headers, body := uiRequest(t, http.MethodGet, origin+path, "")
		if got := fixture.snapshot()[before:]; !slices.Equal(got, []string{"GET /v1" + path}) {
			t.Errorf("upstream calls = %q, want one GET to the corresponding API route", got)
		}
		if status != wantStatus {
			t.Fatalf("local GET returned %d, want %d", status, wantStatus)
		}
		assertUIHeaders(t, headers)
		assertReceiptCanariesAbsent(t, fixture, body+fmt.Sprint(headers), canaries)
		if headers.Get("WWW-Authenticate") != "" {
			t.Error("local page advertised an upstream authentication challenge")
		}
		return body
	}
	assertAvailable := func(t *testing.T) {
		t.Helper()
		list := read(t, listPath, http.StatusOK)
		link := assertReceiptPageLinks(t, list, "tbody", []receiptPageLink{{label: id, path: detailPath}})[0]
		detail := read(t, link.path, http.StatusOK)
		assertReceiptField(t, detail, "Operation ID", id)
		assertReceiptStatus(t, detail, "Completed successfully")
	}
	t.Run("accepted", assertAvailable)

	fixture.auth.mu.Lock()
	original := fixture.auth.credential
	// Change only the fixture authenticator. The running client keeps its saved credential.
	fixture.auth.credential = adminauth.Credential{}
	fixture.auth.mu.Unlock()
	t.Run("rejected", func(t *testing.T) {
		for _, path := range []string{listPath, detailPath} {
			body := read(t, path, http.StatusBadGateway)
			assertReceiptErrorRecovery(t, body, "unauthenticated")
			if strings.Contains(body, id) || strings.Contains(body, "Completed successfully") {
				t.Error("authentication error showed previously loaded receipt data")
			}
		}
	})
	fixture.auth.mu.Lock()
	fixture.auth.credential = original
	fixture.auth.mu.Unlock()
	t.Run("accepted again", assertAvailable)

	if fixture.mutationCount() != mutations || len(fixture.store.receipts()) != 1 {
		t.Error("receipt reads changed the set of admitted operations")
	}
}
