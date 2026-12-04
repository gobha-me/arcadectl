// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"golang.org/x/net/html"
)

func TestUIReceiptErrorsThroughVerifiedAPI(t *testing.T) {
	const privatePath = "/private/receipt-diagnostic-canary"
	const privateHeader = "upstream-receipt-header-canary"
	const privateUID = "private-receipt-uid"
	const privateListUIDPrefix = "private-list-receipt-uid-"
	const browserCanary = "fixture-browser-only-value"
	const safeGuidance = "verification_failed; retryable; Continue polling this exact receipt; do not submit a replacement key."
	const receiptETag = `"operation:` + privateUID + `:1"`
	const receiptBodyLimit = 64 * 1024
	const listBodyLimit = 1024 * 1024
	const receiptListLimit = 100
	missingID := "ao-" + strings.Repeat("2", 52)
	missingPath := "/operations/" + missingID
	otherID := "ao-" + strings.Repeat("z", 52)
	matchingPath := "/operations/" + otherID
	receipt := adminv1.Operation{
		Version: "v1", OperationID: otherID, UID: privateUID,
		Generation: 1, ObservedGeneration: 1, Action: "server.stop", Phase: "Running",
		PollURL: "/v1/operations/" + otherID,
		Failure: &adminv1.Failure{
			Code: "verification_failed", Retryable: true,
			Message: "raw receipt failure " + privatePath, SuggestedAction: "upstream-only guidance " + privatePath,
		},
	}
	encode := func(value any) string {
		t.Helper()
		body, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	notFoundBody := func(id string) string {
		return encode(adminv1.Error{Version: "v1", Code: "not_found", OperationID: id, SuggestedAction: privatePath})
	}
	receiptJSON := encode(receipt)
	const privateSettings = "receipt-private-settings-canary"
	receiptWithSettings := strings.TrimSuffix(receiptJSON, "}") + `,"settings":{"name":"` + privateSettings + `"}}`
	futureReceipt := receipt
	futureReceipt.Phase = "Succeeded"
	futureReceipt.ObservedGeneration = receipt.Generation + 1
	futureReceipt.CompletedAt = "2026-11-23T12:00:01Z"
	currentSuccess := futureReceipt
	currentSuccess.ObservedGeneration = currentSuccess.Generation
	currentSuccess.Failure = nil
	// The API allows omitted timestamps, but a timestamp field that is present must be a string.
	nullStartedAt := strings.TrimSuffix(encode(currentSuccess), "}") + `,"startedAt":null}`
	nullCompletedAt := strings.TrimSuffix(receiptJSON, "}") + `,"completedAt":null}`
	// An explicitly empty date-time is malformed, even though it decodes to
	// the same Go string as an omitted field.
	emptyStartedAt := strings.TrimSuffix(encode(currentSuccess), "}") + `,"startedAt":""}`
	emptyCompletedAt := strings.TrimSuffix(receiptJSON, "}") + `,"completedAt":""}`
	// A last-value-wins decoder would classify this ambiguous receipt as current success.
	ambiguousSuccess := strings.Replace(encode(currentSuccess), `"observedGeneration":1`, `"observedGeneration":0,"observedGeneration":1`, 1)
	escapedObservation := strings.Replace(encode(currentSuccess), `"observedGeneration":1`, `"observedGeneration":0,"\u006fbservedGeneration":1`, 1)
	aliasedObservation := strings.Replace(encode(currentSuccess), `"observedGeneration":1`, `"observedGeneration":0,"ObservedGeneration":1`, 1)
	overflowObservation := strings.Replace(encode(currentSuccess), `"observedGeneration":1`, `"observedGeneration":9223372036854775808`, 1)
	newlyAdmitted := receipt
	newlyAdmitted.Phase, newlyAdmitted.ObservedGeneration, newlyAdmitted.Failure = "Accepted", 0, nil
	// The API requires an integer here. Only an explicit zero describes a receipt awaiting observation.
	admittedJSON := encode(newlyAdmitted)
	missingObservation := strings.Replace(admittedJSON, `"observedGeneration":0,`, "", 1)
	nullObservation := strings.Replace(admittedJSON, `"observedGeneration":0`, `"observedGeneration":null`, 1)
	missingRetryability := strings.Replace(receiptJSON, `"retryable":true,`, "", 1)
	nullRetryability := strings.Replace(receiptJSON, `"retryable":true`, `"retryable":null`, 1)
	conflictingRetryability := strings.Replace(receiptJSON, `"retryable":true`, `"retryable":true,"retryable":false`, 1)
	// SuggestedAction is a required string on the wire, even though the UI uses locally chosen guidance.
	wireGuidance := fmt.Sprintf(`,"suggestedAction":%q`, receipt.Failure.SuggestedAction)
	missingGuidance := strings.Replace(receiptJSON, wireGuidance, "", 1)
	nullGuidance := strings.Replace(receiptJSON, wireGuidance, `,"suggestedAction":null`, 1)
	wireMessage := fmt.Sprintf(`,"message":%q`, receipt.Failure.Message)
	missingMessage := strings.Replace(receiptJSON, wireMessage, "", 1)
	nullMessage := strings.Replace(receiptJSON, wireMessage, `,"message":null`, 1)
	malformedCompletion := receipt
	malformedCompletion.Phase = "Succeeded"
	malformedCompletion.CompletedAt = "2026-11-23T12:00:01,5Z"
	malformedStart := receipt
	malformedStart.StartedAt = "2026-11-23T12:00:00+00:60"
	const unknownAction = "server.pause"
	const unknownFailureCode = "fixture_unknown_failure"
	badAction := receipt
	badAction.Action = unknownAction
	badFailure := receipt
	failure := *receipt.Failure
	failure.Code = unknownFailureCode
	badFailure.Failure = &failure
	// Trailing JSON whitespace changes the wire size without changing the receipt.
	receiptAtLimit := receiptJSON + strings.Repeat(" ", receiptBodyLimit-len(receiptJSON))
	listItems := []adminv1.Operation{receipt}
	var listLinks []receiptPageLink
	for i := 0; i < receiptListLimit; i++ {
		const alphabet = "abcdefghijklmnopqrstuvwxyz"
		id := "ao-" + strings.Repeat("a", 50) + string(alphabet[i/len(alphabet)]) + string(alphabet[i%len(alphabet)])
		item := receipt
		item.OperationID = id
		item.UID = privateListUIDPrefix + strconv.Itoa(i)
		item.PollURL = "/v1/operations/" + id
		listItems = append(listItems, item)
		listLinks = append(listLinks, receiptPageLink{label: id, path: "/operations/" + id})
	}
	validList := encode(adminv1.OperationList{Version: "v1", Items: listItems[:receiptListLimit]})
	listAtLimit := validList + strings.Repeat(" ", listBodyLimit-len(validList))
	oversizedList := encode(adminv1.OperationList{Version: "v1", Items: listItems})
	// Undated receipts sort by ID. The over-limit receipt has no link in the valid list.
	listLinks = append(listLinks[:receiptListLimit-1], receiptPageLink{label: otherID, path: matchingPath})
	otherReceipt := receipt
	otherReceipt.OperationID = "ao-" + strings.Repeat("q", 52)
	otherReceipt.UID = "second-private-receipt-uid"
	// The second receipt still points at the first receipt's PollURL.
	badList := encode(adminv1.OperationList{Version: "v1", Items: []adminv1.Operation{receipt, otherReceipt}})
	badPollReceipt := receipt
	badPollReceipt.PollURL = "/v1/operations/" + otherReceipt.OperationID
	canaries := []string{
		privatePath, privateHeader, privateUID, privateListUIDPrefix, privateSettings, otherReceipt.UID, receipt.PollURL, badPollReceipt.PollURL,
		unknownAction, unknownFailureCode, malformedCompletion.CompletedAt, malformedStart.StartedAt,
	}
	cases := []struct {
		name          string
		path          string
		wireStatus    int
		wireBody      string
		wireMedia     string
		wireETag      string
		wireExtraETag string
		wireLocation  string
		wantStatus    int
		wantCode      string
	}{
		{
			name: "missing receipt", path: missingPath,
			wireStatus: http.StatusNotFound, wireBody: notFoundBody(""),
			wantStatus: http.StatusNotFound, wantCode: "not_found",
		},
		{
			name: "missing receipt with matching identity", path: missingPath,
			wireStatus: http.StatusNotFound, wireBody: notFoundBody(missingID),
			wantStatus: http.StatusNotFound, wantCode: "not_found",
		},
		{
			name: "missing receipt with conflicting identity", path: missingPath,
			wireStatus: http.StatusNotFound, wireBody: notFoundBody(otherReceipt.OperationID),
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "missing receipt with malformed supplied identity", path: missingPath,
			wireStatus: http.StatusNotFound, wireBody: notFoundBody(privatePath),
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "missing receipt with null identity instead of omission", path: missingPath,
			wireStatus: http.StatusNotFound,
			wireBody:   fmt.Sprintf(`{"version":"v1","code":"not_found","operationID":null,"suggestedAction":%q}`, privatePath),
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "missing receipt with empty identity instead of omission", path: missingPath,
			wireStatus: http.StatusNotFound,
			wireBody:   fmt.Sprintf(`{"version":"v1","code":"not_found","operationID":"","suggestedAction":%q}`, privatePath),
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "conflict claiming a missing receipt", path: missingPath,
			wireStatus: http.StatusConflict, wireBody: notFoundBody(""),
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "server error claiming a missing receipt", path: missingPath,
			wireStatus: http.StatusInternalServerError, wireBody: notFoundBody(""),
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "receipt HTTP 404 with a different error code", path: missingPath,
			wireStatus: http.StatusNotFound,
			wireBody:   fmt.Sprintf(`{"version":"v1","code":"unavailable","suggestedAction":%q}`, privatePath),
			wantStatus: http.StatusBadGateway, wantCode: "unavailable",
		},
		{
			name: "receipt HTTP 404 carries JSON in a plain-text response", path: missingPath,
			wireStatus: http.StatusNotFound, wireBody: notFoundBody(missingID), wireMedia: "text/plain",
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "receipt HTTP 404 contains two error documents", path: missingPath,
			wireStatus: http.StatusNotFound,
			wireBody:   notFoundBody(missingID) + "\n" + notFoundBody(otherReceipt.OperationID),
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "malformed successful response", path: "/operations/ao-" + strings.Repeat("7", 52),
			wireStatus: http.StatusOK, wireBody: `{"raw":"` + privatePath + `"`,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "receipt one byte over the response limit", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: receiptAtLimit + " ", wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "response_too_large",
		},
		{
			name: "list one byte over the response limit", path: "/operations",
			wireStatus: http.StatusOK, wireBody: listAtLimit + " ",
			wantStatus: http.StatusBadGateway, wantCode: "response_too_large",
		},
		{
			name: "partial receipt response with valid JSON", path: matchingPath,
			wireStatus: http.StatusPartialContent, wireBody: receiptJSON, wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "partial list response with valid JSON", path: "/operations",
			wireStatus: http.StatusPartialContent, wireBody: validList,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "receipt refresh returns not modified without a conditional request", path: matchingPath,
			wireStatus: http.StatusNotModified, wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list refresh returns no content instead of an empty items array", path: "/operations",
			wireStatus: http.StatusNoContent,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "valid receipt JSON served as plain text", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: receiptJSON, wireMedia: "text/plain", wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "valid list JSON served as plain text", path: "/operations",
			wireStatus: http.StatusOK, wireBody: validList, wireMedia: "text/plain",
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "receipt with an unexpected settings field", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: receiptWithSettings, wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "successful receipt with a future observed generation", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: encode(futureReceipt), wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "successful receipt with observation outside the signed 64 bit range", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: overflowObservation, wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "successful receipt with conflicting observed generations", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: ambiguousSuccess, wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list with conflicting observed generations after a valid row", path: "/operations",
			wireStatus: http.StatusOK,
			wireBody:   `{"version":"v1","items":[` + encode(listItems[1]) + "," + ambiguousSuccess + "]}",
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "successful receipt with an escaped duplicate observation key", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: escapedObservation, wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list with a case-aliased observation key after a valid row", path: "/operations",
			wireStatus: http.StatusOK,
			wireBody:   `{"version":"v1","items":[` + encode(listItems[1]) + "," + aliasedObservation + "]}",
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "accepted receipt without a reported observed generation", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: missingObservation, wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "accepted receipt with a null observed generation", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: nullObservation, wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list with an absent observed generation after a valid row", path: "/operations",
			wireStatus: http.StatusOK,
			wireBody:   `{"version":"v1","items":[` + encode(listItems[1]) + "," + missingObservation + "]}",
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list with a null observed generation after a valid row", path: "/operations",
			wireStatus: http.StatusOK,
			wireBody:   `{"version":"v1","items":[` + encode(listItems[1]) + "," + nullObservation + "]}",
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "receipt failure without retryability evidence", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: missingRetryability, wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list with null failure retryability after a valid row", path: "/operations",
			wireStatus: http.StatusOK,
			wireBody:   `{"version":"v1","items":[` + encode(listItems[1]) + "," + nullRetryability + "]}",
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "receipt with conflicting retryability", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: conflictingRetryability, wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "receipt failure missing required guidance", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: missingGuidance, wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list with null failure guidance after a valid row", path: "/operations",
			wireStatus: http.StatusOK,
			wireBody:   `{"version":"v1","items":[` + encode(listItems[1]) + "," + nullGuidance + "]}",
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "receipt failure missing required message", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: missingMessage, wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list with null failure message after a valid row", path: "/operations",
			wireStatus: http.StatusOK,
			wireBody:   `{"version":"v1","items":[` + encode(listItems[1]) + "," + nullMessage + "]}",
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list with a null receipt after a valid row", path: "/operations",
			wireStatus: http.StatusOK,
			wireBody:   `{"version":"v1","items":[` + encode(listItems[1]) + `,null]}`,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "receipt has null instead of omitting its optional failure object", path: matchingPath,
			wireStatus: http.StatusOK, wireETag: receiptETag,
			wireBody:   strings.TrimSuffix(encode(currentSuccess), "}") + `,"failure":null}`,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			// Optional receipt objects can be omitted, but the API schema does not allow null.
			name: "successful receipt has a null child object", path: matchingPath,
			wireStatus: http.StatusOK, wireETag: receiptETag,
			wireBody:   strings.TrimSuffix(encode(currentSuccess), "}") + `,"child":null}`,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list has a null destroy preview after a valid row", path: "/operations",
			wireStatus: http.StatusOK,
			wireBody:   `{"version":"v1","items":[` + encode(listItems[1]) + "," + strings.TrimSuffix(receiptJSON, "}") + `,"destroyPreview":null}]}`,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "successful receipt with a malformed completion timestamp", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: encode(malformedCompletion), wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "successful receipt with a null start timestamp", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: nullStartedAt, wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "successful receipt with an explicitly empty start timestamp", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: emptyStartedAt, wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list with a null completion timestamp after a valid row", path: "/operations",
			wireStatus: http.StatusOK,
			wireBody:   `{"version":"v1","items":[` + encode(listItems[1]) + "," + nullCompletedAt + "]}",
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list with an explicitly empty completion timestamp after a valid row", path: "/operations",
			wireStatus: http.StatusOK,
			wireBody:   `{"version":"v1","items":[` + encode(listItems[1]) + "," + emptyCompletedAt + "]}",
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list with an invalid start-time offset after a valid row", path: "/operations",
			wireStatus: http.StatusOK,
			wireBody:   encode(adminv1.OperationList{Version: "v1", Items: []adminv1.Operation{listItems[1], malformedStart}}),
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "receipt with an unknown action", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: encode(badAction), wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "receipt with an unknown failure code", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: encode(badFailure), wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list with an unknown action after a valid row", path: "/operations",
			wireStatus: http.StatusOK,
			wireBody:   encode(adminv1.OperationList{Version: "v1", Items: []adminv1.Operation{listItems[1], badAction}}),
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list with an unknown failure code after a valid row", path: "/operations",
			wireStatus: http.StatusOK,
			wireBody:   encode(adminv1.OperationList{Version: "v1", Items: []adminv1.Operation{listItems[1], badFailure}}),
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "receipt without an ETag", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: receiptJSON,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "receipt with an ETag for a different generation", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: receiptJSON, wireETag: `"operation:` + privateUID + `:2"`,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "receipt with an ETag for another receipt at the same generation", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: receiptJSON, wireETag: `"operation:` + otherReceipt.UID + `:1"`,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "receipt with two identical ETag headers", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: receiptJSON, wireETag: receiptETag, wireExtraETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list with a receipt ETag", path: "/operations",
			wireStatus: http.StatusOK, wireETag: receiptETag,
			wireBody:   encode(adminv1.OperationList{Version: "v1", Items: []adminv1.Operation{receipt}}),
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "receipt redirect", path: "/operations/ao-" + strings.Repeat("7", 52),
			wireStatus: http.StatusTemporaryRedirect, wireLocation: privatePath,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list redirects to a valid receipt", path: "/operations",
			wireStatus: http.StatusTemporaryRedirect, wireLocation: receipt.PollURL,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "receipt redirects to a different valid receipt", path: missingPath,
			wireStatus: http.StatusTemporaryRedirect, wireLocation: receipt.PollURL,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "valid receipt with wrong identity", path: "/operations/ao-" + strings.Repeat("a", 52),
			wireStatus: http.StatusOK, wireBody: receiptJSON, wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "receipt names another receipt as its poll target", path: matchingPath,
			wireStatus: http.StatusOK, wireBody: encode(badPollReceipt), wireETag: receiptETag,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list with a valid row followed by a mismatched poll target", path: "/operations",
			wireStatus: http.StatusOK, wireBody: badList,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list with duplicate receipt identity", path: "/operations",
			wireStatus: http.StatusOK,
			wireBody:   encode(adminv1.OperationList{Version: "v1", Items: []adminv1.Operation{receipt, receipt}}),
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list with one receipt over the item limit", path: "/operations",
			wireStatus: http.StatusOK, wireBody: oversizedList,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list with no items field", path: "/operations",
			wireStatus: http.StatusOK, wireBody: `{"version":"v1"}`,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list with null items", path: "/operations",
			wireStatus: http.StatusOK, wireBody: `{"version":"v1","items":null}`,
			wantStatus: http.StatusBadGateway, wantCode: "invalid_response",
		},
		{
			name: "list with an empty items array", path: "/operations",
			wireStatus: http.StatusOK, wireBody: `{"version":"v1","items":[]}`,
			wantStatus: http.StatusOK,
		},
		{
			name: "list service error", path: "/operations",
			wireStatus: http.StatusInternalServerError,
			wireBody:   fmt.Sprintf(`{"version":"v1","code":"internal","suggestedAction":%q}`, privatePath),
			wantStatus: http.StatusBadGateway, wantCode: "internal",
		},
		{
			name: "missing operations list", path: "/operations",
			wireStatus: http.StatusNotFound, wireBody: notFoundBody(""),
			wantStatus: http.StatusBadGateway, wantCode: "not_found",
		},
	}

	fixture := &uiFixture{integrationFixture: newIntegrationFixture(t)}
	activeCase := -1 // Protected by fixture.mu with the upstream request log.
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fixture.mu.Lock()
		fixture.requests = append(fixture.requests, r.Method+" "+r.RequestURI)
		caseIndex := activeCase
		fixture.mu.Unlock()
		if r.URL.Path == "/v1/auth/self" {
			fixture.server.Config.Handler.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Private-Diagnostic", privateHeader)
		if caseIndex >= 0 {
			test := cases[caseIndex]
			if r.URL.Path == "/v1"+test.path {
				if test.wireMedia != "" {
					w.Header().Set("Content-Type", test.wireMedia)
				}
				if test.wireETag != "" {
					w.Header().Set("ETag", test.wireETag)
				}
				if test.wireExtraETag != "" {
					w.Header().Add("ETag", test.wireExtraETag)
				}
				if test.wireLocation != "" {
					w.Header().Set("Location", test.wireLocation)
				}
				if test.wireStatus == http.StatusPartialContent {
					// The range omits trailing whitespace, leaving a valid JSON document.
					w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", len(test.wireBody)-1, len(test.wireBody)+1))
				}
				w.WriteHeader(test.wireStatus)
				_, _ = fmt.Fprint(w, test.wireBody)
				return
			}
		} else {
			authorization := r.Header.Values("Authorization")
			if len(authorization) != 1 || !strings.HasPrefix(authorization[0], "Bearer ") {
				t.Error("upstream did not receive exactly one bearer credential")
			} else if _, err := fixture.auth.Authenticate(r.Context(), strings.TrimPrefix(authorization[0], "Bearer ")); err != nil {
				t.Error("upstream bearer did not match the saved UI context")
			}
			for _, name := range []string{"Cookie", "If-Match", "If-None-Match", "Origin"} {
				if len(r.Header.Values(name)) != 0 {
					t.Errorf("browser %s header reached the upstream API", name)
				}
			}
			if !slices.Equal(r.Header.Values("Accept"), []string{"application/json"}) || r.ContentLength != 0 {
				t.Error("upstream did not receive a bodyless JSON request")
			}
			w.Header().Set("Set-Cookie", "upstream="+privateHeader)
			w.Header().Set("Access-Control-Allow-Origin", "https://fixture.invalid")
			w.Header().Set("Location", privatePath)
			w.Header().Set("Refresh", "0; url="+privatePath)
			w.Header().Set("Link", "<"+privatePath+`>; rel="prefetch"`)
		}
		switch r.URL.Path {
		case "/v1" + matchingPath:
			w.Header().Set("ETag", receiptETag)
			_, _ = fmt.Fprint(w, receiptAtLimit)
			return
		case "/v1/operations":
			_, _ = fmt.Fprint(w, listAtLimit)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(upstream.Close)
	code, _, stderr := fixture.run(t, "login", "ui-fixture", "--api", upstream.URL, "--ca-file", fixture.caFile, "--credential-file", fixture.credentialFile)
	if code != 0 || stderr != "" {
		t.Fatal("receipt error fixture login failed")
	}
	localURL := strings.TrimSuffix(fixture.start(t, false), "/")

	canaries = append(canaries, fixture.credentialFile, fixture.caFile, browserCanary)
	browser := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}
	t.Cleanup(browser.CloseIdleConnections)
	for _, path := range []string{"/operations", matchingPath} {
		t.Run("valid control "+path, func(t *testing.T) {
			before := len(fixture.snapshot())
			request, err := http.NewRequest(http.MethodGet, localURL+path, strings.NewReader(browserCanary))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Authorization", "Bearer "+browserCanary)
			request.Header.Set("Cookie", "browser="+browserCanary)
			request.Header.Set("If-Match", `"`+browserCanary+`"`)
			request.Header.Set("If-None-Match", `"`+browserCanary+`"`)
			request.Header.Set("Origin", "https://fixture.invalid")
			request.Header.Set("Accept", "text/html")
			response, err := browser.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = response.Body.Close() }()
			bodyBytes, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatal(err)
			}
			body, headers := string(bodyBytes), response.Header
			if response.StatusCode != http.StatusOK {
				t.Fatalf("valid receipt control returned status %d, want 200", response.StatusCode)
			}
			if calls := fixture.snapshot()[before:]; !slices.Equal(calls, []string{"GET /v1" + path}) {
				t.Error("valid receipt control did not make one exact upstream GET")
			}
			assertUIHeaders(t, headers)
			for _, name := range []string{"ETag", "Location", "Refresh", "Link"} {
				if len(headers.Values(name)) != 0 {
					t.Errorf("upstream %s header reached the browser", name)
				}
			}
			assertReceiptCanariesAbsent(t, fixture, body+fmt.Sprint(headers), canaries)
			if path == matchingPath {
				assertReceiptField(t, body, "Operation ID", otherID)
				assertReceiptField(t, body, "Failure", safeGuidance)
			} else {
				assertReceiptPageLinks(t, body, "tbody", listLinks)
				if !strings.Contains(body, safeGuidance) {
					t.Error("list omitted safe failure guidance from the valid receipt")
				}
			}
		})
	}

	for i, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			fixture.mu.Lock()
			activeCase = i
			fixture.mu.Unlock()
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				before := len(fixture.snapshot())
				status, headers, body := uiRequest(t, method, localURL+test.path, "")
				if status != test.wantStatus {
					t.Errorf("%s status = %d, want %d", method, status, test.wantStatus)
				}
				wantCalls := []string{"GET /v1" + test.path}
				if calls := fixture.snapshot()[before:]; !slices.Equal(calls, wantCalls) {
					t.Errorf("%s made %d upstream requests, want one GET for the exact path", method, len(calls))
				}
				assertUIHeaders(t, headers)
				if test.wireLocation != "" && len(headers.Values("Location")) != 0 {
					t.Error("UI forwarded an upstream redirect header")
				}
				if len(headers.Values("ETag")) != 0 {
					t.Error("UI forwarded an upstream receipt ETag")
				}
				if test.wireStatus == http.StatusPartialContent && headers.Get("Content-Range") != "" {
					t.Error("UI forwarded an upstream partial content range")
				}
				output := body + fmt.Sprint(headers)
				assertReceiptCanariesAbsent(t, fixture, output, canaries)
				if strings.Contains(output, otherID) || strings.Contains(output, otherReceipt.OperationID) || strings.Contains(output, listItems[1].OperationID) {
					t.Error("UI included a receipt from another response")
				}
				if method == http.MethodHead {
					if body != "" {
						t.Error("HEAD returned a response body")
					}
					continue
				}
				if test.wantStatus == http.StatusOK {
					assertReceiptPageLinks(t, body, "main", []receiptPageLink{{label: "Refresh operations", path: "/operations"}})
					assertReceiptPageLinks(t, body, "tbody", nil)
					if !strings.Contains(body, "No operations yet.") {
						t.Error("empty operations list did not show the empty state")
					}
				} else {
					assertReceiptErrorRecovery(t, body, test.wantCode)
					if strings.Contains(body, "No operations yet.") {
						t.Error("invalid response was presented as an empty operations list")
					}
				}
			}
		})
	}
}

func TestUIReceiptCanRefreshAfterUpstreamDeadline(t *testing.T) {
	const privateUID = "fixture-timeout-receipt-uid"
	id := "ao-" + strings.Repeat("f", 52)
	localPath := "/operations/" + id
	upstreamPath := "/v1" + localPath
	receipt := adminv1.Operation{
		Version: "v1", OperationID: id, UID: privateUID, Generation: 1,
		ObservedGeneration: 1, Action: "server.stop", Phase: "Running", PollURL: upstreamPath,
	}
	fixture := &uiFixture{integrationFixture: newIntegrationFixture(t)}
	canceled := make(chan struct{})
	release := make(chan struct{})
	detailReads := 0 // Protected by fixture.mu with the request log.
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fixture.mu.Lock()
		fixture.requests = append(fixture.requests, r.Method+" "+r.RequestURI)
		if r.URL.Path == upstreamPath {
			detailReads++
		}
		read := detailReads
		fixture.mu.Unlock()

		switch r.URL.Path {
		case "/v1/auth/self":
			fixture.server.Config.Handler.ServeHTTP(w, r)
		case upstreamPath:
			if read == 1 {
				select {
				case <-r.Context().Done():
					close(canceled)
				case <-release:
				}
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("ETag", `"operation:`+privateUID+`:1"`)
			_ = json.NewEncoder(w).Encode(receipt)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(upstream.Close)
	t.Cleanup(func() { close(release) })
	code, _, stderr := fixture.run(t, "login", "ui-fixture", "--api", upstream.URL, "--ca-file", fixture.caFile, "--credential-file", fixture.credentialFile)
	if code != 0 || stderr != "" {
		t.Fatal("receipt deadline fixture login failed")
	}
	origin := strings.TrimSuffix(fixture.startWithTimeout(t, false, 2*time.Second), "/")
	before := len(fixture.snapshot())
	readReceipt := func(wantStatus int) string {
		t.Helper()
		status, headers, body := uiRequest(t, http.MethodGet, origin+localPath, "")
		if status != wantStatus {
			t.Fatalf("receipt GET returned %d, want %d", status, wantStatus)
		}
		assertUIHeaders(t, headers)
		assertReceiptCanariesAbsent(t, fixture, body+fmt.Sprint(headers), []string{upstream.URL, privateUID})
		return body
	}
	assertReceiptErrorRecovery(t, readReceipt(http.StatusBadGateway), "request_timeout")
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream request was not canceled after the UI deadline")
	}
	wantGET := "GET " + upstreamPath
	if got := fixture.snapshot()[before:]; !slices.Equal(got, []string{wantGET}) {
		t.Fatalf("timed-out receipt made upstream requests %q, want one exact GET", got)
	}

	refreshed := readReceipt(http.StatusOK)
	assertReceiptField(t, refreshed, "Operation ID", id)
	assertReceiptStatus(t, refreshed, "Running")
	if got := fixture.snapshot()[before:]; !slices.Equal(got, []string{wantGET, wantGET}) {
		t.Fatalf("receipt refresh made upstream requests %q, want two exact GETs in total", got)
	}
}

func assertReceiptCanariesAbsent(t *testing.T, fixture *uiFixture, output string, canaries []string) {
	t.Helper()
	fixture.assertSafe(t, output)
	for i, canary := range canaries {
		if strings.Contains(output, canary) {
			t.Errorf("UI exposed upstream or private context canary %d", i)
		}
	}
}

func assertReceiptErrorRecovery(t *testing.T, body, code string) {
	t.Helper()
	assertReceiptErrorPage(t, body, code, "")
}

func assertReceiptErrorPage(t *testing.T, body, code, wantRefreshPath string) string {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	attribute := func(node *html.Node, name string) string {
		for _, attr := range node.Attr {
			if attr.Key == name {
				return attr.Val
			}
		}
		return ""
	}
	textContent := func(node *html.Node) string {
		var text strings.Builder
		for child := range node.Descendants() {
			if child.Type == html.TextNode {
				text.WriteString(child.Data)
			}
		}
		return strings.TrimSpace(text.String())
	}
	keyboardLink := func(node *html.Node, href string) bool {
		if node.Type != html.ElementNode || node.Data != "a" || attribute(node, "href") != href || textContent(node) == "" {
			return false
		}
		index, err := strconv.Atoi(strings.TrimSpace(attribute(node, "tabindex")))
		if err == nil && index < 0 {
			return false
		}
		for ancestor := node; ancestor != nil; ancestor = ancestor.Parent {
			for _, attr := range ancestor.Attr {
				if attr.Key == "hidden" || attr.Key == "inert" || attr.Key == "aria-hidden" && strings.EqualFold(attr.Val, "true") {
					return false
				}
			}
		}
		return true
	}
	var titles, headings, mains []*html.Node
	for node := range doc.Descendants() {
		if node.Type != html.ElementNode {
			continue
		}
		switch node.Data {
		case "title":
			titles = append(titles, node)
		case "h1":
			headings = append(headings, node)
		case "main":
			mains = append(mains, node)
		}
	}
	if len(titles) != 1 || textContent(titles[0]) != "Arcadectl status unavailable" {
		t.Error("error page needs a title that identifies the unavailable status")
	}
	if len(headings) != 1 || textContent(headings[0]) != "Status unavailable" {
		t.Error("error page needs one heading that identifies the unavailable status")
	}
	if len(mains) != 1 || attribute(mains[0], "id") == "" {
		t.Fatal("error page needs one main landmark with an ID")
	}
	main := mains[0]
	mainID := attribute(main, "id")
	var headingInMain, alert bool
	var refreshLinks []string
	for node := range main.Descendants() {
		headingInMain = headingInMain || node.Type == html.ElementNode && node.Data == "h1"
		if attribute(node, "role") == "alert" && textContent(node) == "Error: "+code {
			alert = true
		}
		if wantRefreshPath != "" && keyboardLink(node, wantRefreshPath) {
			refreshLinks = append(refreshLinks, attribute(node, "href"))
		}
	}
	if !headingInMain {
		t.Error("error heading must appear in the main landmark")
	}
	if !alert {
		t.Errorf("main landmark needs an alert with %q", code)
	}

	var skipLink, returnLink bool
	mainTargets := 0
	for node := range doc.Descendants() {
		if node.Type != html.ElementNode {
			continue
		}
		switch node.Data {
		case "base", "form", "iframe", "link", "script":
			t.Errorf("unexpected <%s> on read-only error page", node.Data)
		case "meta":
			if strings.EqualFold(strings.TrimSpace(attribute(node, "http-equiv")), "refresh") {
				t.Error("receipt error page refreshes automatically")
			}
		}
		for _, attr := range node.Attr {
			switch attr.Key {
			case "src", "srcset", "ping":
				t.Errorf("read-only error page has a %s attribute that can issue a request", attr.Key)
			case "href":
				isRefresh := wantRefreshPath != "" && attr.Val == wantRefreshPath
				if node.Data != "a" || attr.Val != "/" && attr.Val != "/operations" && attr.Val != "#"+mainID && !isRefresh {
					t.Error("error page has a link outside its local recovery navigation")
				}
			default:
				if strings.HasPrefix(attr.Key, "on") {
					t.Error("error page has a script event handler")
				}
			}
		}
		if attribute(node, "id") == mainID {
			mainTargets++
		}
		skipLink = skipLink || keyboardLink(node, "#"+mainID)
		if node.Data != "nav" || strings.TrimSpace(attribute(node, "aria-label")) == "" {
			continue
		}
		for link := range node.Descendants() {
			returnLink = returnLink || keyboardLink(link, "/operations")
		}
	}
	if !skipLink || mainTargets != 1 {
		t.Error("error page needs a keyboard-reachable skip link that resolves uniquely to the main landmark")
	}
	if !returnLink {
		t.Error("error page needs a keyboard-reachable operations link in labelled navigation")
	}
	if wantRefreshPath != "" {
		if len(refreshLinks) != 1 {
			t.Fatalf("main landmark has %d keyboard-reachable refresh links to %s, want 1", len(refreshLinks), wantRefreshPath)
		}
		return refreshLinks[0]
	}
	return ""
}
