// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

//go:build kindinstall

package installengine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func TestD1HostedRedactionSelfCheck(t *testing.T) {
	sensitive := []string{
		"authorization: Bearer D1CANARY_BEARER", "service-account token D1CANARY_SA",
		"kubeconfig with client-key-data: D1CANARY_CONFIG", "-----BEGIN CERTIFICATE-----",
		"D1CANARY_CERT_BODY", "-----BEGIN PRIVATE KEY-----", "D1CANARY_KEY_BODY",
		`{"kind":"Secret","data":{"value":"D1CANARY_SECRET"}}`,
		"https://D1CANARY_USERNAME:D1CANARY_PASSWORD@fixture.invalid/path",
		"arbitrary credential with no recognized prefix D1CANARY_UNKNOWN",
	}
	raw := []byte(strings.Join(append(sensitive, "reconciliation failed with resourceVersion conflict", "context deadline elapsed"), "\n"))
	tail := d1TailProjection(raw, 200)
	if len(tail) != len(sensitive)+2 {
		t.Fatal("projection lost source line accounting")
	}
	allowed := map[string]bool{"redacted": true, "resource-version-or-conflict": true, "refusal": true, "deadline-or-timeout": true, "reconciliation": true, "error": true, "other": true}
	for _, line := range tail {
		if !allowed[line] || strings.Contains(line, "D1CANARY") {
			t.Fatal("untrusted content escaped the public tail projection")
		}
	}
	if tail[0] != "redacted" || tail[len(tail)-2] != "resource-version-or-conflict" || tail[len(tail)-1] != "deadline-or-timeout" {
		t.Fatal("safe tail classes lost expected categories")
	}
	if len(d1TailProjection(nil, 200)) != 0 || len(d1TailProjection(make([]byte, d1TailBytes+1), 200)) != 0 || len(d1TailProjection(raw, 201)) != 0 {
		t.Fatal("empty or oversized input yielded evidence")
	}
	capped := d1TailProjection([]byte(strings.Repeat("D1CANARY_TAIL\n", 240)), 200)
	if len(capped) != 200 || strings.Contains(strings.Join(capped, ","), "D1CANARY") {
		t.Fatal("tail limit or redaction failed")
	}
	field := d1WarmManager(metav1.ManagedFieldsEntry{Manager: "D1CANARY_MANAGER", Operation: "D1CANARY_OPERATION"})
	encoded, _ := json.Marshal(field)
	if strings.Contains(string(encoded), "D1CANARY") || field.Name != "missing-evidence" || field.Operation != "missing-evidence" || d1WarmVersion("D1CANARY_RV") != "missing-evidence" {
		t.Fatal("untrusted managed-fields scalar escaped")
	}
}

func TestD1HostedProbeTransport(t *testing.T) {
	ctx, capture := d1ProbeContext(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, "http://fixture.invalid/resource", strings.NewReader("fixture"))
	if err != nil {
		t.Fatal(err)
	}
	expected := &http.Response{StatusCode: 409, Body: io.NopCloser(strings.NewReader("fixture")), Header: make(http.Header)}
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r != req || d1ProbeOn(r.Context()) != capture {
			t.Fatal("request or trace changed")
		}
		httptrace.ContextClientTrace(r.Context()).WroteRequest(httptrace.WroteRequestInfo{})
		return expected, nil
	})}
	d1ObserveProbeTransport(client)
	actual, err := requestPipelineDo(client, req)
	if err != nil || actual != expected || calls != 1 {
		t.Fatal("original result or invocation count changed")
	}
	defer actual.Body.Close()
	capture.recordProbeReturn()
	line := capture.line(errors.New("D1CANARY_REPLY"), true, false)
	for _, part := range []string{"endpoint=probe-refused", "phase_refused=true", "send=response-observed http=409", "write_callbacks_capped=1", "probe_elapsed_ms=", "probe_and_proof_elapsed_ms="} {
		if !strings.Contains(line, part) {
			t.Fatal("expected fixed probe evidence absent")
		}
	}
	if strings.Contains(line, "D1CANARY") {
		t.Fatal("raw reply escaped")
	}
}

func TestD1HostedWarmTransport(t *testing.T) {
	ctx := context.Background()
	trace := &admissionTrace{}
	ctx = context.WithValue(ctx, admissionTraceKey{}, trace)
	calls := 0
	fixtures := []struct {
		index int
		role  string
		rv    string
	}{
		{17, "typed", "41"}, {17, "metadata", "41"}, {17, "typed", "41"}, {17, "metadata", "41"},
		{18, "typed", "42"}, {18, "metadata", "43"},
	}
	access := &HTTPAccess{pool: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		x := fixtures[calls]
		calls++
		kind := "PodList"
		if x.role == "metadata" {
			kind = "PartialObjectMetadataList"
		}
		raw := fmt.Sprintf(`{"kind":%q,"items":[{"metadata":{"uid":"D1CANARY_UID","name":"D1CANARY_NAME","resourceVersion":%q,"managedFields":[{"manager":"kubelet","operation":"Update","time":"2026-12-23T18:00:00Z","fieldsV1":{"D1CANARY_FIELDS":{}}}]},"spec":{"value":"D1CANARY_SPEC"}}]}`, kind, x.rv)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(raw))}, nil
	})}
	tap := d1ObserveWarm(access, trace, "fixture")
	for _, x := range fixtures {
		traceAdmission(ctx, admissionCaseObservation, x.index)
		phase := admissionPhaseTyped
		if x.role == "metadata" {
			phase = admissionPhaseGCCollect
		}
		traceAdmissionPhase(ctx, phase, -1)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://fixture.invalid/api/v1/namespaces/fixture/pods", nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := access.pool.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(res.Body)
		if err != nil || res.Body.Close() != nil || !strings.Contains(string(data), "D1CANARY_SPEC") {
			t.Fatal("passive reader changed response")
		}
	}
	traceAdmissionPhase(ctx, admissionPhaseOwnerTypedMetadata, -1)
	record := beginTypedMetadataDiagnostic(ctx)
	record("Pod", metav1.ObjectMeta{UID: types.UID("D1CANARY_UID"), ResourceVersion: "43"}, metav1.ObjectMeta{UID: types.UID("D1CANARY_UID"), ResourceVersion: "42"})
	projection := tap.projection()
	if calls != len(fixtures) || !strings.Contains(projection, `"observation_17_typed":{"rv":"41"`) || !strings.Contains(projection, `"observation_18_metadata_rv":"43"`) || !strings.Contains(projection, `"manager":"kubelet"`) || strings.Contains(projection, "D1CANARY") {
		t.Fatal("required pairing or public redaction proof failed")
	}
	// An unavailable RV on another row prevents a unique attribution.
	tap.cases[1][0].rows[types.UID("missing")] = d1HostedPod{RV: "missing-evidence"}
	tap.cases[1][1].rows[types.UID("missing")] = d1HostedPod{RV: "52"}
	if !strings.Contains(tap.projection(), "missing-evidence") {
		t.Fatal("incomplete versions allowed a false match")
	}
	delete(tap.cases[1][0].rows, types.UID("missing"))
	delete(tap.cases[1][1].rows, types.UID("missing"))
	tap.cases[0][1].rows[types.UID("D1CANARY_UID")] = d1HostedPod{RV: "40"}
	if !strings.Contains(tap.projection(), "missing-evidence") {
		t.Fatal("inconsistent prior versions allowed a false match")
	}
	tap.invalid = true
	if !strings.Contains(tap.projection(), "missing-evidence") {
		t.Fatal("invalid observations counted as proof")
	}
	// Parse errors and no complete raw input must never produce public evidence.
	broken := &d1HostedWarm{trace: trace}
	broken.record(0, "typed", []byte("D1CANARY"), true)
	if !strings.Contains(broken.projection(), "missing-evidence") {
		t.Fatal("malformed input was used")
	}
}
