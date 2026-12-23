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
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	coretyped "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
)

// These keys exist only in the separately prepared diagnostic source copy.
type d1ProbeKey struct{}

type d1ProbeCapture struct {
	mu             sync.Mutex
	started        time.Time
	closed         bool
	entered        bool
	writes         uint8
	wrote          bool
	status         int
	probeElapsedMS int64
}

func d1ProbeContext(ctx context.Context) (context.Context, *d1ProbeCapture) {
	capture := &d1ProbeCapture{started: time.Now(), probeElapsedMS: -1}
	trace := &httptrace.ClientTrace{WroteRequest: capture.recordWrite}
	return httptrace.WithClientTrace(context.WithValue(ctx, d1ProbeKey{}, capture), trace), capture
}

func d1ProbeOn(ctx context.Context) *d1ProbeCapture {
	if ctx == nil {
		return nil
	}
	capture, _ := ctx.Value(d1ProbeKey{}).(*d1ProbeCapture)
	return capture
}

func (c *d1ProbeCapture) recordWrite(info httptrace.WroteRequestInfo) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	if c.writes < 2 {
		c.writes++
	}
	c.wrote = c.wrote || info.Err == nil
}

func (c *d1ProbeCapture) recordClient(status int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.entered = true
	if status >= 100 && status <= 599 {
		c.status = status
	}
}

func (c *d1ProbeCapture) recordProbeReturn() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.probeElapsedMS = time.Since(c.started).Milliseconds()
}

func (c *d1ProbeCapture) line(replyErr error, phaseRefused, shapeRefused bool) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	send := "client-handoff-unobserved"
	switch {
	case c.status != 0:
		send = "response-observed"
	case c.wrote:
		send = "client-write-complete"
	case c.writes != 0:
		send = "client-write-error"
	case c.entered:
		send = "unknown"
	}
	endpoint := "accepted"
	switch {
	case errors.Is(replyErr, context.Canceled):
		endpoint = "canceled"
	case errors.Is(replyErr, context.DeadlineExceeded):
		endpoint = "deadline"
	case replyErr != nil:
		endpoint = "probe-refused"
	case shapeRefused:
		endpoint = "whole-reply-refused"
	}
	return fmt.Sprintf("diagnostic-d1 v2-noop slot=9 op=1 actor=0 endpoint=%s phase_refused=%t send=%s http=%d write_callbacks_capped=%d probe_elapsed_ms=%d probe_and_proof_elapsed_ms=%d",
		endpoint, phaseRefused, send, c.status, c.writes, c.probeElapsedMS, time.Since(c.started).Milliseconds())
}

// The draft observes the already guarded client. It never forwards an extra
// request and returns the original response and error unchanged.
func d1ObserveProbeTransport(client *http.Client) {
	if client.Transport == nil {
		return
	}
	next := client.Transport
	client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		capture := d1ProbeOn(r.Context())
		if capture != nil {
			capture.recordClient(0)
		}
		response, err := next.RoundTrip(r)
		if capture != nil && response != nil {
			capture.recordClient(response.StatusCode)
		}
		return response, err
	})
}

type d1HostedLogKey struct{}

type d1HostedLogs struct {
	seen  bool
	since time.Time
}

func d1V2LogMarker(ctx context.Context) *d1HostedLogs {
	log, _ := ctx.Value(d1HostedLogKey{}).(*d1HostedLogs)
	return log
}

const d1TailBytes = 64 << 10

// Every input line becomes a code from a fixed vocabulary. No timestamp,
// argument, identity, error message or other untrusted text reaches t.Log.
func d1TailClass(line string) string {
	line = strings.ToLower(line)
	switch {
	case strings.Contains(line, "bearer"), strings.Contains(line, "token"), strings.Contains(line, "kubeconfig"),
		strings.Contains(line, "certificate"), strings.Contains(line, "private key"), strings.Contains(line, "-----begin"),
		strings.Contains(line, "secret"), strings.Contains(line, "password"), strings.Contains(line, "authorization"),
		strings.Contains(line, "client-key"), strings.Contains(line, "client-certificate"):
		return "redacted"
	case strings.Contains(line, "resourceversion"), strings.Contains(line, "resource version"), strings.Contains(line, "conflict"):
		return "resource-version-or-conflict"
	case strings.Contains(line, "denied"), strings.Contains(line, "forbidden"), strings.Contains(line, "refused"):
		return "refusal"
	case strings.Contains(line, "deadline"), strings.Contains(line, "timeout"):
		return "deadline-or-timeout"
	case strings.Contains(line, "reconcil"):
		return "reconciliation"
	case strings.Contains(line, "error"):
		return "error"
	default:
		return "other"
	}
}

func d1TailProjection(raw []byte, limit int) []string {
	if len(raw) == 0 || len(raw) > d1TailBytes || limit < 1 || limit > 200 {
		return nil
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\r\n"), "\n")
	if len(lines) > limit {
		lines = lines[len(lines)-limit:]
	}
	result := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.TrimSpace(line) != "" {
			result = append(result, d1TailClass(line))
		}
	}
	return result
}

func d1EmitTail(t *testing.T, ctx context.Context, pods coretyped.PodInterface, pod, container, component string, since time.Time, lines int64) {
	t.Helper()
	bytesLimit := int64(d1TailBytes)
	from := metav1.NewTime(since.Add(-5 * time.Second))
	response, err := pods.GetLogs(pod, &corev1.PodLogOptions{Container: container, TailLines: &lines, LimitBytes: &bytesLimit, SinceTime: &from}).MaxRetries(0).Stream(ctx)
	if err != nil {
		t.Logf("diagnostic-d1 missing-evidence component=%s field=tail", component)
		return
	}
	defer response.Close()
	raw, err := io.ReadAll(io.LimitReader(response, d1TailBytes+1))
	if err == nil {
		if tail := d1TailProjection(raw, int(lines)); len(tail) != 0 {
			for index, class := range tail {
				t.Logf("diagnostic-d1 tail component=%s line=%d class=%s", component, index+1, class)
			}
			return
		}
	}
	t.Logf("diagnostic-d1 missing-evidence component=%s field=tail", component)
}

func d1MissingV2Tails(t *testing.T) {
	t.Helper()
	t.Log("diagnostic-d1 missing-evidence component=controller field=tail")
	t.Log("diagnostic-d1 missing-evidence component=destroy-controller field=tail")
	t.Log("diagnostic-d1 missing-evidence component=apiserver field=tail")
}

func d1V2Tails(t *testing.T, ctx context.Context, config *rest.Config, node *gcOwnedKindNode, namespace string, marker *d1HostedLogs) {
	t.Helper()
	if marker == nil || !marker.seen {
		t.Log("diagnostic-d1 missing-evidence case=v2 field=slot9")
	}
	if marker == nil || config == nil || node == nil || node.id == "" || node.cluster == "" || node.name != node.cluster+"-control-plane" {
		d1MissingV2Tails(t)
		return
	}
	safe := rest.CopyConfig(config)
	safe.WarningHandler = nil
	safe.WarningHandlerWithContext = rest.NoWarnings{}
	httpClient, err := rest.HTTPClientFor(safe)
	if err != nil {
		d1MissingV2Tails(t)
		return
	}
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client, err := kubernetes.NewForConfigAndClient(safe, httpClient)
	if err != nil {
		d1MissingV2Tails(t)
		return
	}
	// This diagnostic bound does not extend or replace the fixture deadline.
	for _, item := range []struct{ name, component string }{{"arcadectl-controller", "controller"}, {"arcadectl-destroy-controller", "destroy-controller"}} {
		read, cancel := context.WithTimeout(ctx, 2*time.Second)
		pods := client.CoreV1().Pods(namespace)
		found, err := pods.List(read, metav1.ListOptions{LabelSelector: "app.kubernetes.io/name=" + item.name, Limit: 2})
		if err != nil || found.Continue != "" || len(found.Items) != 1 {
			t.Logf("diagnostic-d1 missing-evidence component=%s field=tail", item.component)
		} else {
			d1EmitTail(t, read, pods, found.Items[0].Name, item.component, item.component, marker.since, 100)
		}
		cancel()
	}
	read, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	d1EmitTail(t, read, client.CoreV1().Pods("kube-system"), "kube-apiserver-"+node.name, "kube-apiserver", "apiserver", marker.since, 200)
}

// Capture only the fixture Pod collection reads made by the existing typed
// and metadata observers at the two pre-request case positions. The original
// raw transport, request, and returned body bytes remain in the same route.
type d1HostedWarm struct {
	trace   *admissionTrace
	path    string
	mu      sync.Mutex
	cases   [2][]d1WarmPage
	invalid bool
}
type d1WarmPage struct {
	role string
	rows map[types.UID]d1HostedPod
}
type d1HostedPod struct {
	RV     string            `json:"rv"`
	Fields []d1HostedManager `json:"managedFields"`
}
type d1HostedManager struct {
	Name      string `json:"manager"`
	Operation string `json:"operation"`
	Time      string `json:"time"`
}

func d1WarmVersion(value string) string {
	if len(value) == 0 || len(value) > 20 {
		return "missing-evidence"
	}
	for _, c := range value {
		if c < '0' || c > '9' {
			return "missing-evidence"
		}
	}
	return value
}

func d1WarmManager(field metav1.ManagedFieldsEntry) d1HostedManager {
	entry := d1HostedManager{Name: "missing-evidence", Operation: "missing-evidence", Time: "missing-evidence"}
	switch field.Manager {
	case "arcadectl-installer", "kube-controller-manager", "kube-apiserver", "kubelet", "kube-scheduler", "kube-controller-manager-leader-elector":
		entry.Name = field.Manager
	}
	switch field.Operation {
	case metav1.ManagedFieldsOperationApply, metav1.ManagedFieldsOperationUpdate:
		entry.Operation = string(field.Operation)
	}
	if field.Time != nil && field.Time.Year() >= 2000 && field.Time.Year() <= 2100 {
		entry.Time = field.Time.UTC().Format(time.RFC3339)
	}
	return entry
}

func (w *d1HostedWarm) record(caseIndex int, role string, raw []byte, whole bool) {
	// Decode only the small scalar subset of a sealed collection. It remains in
	// memory and is emitted only after unique matching at the original refusal.
	var parsed struct {
		Kind     string          `json:"kind"`
		Metadata metav1.ListMeta `json:"metadata"`
		Items    []struct {
			Metadata metav1.ObjectMeta `json:"metadata"`
		} `json:"items"`
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !whole || json.Unmarshal(raw, &parsed) != nil || parsed.Metadata.Continue != "" || len(parsed.Items) > 128 || len(w.cases[caseIndex]) >= 4 {
		w.invalid = true
		return
	}
	if role == "typed" && parsed.Kind != "PodList" || role == "metadata" && parsed.Kind != "PartialObjectMetadataList" {
		w.invalid = true
		return
	}
	rows := make(map[types.UID]d1HostedPod)
	for _, item := range parsed.Items {
		meta := item.Metadata
		if meta.UID == "" {
			w.invalid = true
			return
		}
		if _, exists := rows[meta.UID]; exists {
			w.invalid = true
			return
		}
		pod := d1HostedPod{RV: d1WarmVersion(meta.ResourceVersion)}
		if role == "typed" {
			if len(meta.ManagedFields) == 0 || len(meta.ManagedFields) > 16 {
				pod.Fields = []d1HostedManager{{Name: "missing-evidence", Operation: "missing-evidence", Time: "missing-evidence"}}
			} else {
				for _, field := range meta.ManagedFields {
					pod.Fields = append(pod.Fields, d1WarmManager(field))
				}
			}
		}
		rows[meta.UID] = pod
	}
	w.cases[caseIndex] = append(w.cases[caseIndex], d1WarmPage{role: role, rows: rows})
}

type d1WarmReadBody struct {
	io.ReadCloser
	mu       sync.Mutex
	data     []byte
	complete func([]byte, bool)
	cut      bool
	done     bool
}

func (b *d1WarmReadBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.done {
		return n, err
	}
	if len(b.data)+n > 1<<20 {
		b.cut = true
		b.data = nil
	} else if !b.cut {
		b.data = append(b.data, p[:n]...)
	}
	if err != nil {
		b.finish(err == io.EOF && !b.cut)
	}
	return n, err
}
func (b *d1WarmReadBody) finish(whole bool) {
	if !b.done {
		b.done = true
		b.complete(b.data, whole)
		b.data = nil
	}
}
func (b *d1WarmReadBody) Close() error {
	err := b.ReadCloser.Close()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.finish(false)
	return err
}

func d1ObserveWarm(access *HTTPAccess, trace *admissionTrace, namespace string) *d1HostedWarm {
	w := &d1HostedWarm{trace: trace, path: "/api/v1/namespaces/" + namespace + "/pods"}
	next := access.pool
	if next == nil {
		return w
	}
	access.pool = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requestTrace, _ := req.Context().Value(admissionTraceKey{}).(*admissionTrace)
		if requestTrace != w.trace {
			return next.RoundTrip(req)
		}
		stage, index := w.trace.snapshot()
		phase := admissionPhaseStep(w.trace.phase.Load() >> 8)
		response, err := next.RoundTrip(req)
		if stage != "case-observation" || (index != 17 && index != 18) || req.Method != "GET" || req.URL.Path != w.path || err != nil || response == nil || response.StatusCode != 200 || response.Body == nil {
			return response, err
		}
		query := req.URL.Query()
		if query.Get("continue") != "" || query.Get("watch") != "" || query.Get("labelSelector") != "" || query.Get("fieldSelector") != "" {
			return response, err
		}
		role := ""
		switch phase {
		case admissionPhaseTyped:
			role = "typed"
		case admissionPhaseGCCollect:
			role = "metadata"
		}
		if role == "" {
			return response, err
		}
		copy := *response
		copy.Body = &d1WarmReadBody{ReadCloser: response.Body, complete: func(data []byte, whole bool) {
			w.record(index-17, role, data, whole)
		}}
		return &copy, err
	})
	return w
}

func d1CompleteVersions(typed, metadata map[types.UID]d1HostedPod) bool {
	if len(typed) == 0 || len(typed) != len(metadata) {
		return false
	}
	for uid, pod := range typed {
		item, present := metadata[uid]
		if !present || pod.RV == "missing-evidence" || item.RV == "missing-evidence" {
			return false
		}
	}
	return true
}

func (w *d1HostedWarm) projection() string {
	const missing = "diagnostic-d1 missing-evidence case=warm-pod field=unique-observation-pair"
	w.mu.Lock()
	defer w.mu.Unlock()
	stage, index := w.trace.snapshot()
	if stage != "case-observation" || index != 18 || w.trace.typedMetadataSnapshot() != "kind=Pod field=resource-version" || w.invalid {
		return missing
	}
	prior, current := w.cases[0], w.cases[1]
	if len(prior) != 4 || len(current) != 2 && len(current) != 4 {
		return missing
	}
	for _, pages := range [][]d1WarmPage{prior, current} {
		for i, page := range pages {
			if (i%2 == 0 && page.role != "typed") || (i%2 == 1 && page.role != "metadata") {
				return missing
			}
		}
	}
	currentTyped, currentMeta := current[len(current)-2].rows, current[len(current)-1].rows
	priorTyped, priorMeta := prior[len(current)-2].rows, prior[len(current)-1].rows
	if !d1CompleteVersions(currentTyped, currentMeta) || !d1CompleteVersions(priorTyped, priorMeta) {
		return missing
	}
	var first, second d1HostedPod
	var firstGC, secondGC string
	found := 0
	for uid, typed := range currentTyped {
		metadata, ok := currentMeta[uid]
		if !ok || typed.RV == "missing-evidence" || metadata.RV == "missing-evidence" || typed.RV == metadata.RV {
			continue
		}
		found++
		p, pok := priorTyped[uid]
		m, mok := priorMeta[uid]
		if !pok || !mok || p.RV != m.RV {
			return missing
		}
		first, second, firstGC, secondGC = p, typed, m.RV, metadata.RV
	}
	if found != 1 {
		return missing
	}
	data, _ := json.Marshal(struct {
		First    d1HostedPod `json:"observation_17_typed"`
		FirstGC  string      `json:"observation_17_metadata_rv"`
		Second   d1HostedPod `json:"observation_18_typed"`
		SecondGC string      `json:"observation_18_metadata_rv"`
	}{first, firstGC, second, secondGC})
	return "diagnostic-d1 warm-pod-read-pair " + string(data)
}
