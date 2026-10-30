// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

// Package conformance checks curated adapters without accessing a cluster.
// Its reports distinguish executable contract checks from trusted CI evidence.
package conformance

import (
	"encoding/json"
	"reflect"
	"regexp"
	"strings"

	"github.com/gobha-me/arcadectl/internal/platform/game"
)

const (
	ReportVersion       = "arcadectl.certification/v1"
	KitVersion          = "1.0.0"
	Supported     State = "supported"
	Experimental  State = "experimental"
	Rejected      State = "rejected"
)

type State string

// Candidate identifies immutable inputs. Versions must come from build/image
// provenance; use unknown when unavailable, never a guessed release number.
type Candidate struct {
	PlatformRevision string `json:"platformRevision"`
	PlatformVersion  string `json:"platformVersion"`
	GameVersion      string `json:"gameVersion"`
	ImageDigest      string `json:"imageDigest"`
}

type Check struct {
	ID     string `json:"id"`
	Result string `json:"result"`
}

type Report struct {
	ReportVersion    string                `json:"reportVersion"`
	KitVersion       string                `json:"kitVersion"`
	PlatformContract game.ContractVersion  `json:"platformContract"`
	AdapterID        string                `json:"adapterID"`
	AdapterContract  game.ContractMetadata `json:"adapterContract"`
	ImageRepository  string                `json:"imageRepository"`
	Candidate        Candidate             `json:"candidate"`
	State            State                 `json:"state"`
	Checks           []Check               `json:"checks"`
	Lifecycle        *LifecycleEvidence    `json:"lifecycle,omitempty"`
}

// LifecycleEvidence is a summary supplied by a trusted release process AFTER
// verifying a CI artifact, not an attestation verifier or user-upload API.
// No settings, logs, credentials or free-form errors belong in this type.
type LifecycleEvidence struct {
	Candidate       Candidate             `json:"candidate"`
	AdapterID       string                `json:"adapterID"`
	AdapterContract game.ContractMetadata `json:"adapterContract"`
	KitVersion      string                `json:"kitVersion"`
	RunURL          string                `json:"runURL"`
	ArtifactDigest  string                `json:"artifactDigest"`
	Checks          []Check               `json:"checks"`
}

var revisionPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
var versionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
var runPattern = regexp.MustCompile(`^https://github[.]com/gobha-me/arcadectl/actions/runs/[1-9][0-9]*$`)

// RequiredLifecycleChecks returns an isolated ordered checklist. A successful
// TCP probe cannot substitute for save, restore, redaction or refusal evidence.
func RequiredLifecycleChecks() []string {
	return []string{"create-configure-start", "stop-restart-update", "cold-backup-restore", "decommission-retain", "destroy-gates", "redaction", "foreign-resource-refusal"}
}

// JSON returns deterministic bytes: no wall clock, map order or host paths.
func (r Report) JSON() ([]byte, error) {
	contents, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(contents, '\n'), nil
}

func candidateValid(c Candidate) bool {
	_, err := game.ResolvedImage("registry.example/certification", c.ImageDigest)
	return revisionPattern.MatchString(c.PlatformRevision) && versionPattern.MatchString(c.PlatformVersion) && versionPattern.MatchString(c.GameVersion) && err == nil
}

func normalizedCandidate(c Candidate) Candidate {
	if !revisionPattern.MatchString(c.PlatformRevision) {
		c.PlatformRevision = "unknown"
	}
	if !versionPattern.MatchString(c.PlatformVersion) {
		c.PlatformVersion = "unknown"
	}
	if !versionPattern.MatchString(c.GameVersion) {
		c.GameVersion = "unknown"
	}
	if _, err := game.ResolvedImage("registry.example/certification", c.ImageDigest); err != nil {
		c.ImageDigest = "unknown"
	}
	return c
}

func lifecycleValid(r Report, evidence LifecycleEvidence) bool {
	if !reflect.DeepEqual(evidence.Candidate, r.Candidate) || evidence.Candidate.PlatformVersion == "unknown" || evidence.Candidate.GameVersion == "unknown" || !candidateValid(evidence.Candidate) ||
		evidence.AdapterID != r.AdapterID || evidence.AdapterContract != r.AdapterContract || evidence.KitVersion != KitVersion || !runPattern.MatchString(evidence.RunURL) {
		return false
	}
	if _, err := game.ResolvedImage("registry.example/evidence", evidence.ArtifactDigest); err != nil {
		return false
	}
	required := RequiredLifecycleChecks()
	if len(evidence.Checks) != len(required) {
		return false
	}
	for i, id := range required {
		if evidence.Checks[i] != (Check{ID: id, Result: "passed"}) {
			return false
		}
	}
	return true
}

func (r *Report) record(id string, passed bool) {
	result := "passed"
	if !passed {
		result = "failed"
		r.State = Rejected
	}
	r.Checks = append(r.Checks, Check{ID: id, Result: result})
}

// Run executes the same kit for each adapter. Missing lifecycle evidence keeps
// a passing adapter experimental. Malformed/mismatched evidence rejects it.
// Adapter code is trusted reviewed code; this is not a plugin sandbox.
func Run(definition game.Definition, candidate Candidate, fixtures Fixtures, evidence *LifecycleEvidence) Report {
	r := Report{ReportVersion: ReportVersion, KitVersion: KitVersion, PlatformContract: game.CurrentContractVersion(), AdapterID: "unknown", AdapterContract: definition.Contract, Candidate: normalizedCandidate(candidate), State: Experimental, Checks: []Check{}}
	r.record("candidate-identity", candidateValid(candidate))
	r.record("definition-contract", definition.Validate() == nil)
	if r.State == Rejected {
		return r
	}
	r.AdapterID = definition.ID
	r.ImageRepository = definition.ImageRepository
	runFastChecks(&r, definition.Clone(), fixtures)
	if evidence == nil {
		r.Checks = append(r.Checks, Check{ID: "isolated-lifecycle", Result: "not-run"})
		return r
	}
	valid := lifecycleValid(r, *evidence)
	r.record("isolated-lifecycle", valid)
	if valid && r.State != Rejected {
		// Copy only validated finite data; preserve no caller-owned slices.
		copy := *evidence
		copy.Checks = append([]Check(nil), evidence.Checks...)
		r.Lifecycle = &copy
		r.State = Supported
	}
	return r
}

// Fixtures supplies at least one valid configuration and one invalid one.
// Fixture contents are never copied into a report or diagnostic message.
type Fixtures struct {
	Valid   []json.RawMessage
	Invalid []json.RawMessage
}

// UnknownFieldsFixture adds a forbidden field without disclosing real secrets.
func unknownFieldsFixture(raw json.RawMessage) json.RawMessage {
	var object map[string]any
	if json.Unmarshal(raw, &object) != nil || object == nil {
		return nil
	}
	object["arcadectlUndeclaredCredential"] = "conformance-canary"
	contents, err := json.Marshal(object)
	if err != nil {
		return nil
	}
	return contents
}

func hasDigest(image string) bool {
	parts := strings.Split(image, "@")
	if len(parts) != 2 {
		return false
	}
	repository := parts[0]
	// The platform's fixed materializer uses Docker's official-image short
	// name. Normalize it for the stricter adapter-repository validator.
	if !strings.Contains(repository, "/") {
		repository = "docker.io/library/" + repository
	}
	_, err := game.ResolvedImage(repository, parts[1])
	return err == nil
}
