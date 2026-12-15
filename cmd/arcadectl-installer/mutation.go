// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/gobha-me/arcadectl/internal/installbaseline"
	"github.com/gobha-me/arcadectl/internal/installengine"
	"github.com/gobha-me/arcadectl/internal/installfiles"
	"github.com/gobha-me/arcadectl/internal/installrender"
	"github.com/gobha-me/arcadectl/internal/installstate"
	"github.com/gobha-me/arcadectl/internal/privatefs"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func validMutationOptions(o options) bool {
	if !absolutePath(o.securityBaseline) || !absolutePath(o.apiCA) || o.clientCredential != "" && !absolutePath(o.clientCredential) {
		return false
	}
	if o.command == "enroll-baseline" || o.command == "recover-admin" {
		return o.targetPackage == "" && o.apiCertificate == "" && o.apiKey == "" && o.clientCredential == ""
	}
	if o.command == "install" {
		if !absolutePath(o.apiCertificate) || !absolutePath(o.apiKey) {
			return false
		}
	} else if o.apiCertificate != "" || o.apiKey != "" {
		// Explicit resume may need original initial TLS inputs before a private
		// candidate exists; it never regenerates a missing used candidate.
		if o.command != "resume" || !absolutePath(o.apiCertificate) || !absolutePath(o.apiKey) {
			return false
		}
	}
	if o.command == "install" || o.command == "upgrade" || o.command == "rollback" {
		if !absolutePath(o.targetPackage) {
			return false
		}
		found := false
		for _, path := range o.packages {
			found = found || path == o.targetPackage
		}
		return found
	}
	return o.targetPackage == "" // resume/uninstall cannot retarget the journal
}

type mutationInstallation struct {
	files               *privatefs.Store
	access              *installengine.HTTPAccess
	engine              *installengine.Engine
	journal             *installstate.Store
	lifecycle           *installengine.Lifecycle
	original            *installrender.Plan
	target              *installrender.Plan
	bootstrapRegistered bool
	registeredBootstrap *installrender.Plan
	baseline            *installbaseline.Plan
}

// All plans are independently signed/trusted. NewClusterLifecycle supplies the
// closed production checks; this boundary accepts no provider/callback/URL.
func loadMutationInstallation(o options) (*mutationInstallation, error) {
	if !absolutePath(o.securityBaseline) {
		return nil, errInputs
	}
	trust, err := installfiles.ReadTrustKey(o.trustKey)
	if err != nil {
		return nil, errInputs
	}
	bootstrap, err := installfiles.Load(o.bootstrapPackage, trust)
	if err != nil {
		return nil, errInputs
	}
	original, err := installrender.Compile(bootstrap, o.namespace, o.profile)
	if err != nil {
		return nil, errInputs
	}
	// Authenticate the independent, non-rollback baseline before constructing
	// any cluster transport or opening mutable protected installation state.
	artifact, err := installfiles.LoadBaseline(o.securityBaseline, trust)
	if err != nil {
		return nil, errInputs
	}
	baseline, err := installbaseline.Compile(artifact, o.namespace, o.profile)
	if err != nil {
		return nil, errInputs
	}
	plans := []*installrender.Plan{}
	var target *installrender.Plan
	bootstrapRegistered := false
	var registeredBootstrap *installrender.Plan
	for _, path := range o.packages {
		pkg, err := installfiles.Load(path, trust)
		if err != nil {
			return nil, errInputs
		}
		plan, err := installrender.Compile(pkg, o.namespace, o.profile)
		if err != nil {
			return nil, errInputs
		}
		plans = append(plans, plan)
		bootstrapRegistered = bootstrapRegistered || plan.Digest() == original.Digest()
		if plan.Digest() == original.Digest() {
			registeredBootstrap = plan
		}
		if path == o.targetPackage {
			target = plan
		}
	}
	configuration, err := loadStaticConfig(o)
	if err != nil {
		return nil, errInputs
	}
	access, err := installengine.NewDirectHTTPAccess(configuration)
	if err != nil {
		return nil, errInputs
	}
	files, err := privatefs.Open(o.stateDir, false)
	if err != nil {
		return nil, errInputs
	}
	fail := func() (*mutationInstallation, error) {
		_ = files.Close()
		return nil, errInputs
	}
	journal, err := installstate.NewWithBaseline(access.Namespaces(), baseline, plans...)
	if err != nil {
		return fail()
	}
	engine, err := installengine.NewWithBaselineAccess(access, journal, files, baseline, plans...)
	if err != nil {
		return fail()
	}
	lifecycle, err := installengine.NewClusterLifecycle(engine, access)
	if err != nil {
		return fail()
	}
	return &mutationInstallation{files: files, access: access, engine: engine, journal: journal, lifecycle: lifecycle, original: original, target: target, bootstrapRegistered: bootstrapRegistered, registeredBootstrap: registeredBootstrap, baseline: baseline}, nil
}

func mutationLifecycleOptions(o options, s *installstate.Snapshot) installengine.LifecycleOptions {
	client := o.clientCredential
	if client == "" && s != nil {
		client = filepath.Join(o.stateDir, "admin-client-"+s.Anchor().InstallationID+".json")
	}
	now := time.Now().UTC()
	return installengine.LifecycleOptions{Now: now,
		Credentials: installengine.CredentialOptions{Now: now, AdminLifetime: 24 * time.Hour, CertificateFile: o.apiCertificate, KeyFile: o.apiKey, CAFile: o.apiCA},
		Activation:  installengine.ActivationOptions{CredentialFile: client, CAFile: o.apiCA},
	}
}

func (x *mutationInstallation) start(ctx context.Context, o options) (*installstate.Snapshot, error) {
	_, _, readErr := x.files.Read(o.receipt, installstate.MaxBytes)
	if errors.Is(readErr, privatefs.ErrNotFound) {
		if o.command != "install" || x.target == nil || x.target.Digest() != x.original.Digest() || o.clientCredential != "" {
			return nil, installengine.ErrInvalid
		}
		prerequisites, err := installengine.NewClusterPrerequisites(x.engine, x.access)
		if err != nil || prerequisites.VerifyBootstrap(ctx, x.target, mutationLifecycleOptions(o, nil)) != nil {
			return nil, installengine.ErrPrerequisites
		}
		receipt, err := installstate.PrepareBootstrapWithBaseline(x.files, o.receipt, x.original, x.baseline)
		if err != nil {
			return nil, err
		}
		return receipt.EnsureNamespace(ctx, x.access.Namespaces())
	}
	if readErr != nil {
		return nil, installengine.ErrRecovery
	}
	receipt, err := installstate.LoadBootstrapWithBaseline(x.files, o.receipt, x.original, x.baseline)
	if err != nil {
		return nil, err
	}
	anchor, err := receipt.PinnedAnchor(ctx)
	if err != nil {
		// Only the original bootstrap method can settle its own saved intent.
		// It does not replay unknown CREATE or adopt matching names/nonces.
		if o.command != "resume" || !x.bootstrapRegistered || o.clientCredential != "" {
			return nil, installengine.ErrRecovery
		}
		prerequisites, err := installengine.NewClusterPrerequisites(x.engine, x.access)
		if err != nil || prerequisites.VerifyBootstrap(ctx, x.registeredBootstrap, mutationLifecycleOptions(o, nil)) != nil {
			return nil, installengine.ErrPrerequisites
		}
		return receipt.EnsureNamespace(ctx, x.access.Namespaces())
	}
	s, err := x.journal.Load(ctx, anchor)
	if err != nil {
		// Only an original ACK-pinned namespace with NO journal can finish
		// bootstrap binding. Never call the one-plan helper on an upgraded,
		// malformed or foreign existing journal.
		if o.command == "resume" && x.bootstrapRegistered {
			live, readErr := x.access.Namespaces().Get(ctx, anchor.Namespace, metav1.GetOptions{})
			if readErr == nil && live.UID == anchor.UID && live.Annotations[installstate.Annotation] == "" {
				return receipt.EnsureNamespace(ctx, x.access.Namespaces())
			}
		}
		return nil, err
	}
	d := s.Document()
	if o.command == "enroll-baseline" {
		if d.SecurityBaseline == nil {
			return x.lifecycle.BeginBaselineEnrollment(ctx, s, x.enrollmentOptions(o, s))
		}
		return s, nil // Step authenticates the already-published original source
	}
	if o.command == "resume" {
		if d.Stage == installstate.Complete {
			return nil, installengine.ErrInvalid
		}
		return s, nil
	}
	if d.Stage != installstate.Complete {
		return nil, installengine.ErrInvalid // never retarget an interrupted run
	}
	if o.command == "recover-admin" {
		return s, nil
	}
	mode := installstate.Uninstall
	target := d.TargetPackage
	if o.command != "uninstall" {
		if x.target == nil {
			return nil, installengine.ErrInvalid
		}
		target = x.target.Digest()
		switch o.command {
		case "install":
			mode = installstate.Install
		case "upgrade":
			mode = installstate.Upgrade
		case "rollback":
			mode = installstate.Rollback
		default:
			return nil, installengine.ErrInvalid
		}
	}
	return x.lifecycle.Begin(ctx, s, mode, target, mutationLifecycleOptions(o, s))
}

func runMutation(ctx context.Context, o options, stdout, stderr io.Writer) (code int) {
	x, err := loadMutationInstallation(o)
	if err != nil {
		_, _ = io.WriteString(stderr, errInputs.Error()+"\n")
		return 3
	}
	defer x.files.Close()
	ctx, costs := installengine.WithLifecycleCosts(ctx)
	defer func() {
		if (code == 0 || code == 4) && costs != nil {
			_, _ = fmt.Fprintf(stderr, "installation diagnostic command-cost %s\n", costs.Snapshot())
			_, _ = fmt.Fprintf(stderr, "installation diagnostic command-request-pipeline %s\n", costs.RequestPipelineSnapshot())
		}
	}()
	s, err := x.start(ctx, o)
	if err != nil {
		_, _ = io.WriteString(stderr, "installation start refused; inspect protected original evidence before resume\n")
		return 4
	}
	if o.command == "recover-admin" {
		name, err := x.lifecycle.RecoverRetainedAdmin(ctx, s, mutationLifecycleOptions(o, s))
		if err != nil {
			_, _ = io.WriteString(stderr, "administrator recovery unproved. Preserve the original state directory and investigate before reinstall.\n")
			return 4
		}
		if _, err := fmt.Fprintf(stdout, "Administrator credential renewed. Use --client-credential with %s in the protected state directory for reinstall.\n", name); err != nil {
			return 1
		}
		return 0
	}
	if o.command == "enroll-baseline" {
		return x.runBaselineEnrollment(ctx, o, s, stdout, stderr, costs)
	}
	if o.command == "resume" && x.lifecycle.ResumeFixtures(ctx, s, mutationLifecycleOptions(o, s)) != nil {
		_, _ = io.WriteString(stderr, "original fixture recovery refused; inspect protected evidence; no uncertain effect was replayed\n")
		return 4
	}
	// Finite steps plus a bounded outer context. A failed Step is NEVER retried
	// here: uncertain effects require explicit observation-only recovery/resume.
	for step := 0; step < 512 && ctx.Err() == nil; step++ {
		if s.Document().Stage == installstate.Complete {
			message := "installation lifecycle complete; protected client credentials remain in the state directory\n"
			if s.Document().Mode == installstate.Uninstall {
				message = "installation removed; namespace, world claims, credentials and protections retained; use inspect for recovery guidance; destroy is a separate operation\n"
			}
			if n, err := io.WriteString(stdout, message); err != nil || n != len(message) {
				return 1
			}
			return 0
		}
		if _, err := fmt.Fprintf(stdout, "installation stage %s revision %d\n", s.Document().Stage, s.Document().Revision); err != nil {
			return 1
		}
		stepCtx, diagnostic := installengine.WithLifecycleDiagnostic(ctx)
		s, err = x.lifecycle.Step(stepCtx, s, mutationLifecycleOptions(o, s))
		if err != nil || s == nil {
			_, _ = fmt.Fprintf(stderr, "installation diagnostic progress %s\n", diagnostic.Snapshot())
			_, _ = fmt.Fprintf(stderr, "installation diagnostic context status=%s\n", mutationContextStatus(ctx))
			_, _ = fmt.Fprintf(stderr, "installation diagnostic boundary %s\n", diagnostic.BoundarySnapshot())
			if typed := diagnostic.TypedCollectionSnapshot(); typed != "" {
				_, _ = fmt.Fprintf(stderr, "installation diagnostic typed-collection %s\n", typed)
			}
			if settle := diagnostic.AdmissionSettleSnapshot(); settle != "" {
				_, _ = fmt.Fprintf(stderr, "installation diagnostic admission-settle %s\n", settle)
			}
			if probe := diagnostic.BaselineProbeSnapshot(); probe != "" {
				_, _ = fmt.Fprintf(stderr, "installation diagnostic baseline-probe %s\n", probe)
			}
			if pages := diagnostic.GCPagesSnapshot(); pages != "" {
				_, _ = fmt.Fprintf(stderr, "installation diagnostic gc-pages %s\n", pages)
			}
			if metadata := diagnostic.TypedMetadataSnapshot(); metadata != "" {
				_, _ = fmt.Fprintf(stderr, "installation diagnostic typed-metadata %s\n", metadata)
			}
			if floor := diagnostic.PhaseFloorSnapshot(); floor != "" {
				_, _ = fmt.Fprintf(stderr, "installation diagnostic phase-floor %s\n", floor)
			}
			if pod := diagnostic.PhaseFloorPodSnapshot(); pod != "" {
				_, _ = fmt.Fprintf(stderr, "installation diagnostic phase-floor-pod %s\n", pod)
			}
			if preparation := diagnostic.AcknowledgedDeleteSnapshot(); preparation != "" {
				_, _ = fmt.Fprintf(stderr, "installation diagnostic acknowledged-delete %s\n", preparation)
			}
			if observation := diagnostic.AcknowledgedDeleteObservationSnapshot(); observation != "" {
				_, _ = fmt.Fprintf(stderr, "installation diagnostic acknowledged-delete-observation %s\n", observation)
			}
			if failure := diagnostic.FailureSnapshot(); failure != "" {
				_, _ = fmt.Fprintf(stderr, "installation diagnostic refusal %s\n", failure)
			}
			if deployment := diagnostic.DeploymentSnapshot(); deployment != "" {
				_, _ = fmt.Fprintf(stderr, "installation diagnostic deployment %s\n", deployment)
			}
			if pod := diagnostic.PodSnapshot(); pod != "" {
				_, _ = fmt.Fprintf(stderr, "installation diagnostic pod %s\n", pod)
			}
			if deadline := diagnostic.DeadlineSnapshot(); deadline != "" {
				_, _ = fmt.Fprintf(stderr, "installation diagnostic deadline %s\n", deadline)
			}
			_, _ = io.WriteString(stderr, "installation stopped at a protected checkpoint; inspect before explicit resume; no failed effect was retried\n")
			return 4
		}
		// Joined successful Step only. Cumulative diagnostics cannot authorize
		// an effect or retry; a failed diagnostic write does not change its result.
		writeMutationStepCosts(stderr, costs)
	}
	_, _ = io.WriteString(stderr, "installation operation bound reached; inspect before explicit resume\n")
	return 4
}

func writeMutationStepCosts(stderr io.Writer, costs *installengine.LifecycleCosts) {
	if costs != nil {
		_, _ = fmt.Fprintf(stderr, "installation diagnostic step-cost %s\n", costs.Snapshot())
		_, _ = fmt.Fprintf(stderr, "installation diagnostic step-request-pipeline %s\n", costs.RequestPipelineSnapshot())
	}
}

// Only closed context labels leave the command boundary. Provider errors,
// cancellation causes, context values and credentials are never formatted.
// This is diagnostic evidence, not permission to retry or change a deadline.
func mutationContextStatus(ctx context.Context) string {
	if ctx == nil {
		return "unknown"
	}
	switch err := ctx.Err(); {
	case err == nil:
		return "active"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	default:
		return "unknown"
	}
}

func (x *mutationInstallation) enrollmentOptions(o options, s *installstate.Snapshot) installengine.BaselineEnrollmentOptions {
	return installengine.BaselineEnrollmentOptions{OriginalBootstrap: x.original, BootstrapReceipt: o.receipt, Lifecycle: mutationLifecycleOptions(o, s)}
}

// Completed runtime stage is not enrollment success. Only a successful full
// explicit Step against the actual Verified snapshot ends this command. No
// failed proof/effect is retried, and no ordinary runtime Step is dispatched.
func (x *mutationInstallation) runBaselineEnrollment(ctx context.Context, o options, s *installstate.Snapshot, stdout, stderr io.Writer, costs *installengine.LifecycleCosts) int {
	for step := 0; step < 32 && ctx.Err() == nil; step++ {
		baseline := s.Document().SecurityBaseline
		if baseline == nil {
			break
		}
		if _, err := fmt.Fprintf(stdout, "security baseline stage %s revision %d\n", baseline.Stage, s.Document().Revision); err != nil {
			return 1
		}
		next, err := x.lifecycle.StepBaselineEnrollment(ctx, s, x.enrollmentOptions(o, s))
		if err != nil || next == nil {
			_, _ = io.WriteString(stderr, "security baseline enrollment stopped at a protected checkpoint; inspect original evidence before rerunning enroll-baseline; no uncertain CREATE was retried\n")
			return 4
		}
		s = next
		writeMutationStepCosts(stderr, costs)
		baseline = s.Document().SecurityBaseline
		if baseline.Stage == installstate.BaselineVerified && baseline.Pending == nil {
			message := "security baseline enrollment and native enforcement proof complete; historical runtime and worlds retained\n"
			if n, err := io.WriteString(stdout, message); err != nil || n != len(message) {
				return 1
			}
			return 0
		}
	}
	_, _ = io.WriteString(stderr, "security baseline enrollment bound reached; inspect before explicit rerun\n")
	return 4
}
