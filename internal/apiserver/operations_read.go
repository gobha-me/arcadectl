// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	arcadev1 "github.com/gobha-me/arcadectl/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func jsonSettings(settings string) runtime.RawExtension {
	return runtime.RawExtension{Raw: json.RawMessage(settings)}
}
func timeOutput(value *metav1.Time) string {
	if value == nil {
		return ""
	}
	return value.UTC().Format(time.RFC3339Nano)
}
func phaseOutput(value string) string {
	switch value {
	case "Accepted", "Planning", "Pending", "Blocked", "Preparing", "Starting", "Ready", "Stopping", "Stopped", "Running", "Activating", "RollingBack", "Cancelling", "Preview", "AwaitingConfirmation", "Verifying", "Deleting", "Succeeded", "Failed", "Cancelled":
		return value
	default:
		return "Pending"
	}
}
func conditionOutput(input []metav1.Condition) []adminv1.Condition {
	output := make([]adminv1.Condition, 0, len(input))
	for _, condition := range input {
		if len(output) == 16 {
			break
		}
		switch condition.Type {
		case "SpecValid", "StorageReady", "ConfigurationReady", "WorkloadReady", "NetworkReady", "Ready", "Complete":
		default:
			continue
		}
		if condition.Status != metav1.ConditionTrue && condition.Status != metav1.ConditionFalse && condition.Status != metav1.ConditionUnknown {
			continue
		}
		reason := "Unknown"
		switch condition.Reason {
		case "Ready", "RuntimeStopped", "InvalidSpec", "Valid", "ClaimsReady", "ClaimsProvisioning", "StoragePending", "Succeeded", "Cancelled", "VerificationFailed", "WorkerFailed", "Blocked", "DataOperationActive", "PreflightVerified", "CandidatesReady", "OperationComplete":
			reason = condition.Reason
		}
		output = append(output, adminv1.Condition{Type: condition.Type, Status: string(condition.Status), Reason: reason, ObservedGeneration: condition.ObservedGeneration})
	}
	return output
}
func computeOutput(input arcadev1.ComputeSpec) adminv1.Compute {
	return adminv1.Compute{CPURequest: input.CPURequest.String(), CPULimit: input.CPULimit.String(), MemoryRequest: input.MemoryRequest.String(), MemoryLimit: input.MemoryLimit.String()}
}
func storageOutput(input arcadev1.StorageSpec) adminv1.Storage {
	return adminv1.Storage{Size: input.Size.String(), StorageClassName: input.StorageClassName}
}

// Native settings can exceed the admin response decoder's limits. Keep the
// server identity readable for an exact configure precondition in that case.
func settingsOutput(raw json.RawMessage) json.RawMessage {
	if len(raw) > maxOperationBody || !utf8.Valid(raw) || !json.Valid(raw) {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	// A list response nests settings under the list, items array and server.
	if !settingsFitResponse(decoder, 3) {
		return nil
	}
	return raw
}

func settingsFitResponse(decoder *json.Decoder, depth int) bool {
	if depth > 32 {
		return false
	}
	token, err := decoder.Token()
	if err != nil {
		return false
	}
	switch value := token.(type) {
	case json.Number:
		return len(value) <= 128
	case json.Delim:
		seen := map[string]bool{}
		for decoder.More() {
			if value == '{' {
				key, err := decoder.Token()
				name, ok := key.(string)
				if err != nil || !ok || len(name) > 128 || seen[name] {
					return false
				}
				seen[name] = true
			}
			if !settingsFitResponse(decoder, depth+1) {
				return false
			}
		}
		_, err := decoder.Token()
		return err == nil
	}
	return true
}

func serverOutput(input *arcadev1.GameServer) adminv1.Server {
	endpoints := []adminv1.Endpoint{}
	ready := meta.FindStatusCondition(input.Status.Conditions, arcadev1.ConditionReady)
	if input.Status.ObservedGeneration == input.Generation &&
		ready != nil && ready.Status == metav1.ConditionTrue && ready.ObservedGeneration == input.Generation {
		for _, endpoint := range input.Status.Endpoints[:min(len(input.Status.Endpoints), 16)] {
			endpoints = append(endpoints, adminv1.Endpoint{Name: endpoint.Name, Protocol: endpoint.Protocol, Address: endpoint.Address, Port: endpoint.Port})
		}
	}
	return adminv1.Server{Version: "v1", Name: input.Name, UID: string(input.UID), Generation: input.Generation, Game: input.Spec.Game, ImageDigest: input.Spec.ImageDigest, DesiredState: string(input.Spec.DesiredState), Compute: computeOutput(input.Spec.Compute), Storage: storageOutput(input.Spec.Storage), Settings: settingsOutput(input.Spec.Settings.Raw), Phase: phaseOutput(string(input.Status.Phase)), ObservedGeneration: input.Status.ObservedGeneration, Conditions: conditionOutput(input.Status.Conditions), Endpoints: endpoints}
}
func previewOutput(input *arcadev1.GameDestroyPreview, namespace string, target *arcadev1.GameDestroyTarget, backup *arcadev1.ExactLocalReference) *adminv1.DestroyPreview {
	if input == nil || !challengeSyntax.MatchString(input.Challenge) || !namespaceID.MatchString(namespace) || target == nil || backup == nil || !validPreviewReference(target.GameServer) || !validPreviewReference(*backup) || !operationName.MatchString(target.Game) || !operationName.MatchString(target.Data.Identity) || len(target.Data.Claims) == 0 || len(target.Data.Claims) > 16 || input.ExpiresAt.IsZero() {
		return nil
	}
	projection := adminv1.DestroyTarget{Namespace: namespace, OriginalServer: adminv1.ExactReference{Name: target.GameServer.Name, UID: target.GameServer.UID}, Game: target.Game, DataIdentity: target.Data.Identity, Claims: make([]adminv1.RetainedClaim, 0, len(target.Data.Claims))}
	paths, names, uids := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, claim := range target.Data.Claims {
		if !operationName.MatchString(claim.Path) || !validPreviewReference(claim.ClaimRef) || paths[claim.Path] || names[claim.ClaimRef.Name] || uids[claim.ClaimRef.UID] {
			return nil
		}
		paths[claim.Path], names[claim.ClaimRef.Name], uids[claim.ClaimRef.UID] = true, true, true
		projection.Claims = append(projection.Claims, adminv1.RetainedClaim{Path: claim.Path, ClaimRef: adminv1.ExactReference{Name: claim.ClaimRef.Name, UID: claim.ClaimRef.UID}})
	}
	return &adminv1.DestroyPreview{Target: projection, BackupRef: adminv1.ExactReference{Name: backup.Name, UID: backup.UID}, Challenge: input.Challenge, ExpiresAt: input.ExpiresAt.UTC().Format(time.RFC3339Nano), RestoreGuidance: "Retain the verified backup and repository credentials; restore into isolated candidate storage before deleting any other world."}
}

func validPreviewReference(ref arcadev1.ExactLocalReference) bool {
	return ref.Namespace == nil && len(validation.IsDNS1123Subdomain(ref.Name)) == 0 && exactUID.MatchString(ref.UID)
}

func operationPreviewOutput(input *arcadev1.ArcadeOperation) *adminv1.DestroyPreview {
	if input.Spec.Action != arcadev1.OperationWorldDestroyPreview || input.Status.Plan == nil || input.Status.RetainedWorld == nil {
		return nil
	}
	return previewOutput(input.Status.DestroyPreview, input.Namespace, &input.Status.RetainedWorld.Target, input.Status.Plan.BackupRef)
}
func failureOutput(input *arcadev1.OperationFailure) *adminv1.Failure {
	if input == nil {
		return nil
	}
	code := input.Code
	switch code {
	case "invalid_request", "target_changed", "operation_conflict", "invalid_reference", "secret_unavailable", "unsupported", "image_unavailable", "validation_failed", "worker_failed", "verification_failed", "too_late", "confirmation_expired", "child_changed", "api_unavailable", "receipt_invalid", "workload_progress_deadline_exceeded", "retained_world_required", "storage_claim_conflict", "retained_storage_conflict":
	default:
		code = "receipt_invalid"
	}
	// No underlying controller/Kubernetes/worker error text crosses HTTP.
	message := "The admitted operation could not complete (" + code + ")."
	guidance := "Inspect this receipt and its exact native child before deciding on another intent."
	switch code {
	case "workload_progress_deadline_exceeded":
		message = "The server workload exceeded its deployment progress deadline."
		guidance = "Read the current server, then submit server stop with a new idempotency key to drain the workload and preserve its retained world."
	case "verification_failed", "worker_failed":
		guidance = "Preserve the original world and inspect this receipt and its exact native child; do not delete retained storage."
	case "target_changed", "child_changed", "invalid_reference":
		guidance = "Read the exact target and native child identities before deciding on another intent."
	case "retained_world_required":
		guidance = "Select the exact decommission receipt with --retained-world and submit a new create request with a new idempotency key. See https://github.com/gobha-me/arcadectl/blob/main/docs/RETAINED_WORLD_RECOVERY.md"
	case "storage_claim_conflict":
		guidance = "Ask the cluster administrator to inspect the existing claim. Use a different server name for a fresh world. See https://github.com/gobha-me/arcadectl/blob/main/docs/RETAINED_WORLD_RECOVERY.md"
	case "retained_storage_conflict":
		guidance = "Ask the cluster administrator to verify the complete claim set, UIDs, labels, ownership and access modes. Match the observed class with --storage-class (omit the flag if the class is unset), check the claim sizes and references, then retry with a new idempotency key."
	case "secret_unavailable":
		guidance = "Have the cluster administrator check the referenced repository credential; never put credentials in a request or diagnostic."
	case "confirmation_expired", "too_late":
		guidance = "Read the parent destroy receipt and its exact native child before taking another destructive action."
	}
	if input.Retryable {
		message = "The admitted operation is waiting to make progress (" + code + ")."
		guidance = "Continue polling this exact receipt and its native child; the admitted intent remains active. Do not submit a replacement key."
	}
	return &adminv1.Failure{Code: code, Retryable: input.Retryable, Message: message, SuggestedAction: guidance}
}
func operationOutput(input *arcadev1.ArcadeOperation) adminv1.Operation {
	output := adminv1.Operation{Version: "v1", OperationID: input.Name, UID: string(input.UID), Generation: input.Generation, Action: string(input.Spec.Action), Phase: phaseOutput(string(input.Status.Phase)), ObservedGeneration: input.Status.ObservedGeneration, StartedAt: timeOutput(input.Status.StartedAt), CompletedAt: timeOutput(input.Status.CompletedAt), Failure: failureOutput(input.Status.Failure), DestroyPreview: operationPreviewOutput(input), PollURL: "/v1/operations/" + input.Name}
	if input.Spec.Action == arcadev1.OperationServerCreate && output.Failure != nil && output.Failure.Code == "invalid_reference" {
		output.Failure.SuggestedAction = "Verify the exact decommission receipt, data identity and complete set of claim names and UIDs before retrying."
	}
	// A stop records its exact server child on a storage fault after drain.
	if input.Spec.Action == arcadev1.OperationServerStop && input.Status.Phase == arcadev1.OperationPhaseFailed &&
		input.Status.Child != nil && input.Status.Child.Kind == "GameServer" &&
		output.Failure != nil && output.Failure.Code == "invalid_reference" {
		output.Failure.Message = "The game runtime is stopped. Retained storage requires attention."
		output.Failure.SuggestedAction = "Inspect the exact GameServer's StorageReady condition and the retained claim and volume events before restarting."
	}
	if input.Status.Phase == "" {
		output.Phase = "Accepted"
	}
	if input.Status.Child != nil {
		child := input.Status.Child
		switch child.Kind {
		case "GameServer", "GameBackup", "GameRestore", "GameDestroy":
			output.Child = &adminv1.OperationChild{Kind: child.Kind, Name: child.Name, UID: child.UID, Generation: child.Generation}
		}
	}
	return output
}

// The receipt's immutable child reference pins the creation generation.
// For an exact parent read, expose the observed confirmation generation
// only when both sides have reached the same post-confirmation phase.
func (api *operationAPI) projectDestroyGeneration(ctx context.Context, parent *arcadev1.ArcadeOperation, output *adminv1.Operation) error {
	child := output.Child
	if parent.Spec.Action != arcadev1.OperationWorldDestroyPreview || parent.Status.ObservedGeneration != parent.Generation ||
		child == nil || child.Kind != "GameDestroy" || child.Generation != 1 {
		return nil
	}
	switch parent.Status.Phase {
	case arcadev1.OperationPhaseVerifying, arcadev1.OperationPhaseDeleting, arcadev1.OperationPhaseSucceeded:
	default:
		return nil
	}
	d := &arcadev1.GameDestroy{}
	if err := api.store.Get(ctx, client.ObjectKey{Namespace: parent.Namespace, Name: child.Name}, d); err != nil {
		return client.IgnoreNotFound(err)
	}
	if string(d.UID) == child.UID && d.DeletionTimestamp.IsZero() && d.Generation == child.Generation+1 &&
		d.Status.ObservedGeneration == d.Generation && string(d.Status.Phase) == output.Phase &&
		d.Spec.Mode == arcadev1.DestroyModeVerifiedBackup && d.Spec.ConfirmationChallenge != "" && !d.Spec.CancelRequested {
		child.Generation = d.Generation
	}
	return nil
}

func (api *operationAPI) read(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		operationError(w, 400, "invalid_request", "")
		return
	}
	ctx := r.Context()
	key := types.NamespacedName{Namespace: api.server.namespace, Name: r.PathValue("name")}
	state := ctx.Value(requestStateKey{}).(*requestState)
	switch state.route {
	case "/v1/servers":
		list := &arcadev1.GameServerList{}
		if err := api.store.List(ctx, list, client.InNamespace(api.server.namespace), client.Limit(100)); err != nil {
			api.readError(w, err)
			return
		}
		sort.Slice(list.Items, func(i, j int) bool { return list.Items[i].Name < list.Items[j].Name })
		output := adminv1.ServerList{Version: "v1", Items: make([]adminv1.Server, 0)}
		for index := range list.Items {
			if len(output.Items) == 100 {
				break
			}
			output.Items = append(output.Items, serverOutput(&list.Items[index]))
		}
		operationJSON(w, 200, output)
	case "/v1/servers/{name}":
		if !operationName.MatchString(key.Name) {
			operationError(w, 400, "invalid_request", "")
			return
		}
		server := &arcadev1.GameServer{}
		if err := api.store.Get(ctx, key, server); err != nil {
			api.readError(w, err)
			return
		}
		w.Header().Set("ETag", serverETag(server))
		operationJSON(w, 200, serverOutput(server))
	case "/v1/operations":
		list := &arcadev1.ArcadeOperationList{}
		if err := api.store.List(ctx, list, client.InNamespace(api.server.namespace), client.Limit(100)); err != nil {
			api.readError(w, err)
			return
		}
		sort.Slice(list.Items, func(i, j int) bool { return list.Items[i].Name < list.Items[j].Name })
		output := adminv1.OperationList{Version: "v1", Items: make([]adminv1.Operation, 0)}
		for index := range list.Items {
			if len(output.Items) == 100 {
				break
			}
			output.Items = append(output.Items, operationOutput(&list.Items[index]))
		}
		operationJSON(w, 200, output)
	case "/v1/operations/{operationID}", "/v1/retained-worlds/{operationID}":
		id := r.PathValue("operationID")
		if !operationName.MatchString(id) {
			operationError(w, 400, "invalid_request", "")
			return
		}
		receipt, err := api.lookup(ctx, id)
		if err != nil {
			api.readError(w, err)
			return
		}
		if strings.Contains(state.route, "retained-worlds") {
			if receipt.Status.RetainedWorld == nil {
				operationError(w, 404, "not_found", "")
				return
			}
			retained := receipt.Status.RetainedWorld
			selector := &arcadev1.OperationRetainedWorldSelector{DecommissionOperationRef: arcadev1.ExactLocalReference{Name: receipt.Name, UID: string(receipt.UID)}, SnapshotDigest: retained.SnapshotDigest}
			if err := api.checkRetained(ctx, selector); err != nil {
				var problem *operationProblem
				if errors.As(err, &problem) {
					operationError(w, problem.status, problem.code, "")
				} else {
					operationError(w, 503, "api_unavailable", "")
				}
				return
			}
			output := adminv1.RetainedWorld{Version: "v1", OperationID: receipt.Name, OperationUID: string(receipt.UID), OriginalServer: adminv1.ExactReference{Name: retained.Target.GameServer.Name, UID: retained.Target.GameServer.UID}, Game: retained.Target.Game, DataIdentity: retained.Target.Data.Identity, Claims: make([]adminv1.RetainedClaim, 0), SnapshotDigest: retained.SnapshotDigest}
			for _, claim := range retained.Target.Data.Claims {
				output.Claims = append(output.Claims, adminv1.RetainedClaim{Path: claim.Path, ClaimRef: adminv1.ExactReference{Name: claim.ClaimRef.Name, UID: claim.ClaimRef.UID}})
			}
			w.Header().Set("ETag", retainedETag(receipt))
			operationJSON(w, 200, output)
		} else {
			output := operationOutput(receipt)
			if err := api.projectDestroyGeneration(ctx, receipt, &output); err != nil {
				api.readError(w, err)
				return
			}
			w.Header().Set("ETag", operationETag(receipt))
			operationJSON(w, 200, output)
		}
	case "/v1/backups/{name}", "/v1/restores/{name}", "/v1/destroys/{name}":
		if key.Name == "" || len(validation.IsDNS1123Subdomain(key.Name)) != 0 {
			operationError(w, 400, "invalid_request", "")
			return
		}
		var object client.Object
		var output adminv1.NativeOperation
		switch state.route {
		case "/v1/backups/{name}":
			value := &arcadev1.GameBackup{}
			object = value
			if err := api.store.Get(ctx, key, value); err != nil {
				api.readError(w, err)
				return
			}
			output = adminv1.NativeOperation{Kind: "GameBackup", Phase: phaseOutput(string(value.Status.Phase)), ObservedGeneration: value.Status.ObservedGeneration, CompletedAt: timeOutput(value.Status.CompletedAt), Conditions: conditionOutput(value.Status.Conditions)}
		case "/v1/restores/{name}":
			value := &arcadev1.GameRestore{}
			object = value
			if err := api.store.Get(ctx, key, value); err != nil {
				api.readError(w, err)
				return
			}
			output = adminv1.NativeOperation{Kind: "GameRestore", Phase: phaseOutput(string(value.Status.Phase)), ObservedGeneration: value.Status.ObservedGeneration, CompletedAt: timeOutput(value.Status.CompletedAt), Conditions: conditionOutput(value.Status.Conditions)}
		default:
			value := &arcadev1.GameDestroy{}
			object = value
			if err := api.store.Get(ctx, key, value); err != nil {
				api.readError(w, err)
				return
			}
			output = adminv1.NativeOperation{Kind: "GameDestroy", Phase: phaseOutput(string(value.Status.Phase)), ObservedGeneration: value.Status.ObservedGeneration, CompletedAt: timeOutput(value.Status.CompletedAt), Conditions: conditionOutput(value.Status.Conditions)}
			if value.Spec.Mode == arcadev1.DestroyModeVerifiedBackup {
				output.DestroyPreview = previewOutput(value.Status.Preview, value.Namespace, &value.Spec.Target, value.Spec.BackupRef)
			}
		}
		output.Version = "v1"
		output.Name = object.GetName()
		output.UID = string(object.GetUID())
		output.Generation = object.GetGeneration()
		operationJSON(w, 200, output)
	default:
		operationError(w, 404, "not_found", "")
	}
}
func (api *operationAPI) readError(w http.ResponseWriter, err error) {
	if apierrors.IsNotFound(err) {
		operationError(w, 404, "not_found", "")
	} else {
		operationError(w, 503, "api_unavailable", "")
	}
}
