//go:build envtest

// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func testDestroyConfirmationCutoff(t *testing.T, ctx context.Context, api client.Client) {
	t.Helper()
	t.Run("confirmation-cutoff", func(t *testing.T) {
		for _, tc := range []struct {
			name              string
			cancelBefore      bool
			cancelWithConfirm bool
			terminalPhase     GameDestroyPhase
		}{
			{name: "cancel-requested", cancelBefore: true},
			{name: "cancel-and-confirm-together", cancelWithConfirm: true},
			{name: "settled-cancelled", cancelBefore: true, terminalPhase: DestroyPhaseCancelled},
			{name: "settled-failed-without-cancellation", terminalPhase: DestroyPhaseFailed},
		} {
			t.Run(tc.name, func(t *testing.T) {
				destroy := createDestroyConfirmationPreview(t, ctx, api, tc.name)
				if tc.cancelBefore {
					destroy.Spec.CancelRequested = true
					if err := api.Update(ctx, destroy); err != nil {
						t.Fatalf("request cancellation of unconfirmed preview: %v", err)
					}
				}
				if tc.terminalPhase != "" {
					settleDestroyConfirmationPreview(t, ctx, api, destroy, tc.terminalPhase)
				}

				attempt := destroy.DeepCopy()
				attempt.Spec.CancelRequested = destroy.Spec.CancelRequested || tc.cancelWithConfirm
				attempt.Spec.ConfirmationChallenge = destroy.Status.Preview.Challenge
				err := api.Update(ctx, attempt)
				if !apierrors.IsInvalid(err) || !strings.Contains(err.Error(), "confirmation cannot be newly supplied after cancellation is requested or destroy completes") {
					t.Errorf("first confirmation after cutoff = %v, want admission rejection with the cutoff reason", err)
				}
				stored := assertDestroyConfirmationState(t, ctx, api, destroy)
				if stored.ResourceVersion != destroy.ResourceVersion {
					t.Fatal("rejected confirmation changed the stored resource version")
				}
				if tc.terminalPhase != "" {
					checkDestroyTerminalWrites(t, ctx, api, stored)
				}
			})
		}

		t.Run("confirmed-preview-can-cancel", func(t *testing.T) {
			destroy := createDestroyConfirmationPreview(t, ctx, api, "confirmed-preview")
			previewGeneration := destroy.Generation
			destroy.Spec.ConfirmationChallenge = destroy.Status.Preview.Challenge
			if err := api.Update(ctx, destroy); err != nil {
				t.Fatalf("confirm live preview: %v", err)
			}
			if destroy.Generation != previewGeneration+1 || destroy.Spec.ConfirmationChallenge != destroy.Status.Preview.Challenge {
				t.Fatal("first confirmation was not persisted at the next generation")
			}
			destroy.Spec.CancelRequested = true
			if err := api.Update(ctx, destroy); err != nil {
				t.Fatalf("cancel confirmed preview before any deletion: %v", err)
			}
			if destroy.Generation != previewGeneration+2 || !destroy.Spec.CancelRequested || destroy.Spec.ConfirmationChallenge != destroy.Status.Preview.Challenge {
				t.Fatal("cancellation did not persist alongside the existing confirmation")
			}
			settleDestroyConfirmationPreview(t, ctx, api, destroy, DestroyPhaseCancelled)
			checkDestroyTerminalWrites(t, ctx, api, destroy)
		})
	})
}

func createDestroyConfirmationPreview(t *testing.T, ctx context.Context, api client.Client, name string) *GameDestroy {
	t.Helper()
	destroy := destroyAdmissionFixture("confirmation-" + name)
	claim := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: destroy.Namespace, Name: destroy.Name + "-world"},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			Resources: corev1.VolumeResourceRequirements{
				Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")},
			},
		},
	}
	if err := api.Create(ctx, claim); err != nil {
		t.Fatalf("create target claim: %v", err)
	}
	claimKey := client.ObjectKeyFromObject(claim)
	if err := api.Get(ctx, claimKey, claim); err != nil {
		t.Fatalf("read original target claim: %v", err)
	}
	t.Cleanup(func() {
		stored := &corev1.PersistentVolumeClaim{}
		if err := api.Get(ctx, claimKey, stored); err != nil {
			t.Errorf("read target claim after admission checks: %v", err)
		} else if !apiequality.Semantic.DeepEqual(stored, claim) {
			t.Error("admission checks changed the target claim")
		}
	})
	destroy.Spec.Target.Data.Claims[0].ClaimRef = ExactLocalReference{Name: claim.Name, UID: string(claim.UID)}
	if err := api.Create(ctx, destroy); err != nil {
		t.Fatalf("create unconfirmed destroy: %v", err)
	}
	now := metav1.Now()
	destroy.Status = GameDestroyStatus{
		Phase: DestroyPhasePreview, ObservedGeneration: destroy.Generation, StartedAt: &now,
		Preview: &GameDestroyPreview{
			Challenge: "challenge-1234567890", ExpiresAt: metav1.NewTime(now.Add(5 * time.Minute)),
			RestoreGuidance: "Restore from the named backup before a new destroy request.",
		},
	}
	if err := api.Status().Update(ctx, destroy); err != nil {
		t.Fatalf("publish preview fixture: %v", err)
	}
	return destroy
}

func settleDestroyConfirmationPreview(t *testing.T, ctx context.Context, api client.Client, destroy *GameDestroy, phase GameDestroyPhase) {
	t.Helper()
	now := metav1.Now()
	destroy.Status.Phase = phase
	destroy.Status.ObservedGeneration = destroy.Generation
	destroy.Status.CompletedAt = &now
	if err := api.Status().Update(ctx, destroy); err != nil {
		t.Fatalf("settle preview at %s: %v", phase, err)
	}
	if destroy.Status.Phase != phase || destroy.Status.ObservedGeneration != destroy.Generation || len(destroy.Status.DeletionJournal) != 0 {
		t.Fatalf("terminal fixture should be current with an empty deletion journal, got %+v", destroy.Status)
	}
}

func assertDestroyConfirmationState(t *testing.T, ctx context.Context, api client.Client, want *GameDestroy) *GameDestroy {
	t.Helper()
	got := &GameDestroy{}
	if err := api.Get(ctx, client.ObjectKeyFromObject(want), got); err != nil {
		t.Fatalf("read stored destroy: %v", err)
	}
	if got.Generation != want.Generation {
		t.Errorf("stored generation = %d, want %d", got.Generation, want.Generation)
	}
	if !apiequality.Semantic.DeepEqual(got.Spec, want.Spec) {
		t.Error("stored destroy spec changed")
	}
	if !apiequality.Semantic.DeepEqual(got.Status, want.Status) {
		t.Error("stored destroy status changed")
	}
	if len(got.Status.DeletionJournal) != 0 {
		t.Errorf("stored deletion journal has %d entries, want none", len(got.Status.DeletionJournal))
	}
	return got
}

func checkDestroyTerminalWrites(t *testing.T, ctx context.Context, api client.Client, before *GameDestroy) {
	t.Helper()
	metadataOnly := before.DeepCopy()
	metadataOnly.Annotations = map[string]string{"test.arcade.gobha.me/checked": "yes"}
	if err := api.Update(ctx, metadataOnly); err != nil {
		t.Fatalf("update terminal metadata: %v", err)
	}
	stored := assertDestroyConfirmationState(t, ctx, api, before)
	if stored.Annotations["test.arcade.gobha.me/checked"] != "yes" {
		t.Fatal("terminal metadata update was not persisted")
	}
	if err := api.Update(ctx, stored); err != nil {
		t.Fatalf("repeat terminal spec unchanged: %v", err)
	}
	assertDestroyConfirmationState(t, ctx, api, before)
}
