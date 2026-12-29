// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package saveworker

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"testing"
)

func TestCompleteHeldRemovalRetainsEvidenceUntilReceipt(t *testing.T) {
	root := temporaryRoot(t)
	staged := completedForDownload(t, root)
	if err := HoldCompletedSave(t.Context(), root, testOperation, removalOperation, staged); err != nil {
		t.Fatal(err)
	}
	lostResponse := errors.New("receipt response lost")
	var calls int
	record := func(_ context.Context, upload, removal string, receipt StagedUpload) error {
		t.Helper()
		if upload != testOperation || removal != removalOperation || receipt != staged {
			t.Fatal("wrong operation identity or receipt")
		}
		if _, err := root.Lstat(testSave); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("completion preceded public unlink: %v", err)
		}
		if got, err := root.ReadFile(removalHoldingName); err != nil || !bytes.Equal(got, testArchive) {
			t.Fatalf("completion lacked holding evidence: %v", err)
		}
		calls++
		if calls == 1 {
			return lostResponse
		}
		return nil
	}
	err := CompleteHeldRemoval(t.Context(), root, testOperation, removalOperation, staged, record)
	if !errors.Is(err, ErrRemovalReceiptUnconfirmed) || !errors.Is(err, lostResponse) {
		t.Fatalf("unexpected completion response: %v", err)
	}
	if err := CompleteHeldRemoval(t.Context(), root, testOperation, removalOperation, staged, record); err != nil || calls != 2 {
		t.Fatalf("completion could not retry: %v (calls=%d)", err, calls)
	}
	if _, err := root.Lstat(removalHoldingName); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("confirmed removal retained its holding link: %v", err)
	}
}

func TestCleanupCompletedRemovalPreservesReplacement(t *testing.T) {
	root := temporaryRoot(t)
	staged := completedForDownload(t, root)
	if err := HoldCompletedSave(t.Context(), root, testOperation, removalOperation, staged); err != nil {
		t.Fatal(err)
	}
	if err := RemoveHeldSave(t.Context(), root, testOperation, removalOperation, staged); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(testSave, testArchive, 0o600); err != nil {
		t.Fatal(err)
	}

	syncFailure := func(*os.File) error { return errors.New("directory sync failed") }
	err := cleanupCompletedRemoval(t.Context(), root, testOperation, removalOperation, staged, syncFailure)
	if !errors.Is(err, ErrRemovalCleanupUnconfirmed) {
		t.Fatalf("failed sync reported %v", err)
	}
	synced := false
	syncDirectory := func(dir *os.File) error {
		synced = true
		return dir.Sync()
	}
	err = cleanupCompletedRemoval(t.Context(), root, testOperation, removalOperation, staged, syncDirectory)
	if err != nil || !synced {
		t.Fatalf("cleanup did not resync an absent holding name: %v", err)
	}
	if got, err := root.ReadFile(testSave); err != nil || !bytes.Equal(got, testArchive) {
		t.Fatalf("cleanup changed the public replacement: %v", err)
	}
}

func TestCleanupCompletedRemovalRejectsForeignHoldingLink(t *testing.T) {
	root := temporaryRoot(t)
	staged := completedForDownload(t, root)
	if err := root.WriteFile(removalHoldingName, testArchive, 0o600); err != nil {
		t.Fatal(err)
	}
	err := CleanupCompletedRemoval(t.Context(), root, testOperation, removalOperation, staged)
	if !errors.Is(err, ErrRemovalCleanupUnconfirmed) || !errors.Is(err, ErrStageMismatch) {
		t.Fatalf("foreign holding entry reported %v", err)
	}
	if _, err := root.Lstat(removalHoldingName); err != nil {
		t.Fatal(err)
	}
}

func TestCompleteClaimedRemovalChecksEveryMutationBoundary(t *testing.T) {
	for _, test := range []struct {
		name      string
		changedAt int
		wantError error
		public    bool
		holding   bool
		recorded  bool
	}{
		{name: "active", recorded: true},
		{name: "changed before unlink", changedAt: 1, wantError: ErrSaveClaimChanged, public: true, holding: true},
		{name: "changed before recording", changedAt: 2, wantError: ErrRemovalReceiptUnconfirmed, holding: true},
		{name: "changed before cleanup", changedAt: 3, wantError: ErrRemovalCleanupUnconfirmed, holding: true, recorded: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := temporaryRoot(t)
			ctx := t.Context()
			staged := stageForPublish(t, root)
			if err := PublishUpload(ctx, root, testOperation, staged); err != nil {
				t.Fatal(err)
			}
			if err := HoldCompletedSave(ctx, root, testOperation, removalOperation, staged); err != nil {
				t.Fatal(err)
			}
			expected := StoppedSaveClaim{
				Operation: removalOperation, Namespace: "default", ServerName: "game", ServerUID: "server",
				Generation: 4, ClaimName: "world", ClaimUID: "claim", LeaseUID: "lease", Fence: "exclusive-grant",
			}
			checks, recorded := 0, false
			err := CompleteClaimedRemoval(ctx, root, testOperation, expected, staged,
				func(context.Context) (StoppedSaveClaim, error) {
					checks++
					observed := expected
					if checks == test.changedAt {
						observed.Fence = "another-grant"
					}
					return observed, nil
				},
				func(_ context.Context, upload string, actual StoppedSaveClaim, receipt StagedUpload) error {
					if upload != testOperation || actual != expected || receipt != staged {
						t.Fatalf("completion received incorrect identities: %q, %+v, %+v", upload, actual, receipt)
					}
					recorded = true
					return nil
				})
			if !errors.Is(err, test.wantError) || (test.changedAt > 0 && !errors.Is(err, ErrSaveClaimChanged)) ||
				recorded != test.recorded {
				t.Fatalf("checks=%d recorded=%v error=%v", checks, recorded, err)
			}
			for _, entry := range []struct {
				name string
				want bool
			}{{testSave, test.public}, {"." + removalOperation + ".remove", test.holding}} {
				_, err := root.Lstat(entry.name)
				if (entry.want && err != nil) || (!entry.want && !errors.Is(err, fs.ErrNotExist)) {
					t.Fatalf("name %s should exist=%v: %v", entry.name, entry.want, err)
				}
			}
		})
	}
}

func TestClaimedRemovalPreservesReceiptStateWhenObserverCancels(t *testing.T) {
	for _, test := range []struct {
		name      string
		cancelsAt int
		recorded  bool
		want      error
	}{
		{name: "before receipt", cancelsAt: 2, want: ErrRemovalReceiptUnconfirmed},
		{name: "before cleanup", cancelsAt: 3, recorded: true, want: ErrRemovalCleanupUnconfirmed},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := temporaryRoot(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			staged := completedForDownload(t, root)
			if err := HoldCompletedSave(ctx, root, testOperation, removalOperation, staged); err != nil {
				t.Fatal(err)
			}
			claim := StoppedSaveClaim{
				Operation: removalOperation, Namespace: "default", ServerName: "game", ServerUID: "server",
				Generation: 4, ClaimName: "world", ClaimUID: "claim", LeaseUID: "lease", Fence: "grant",
			}
			checks, recorded := 0, false
			err := CompleteClaimedRemoval(ctx, root, testOperation, claim, staged,
				func(context.Context) (StoppedSaveClaim, error) {
					checks++
					if checks == test.cancelsAt {
						cancel()
					}
					return claim, nil
				},
				func(context.Context, string, StoppedSaveClaim, StagedUpload) error {
					recorded = true
					return nil
				})
			if recorded != test.recorded || !errors.Is(err, test.want) || !errors.Is(err, context.Canceled) {
				t.Fatalf("recorded=%v, want %v and %v: %v", recorded, test.recorded, test.want, err)
			}
			if _, err := root.Lstat(removalHoldingName); err != nil {
				t.Fatalf("recovery witness was lost: %v", err)
			}
		})
	}
}

func TestCompletedRemovalCleanupReportsUnavailableRoot(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	ctx := t.Context()
	staged := completedForDownload(t, root)
	if err := HoldCompletedSave(ctx, root, testOperation, removalOperation, staged); err != nil {
		t.Fatal(err)
	}
	recorded := false
	err = CompleteHeldRemoval(ctx, root, testOperation, removalOperation, staged,
		func(_ context.Context, upload, removal string, receipt StagedUpload) error {
			if upload != testOperation || removal != removalOperation || receipt != staged {
				t.Fatal("wrong completion witness")
			}
			recorded = true
			return root.Close()
		})
	if !recorded || !errors.Is(err, ErrRemovalCleanupUnconfirmed) || !errors.Is(err, ErrRemovalMismatch) {
		t.Fatalf("recorded=%v: want cleanup pending with a root mismatch, got %v", recorded, err)
	}
	reopened, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err := reopened.Lstat(removalHoldingName); err != nil {
		t.Fatalf("no recovery witness: %v", err)
	}
	if _, err := reopened.Lstat(testSave); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("public name was not retired: %v", err)
	}
	if err := CleanupCompletedRemoval(ctx, reopened, testOperation, removalOperation, staged); err != nil {
		t.Fatalf("cleanup from the exact reopened directory did not settle: %v", err)
	}
	if _, err := reopened.Lstat(removalHoldingName); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("settled cleanup retained the private holding link: %v", err)
	}
}

func TestCleanupClaimedRemovalPreservesWitnessUntilExactClaim(t *testing.T) {
	for _, scenario := range []string{"current grant", "different grant", "cancelled observation"} {
		t.Run(scenario, func(t *testing.T) {
			root := temporaryRoot(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			staged := completedForDownload(t, root)
			if err := HoldCompletedSave(ctx, root, testOperation, removalOperation, staged); err != nil {
				t.Fatal(err)
			}
			if err := RemoveHeldSave(ctx, root, testOperation, removalOperation, staged); err != nil {
				t.Fatal(err)
			}
			const replacement = "different save revision"
			if err := root.WriteFile(testSave, []byte(replacement), 0o600); err != nil {
				t.Fatal(err)
			}
			claim := StoppedSaveClaim{
				Operation: removalOperation, Namespace: "default", ServerName: "game", ServerUID: "server",
				Generation: 4, ClaimName: "world", ClaimUID: "claim", LeaseUID: "lease", Fence: "grant",
			}
			err := CleanupClaimedRemoval(ctx, root, testOperation, claim, staged,
				func(context.Context) (StoppedSaveClaim, error) {
					seen := claim
					switch scenario {
					case "different grant":
						seen.Fence = "successor"
					case "cancelled observation":
						cancel()
					}
					return seen, nil
				})
			_, statErr := root.Lstat(removalHoldingName)
			switch scenario {
			case "current grant":
				if err != nil || !errors.Is(statErr, fs.ErrNotExist) {
					t.Fatalf("verified cleanup failed: %v, holding link error %v", err, statErr)
				}
			case "different grant":
				if !errors.Is(err, ErrRemovalCleanupUnconfirmed) || !errors.Is(err, ErrSaveClaimChanged) || statErr != nil {
					t.Fatalf("lost grant did not preserve cleanup evidence: %v, holding link error %v", err, statErr)
				}
			case "cancelled observation":
				if !errors.Is(err, ErrRemovalCleanupUnconfirmed) || !errors.Is(err, context.Canceled) || statErr != nil {
					t.Fatalf("cancelled observation did not preserve cleanup evidence: %v, holding link error %v", err, statErr)
				}
			}
			data, err := root.ReadFile(testSave)
			if err != nil || string(data) != replacement {
				t.Fatalf("cleanup disturbed the replacement archive: %q, %v", data, err)
			}
		})
	}
}

func TestPrepareClaimedRemovalKeepsPublicSaveAndVerifiesHold(t *testing.T) {
	for _, scenario := range []struct {
		name      string
		changeAt  int
		lostReply bool
		holding   bool
		want      error
	}{
		{name: "active grant", holding: true},
		{name: "changed before hold", changeAt: 1, want: ErrSaveClaimChanged},
		{name: "changed before receipt", changeAt: 2, holding: true, want: ErrRemovalHoldUnconfirmed},
		{name: "lost receipt response", lostReply: true, holding: true, want: ErrRemovalHoldUnconfirmed},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			root := temporaryRoot(t)
			ctx := t.Context()
			staged := completedForDownload(t, root)
			claim := StoppedSaveClaim{
				Operation: removalOperation, Namespace: "default", ServerName: "game", ServerUID: "server",
				Generation: 4, ClaimName: "world", ClaimUID: "claim", LeaseUID: "lease", Fence: "grant",
			}
			checks, callbacks := 0, 0
			lostReply := errors.New("holding receipt response lost")
			observe := func(context.Context) (StoppedSaveClaim, error) {
				checks++
				current := claim
				if checks == scenario.changeAt {
					current.Fence = "different"
				}
				return current, nil
			}
			record := func(_ context.Context, upload string, expected StoppedSaveClaim, witness StagedUpload) error {
				callbacks++
				if upload != testOperation || expected != claim || witness != staged {
					t.Fatal("holding callback received incorrect identities")
				}
				public, err := root.Stat(testSave)
				if err != nil {
					t.Fatalf("public save was retired before removal admission: %v", err)
				}
				holding, err := root.Stat(removalHoldingName)
				if err != nil || !os.SameFile(holding, public) {
					t.Fatalf("holding link was not established before recording: %v", err)
				}
				if scenario.lostReply && callbacks == 1 {
					return lostReply
				}
				return nil
			}
			err := PrepareClaimedRemoval(ctx, root, testOperation, claim, staged, observe, record)
			if !errors.Is(err, scenario.want) || (scenario.changeAt > 0 && !errors.Is(err, ErrSaveClaimChanged)) ||
				(scenario.lostReply && !errors.Is(err, lostReply)) {
				t.Fatalf("unexpected hold outcome: %v", err)
			}
			if (scenario.changeAt > 0 && callbacks != 0) || (scenario.changeAt == 0 && callbacks != 1) {
				t.Fatalf("holding callback count = %d", callbacks)
			}
			_, err = root.Lstat(removalHoldingName)
			if (scenario.holding && err != nil) || (!scenario.holding && !errors.Is(err, fs.ErrNotExist)) {
				t.Fatalf("holding link should exist=%v: %v", scenario.holding, err)
			}
			if scenario.holding {
				retryObservation := func(context.Context) (StoppedSaveClaim, error) { return claim, nil }
				if err := PrepareClaimedRemoval(ctx, root, testOperation, claim, staged, retryObservation, record); err != nil {
					t.Fatalf("hold retry did not accept the existing witness: %v", err)
				}
			}
			if data, err := root.ReadFile(testSave); err != nil || !bytes.Equal(data, testArchive) {
				t.Fatalf("preparation changed the public archive: %v", err)
			}
		})
	}
}
