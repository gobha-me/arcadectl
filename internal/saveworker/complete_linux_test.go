// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package saveworker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestCompleteUploadRetainsStageWhenReceiptIsUnconfirmed(t *testing.T) {
	root := temporaryRoot(t)
	staged := stageForPublish(t, root)
	writeErr := errors.New("fixture receipt acknowledgment was lost")
	err := CompleteUpload(t.Context(), root, testOperation, staged, func(_ context.Context, operation string, supplied StagedUpload) error {
		if operation != testOperation || supplied != staged {
			t.Fatalf("receipt records the wrong substrate: %q, %+v", operation, supplied)
		}
		assertEntry(t, root, staged)
		body, err := root.ReadFile(testSave)
		if err != nil || !bytes.Equal(testArchive, body) {
			t.Fatalf("final bytes must be present before receipt write: %v", err)
		}
		return writeErr
	})
	if !errors.Is(err, ErrCompletionUnconfirmed) || !errors.Is(err, writeErr) {
		t.Fatalf("unexpected result: %v", err)
	}
	assertEntry(t, root, staged)

	writes := 0
	if err := CompleteUpload(t.Context(), root, testOperation, staged, func(context.Context, string, StagedUpload) error {
		writes++
		return nil
	}); err != nil || writes != 1 {
		t.Fatalf("exact retry failed: %v, %d writes", err, writes)
	}
	if _, err := root.Lstat(staged.StageName); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("confirmed completion did not remove staging alias: %v", err)
	}
}

// Reopen both the mounted directory and the serialized witness as a new
// worker would. The fake journal stands in for the controller's durable CAS.
func TestCompleteUploadReopensPersistedWitnessAfterLostAck(t *testing.T) {
	for _, acknowledged := range []bool{false, true} {
		name := "commit absent"
		if acknowledged {
			name = "commit durable"
		}
		t.Run(name, func(t *testing.T) {
			rootPath := t.TempDir()
			journalPath := filepath.Join(t.TempDir(), "staged.json")
			stage, err := os.OpenRoot(rootPath)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = stage.Close() })

			witness := stageForPublish(t, stage)
			encoded, err := json.Marshal(witness)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(journalPath, encoded, 0o600); err != nil {
				t.Fatal(err)
			}

			lost := errors.New("completion response lost")
			committed := false
			err = CompleteUpload(t.Context(), stage, testOperation, witness,
				func(_ context.Context, operation string, recorded StagedUpload) error {
					if operation != testOperation || recorded != witness {
						t.Fatalf("wrong completion identity for %s", operation)
					}
					committed = acknowledged
					return lost
				})
			if !errors.Is(err, ErrCompletionUnconfirmed) || !errors.Is(err, lost) {
				t.Fatalf("unacknowledged result: %v", err)
			}
			if err := stage.Close(); err != nil {
				t.Fatal(err)
			}

			restarted, err := os.OpenRoot(rootPath)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = restarted.Close() })
			encoded, err = os.ReadFile(journalPath)
			if err != nil {
				t.Fatal(err)
			}
			var recovered StagedUpload
			if err := json.Unmarshal(encoded, &recovered); err != nil || recovered != witness {
				t.Fatalf("staged witness did not survive readback: %v", err)
			}
			assertEntry(t, restarted, recovered)
			if committed {
				err = CleanupCompletedUpload(t.Context(), restarted, testOperation, recovered)
			} else {
				err = CompleteUpload(t.Context(), restarted, testOperation, recovered,
					func(_ context.Context, operation string, recorded StagedUpload) error {
						if operation != testOperation || recorded != recovered {
							t.Fatalf("retry changed durable operation identity: %q", operation)
						}
						committed = true
						return nil
					})
			}
			if err != nil || !committed {
				t.Fatalf("recovery failed: committed=%v, err=%v", committed, err)
			}
			body, err := restarted.ReadFile(testSave)
			if err != nil || !bytes.Equal(body, testArchive) {
				t.Fatalf("recovery changed the published archive: %v", err)
			}
			if _, err := restarted.Lstat(recovered.StageName); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("confirmed receipt left the staging alias: %v", err)
			}
		})
	}
}

func TestCompleteUploadRejectsChangedDirectoryDevice(t *testing.T) {
	root := temporaryRoot(t)
	original := stageForPublish(t, root)
	persisted := original
	// Simulate a historical receipt from a different directory device while
	// every other observed directory, file and content attribute matches.
	persisted.Directory.Device ^= 1
	for range 2 {
		err := CompleteUpload(t.Context(), root, testOperation, persisted,
			func(context.Context, string, StagedUpload) error {
				t.Fatal("completion callback ran despite a directory-device mismatch")
				return nil
			})
		if !errors.Is(err, ErrStageMismatch) {
			t.Fatalf("the reopened root should be rejected: %v", err)
		}
		assertEntry(t, root, original)
		if _, err := root.Lstat(testSave); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("a mismatched receipt changed the published name: %v", err)
		}
	}
}

func TestCleanupCompletedUploadRetainsReplacementAndResyncsAbsentAlias(t *testing.T) {
	root := temporaryRoot(t)
	staged := stageForPublish(t, root)
	if err := PublishUpload(t.Context(), root, testOperation, staged); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile("replacement.zip", []byte("later operation"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := root.Rename("replacement.zip", testSave); err != nil {
		t.Fatal(err)
	}

	err := cleanupCompletedUpload(t.Context(), root, testOperation, staged, func(*os.File) error { return syscall.EIO })
	if !errors.Is(err, ErrCompletedStageCleanup) {
		t.Fatalf("cleanup durability should be uncertain: %v", err)
	}
	if _, err := root.Lstat(staged.StageName); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("fixture unlink should be visible: %v", err)
	}

	syncs := 0
	err = cleanupCompletedUpload(t.Context(), root, testOperation, staged, func(*os.File) error {
		syncs++
		return nil
	})
	if err != nil || syncs != 1 {
		t.Fatalf("retry did not make the already absent alias durable: syncs=%d, error=%v", syncs, err)
	}
	body, err := root.ReadFile(testSave)
	if err != nil || string(body) != "later operation" {
		t.Fatalf("cleanup disturbed the replacement: %q, %v", body, err)
	}
}

func TestCleanupCompletedUploadPreservesDifferentStageIdentity(t *testing.T) {
	root := temporaryRoot(t)
	staged := stageForPublish(t, root)
	if err := PublishUpload(t.Context(), root, testOperation, staged); err != nil {
		t.Fatal(err)
	}
	if err := root.Remove(staged.StageName); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(staged.StageName, testArchive, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CleanupCompletedUpload(t.Context(), root, testOperation, staged); !errors.Is(err, ErrStageMismatch) {
		t.Fatalf("cleanup accepted a different equal-byte stage: %v", err)
	}
	if _, err := root.Lstat(staged.StageName); err != nil {
		t.Fatal(err)
	}
}

func TestCompleteUploadSkipsCallbackWhenPublicationCannotProceed(t *testing.T) {
	root := temporaryRoot(t)
	staged := stageForPublish(t, root)
	if err := root.WriteFile(testSave, testArchive, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CompleteUpload(t.Context(), root, testOperation, staged, func(context.Context, string, StagedUpload) error {
		t.Fatal("completion callback ran after a publication conflict")
		return nil
	}); !errors.Is(err, ErrPublicationConflict) {
		t.Fatalf("unexpected result: %v", err)
	}
	assertEntry(t, root, staged)
}

func TestCompleteClaimedUploadChecksEveryMutationBoundary(t *testing.T) {
	claim := StoppedSaveClaim{
		Operation: testOperation, Namespace: "test", ServerName: "game", ServerUID: "server",
		Generation: 4, ClaimName: "world", ClaimUID: "world-uid", LeaseUID: "lease", Fence: "grant",
	}
	for _, scenario := range []struct {
		name      string
		failAt    int
		ambiguous error
		published bool
		recorded  bool
	}{
		{"active claim throughout", 0, nil, true, true},
		{"claim replaced before publication", 1, nil, false, false},
		{"generation changed before receipt", 2, ErrCompletionUnconfirmed, true, false},
		{"lease changed before cleanup", 3, ErrCompletedStageCleanup, true, true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			root := temporaryRoot(t)
			staged := stageForPublish(t, root)
			checks := 0
			recorded := false
			err := CompleteClaimedUpload(t.Context(), root, claim, staged,
				func(context.Context) (StoppedSaveClaim, error) {
					checks++
					observed := claim
					switch scenario.failAt {
					case 1:
						if checks == 1 {
							observed.ClaimUID = "replacement"
						}
					case 2:
						if checks == 2 {
							observed.Generation++
						}
					case 3:
						if checks == 3 {
							observed.Fence = "replacement"
						}
					}
					return observed, nil
				},
				func(_ context.Context, captured StoppedSaveClaim, receipt StagedUpload) error {
					recorded = true
					if captured != claim || receipt != staged {
						t.Fatal("receipt changed the pinned claim or file")
					}
					return nil
				})
			if scenario.failAt == 0 {
				if err != nil || checks != 3 {
					t.Fatalf("valid claim failed: %d checks, %v", checks, err)
				}
				if _, err := root.Lstat(staged.StageName); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("stage retained after a proven completion: %v", err)
				}
			} else {
				if checks != scenario.failAt || !errors.Is(err, ErrSaveClaimChanged) ||
					(scenario.ambiguous != nil && !errors.Is(err, scenario.ambiguous)) {
					t.Fatalf("unexpected claim-loss outcome: %d checks, %v", checks, err)
				}
				assertEntry(t, root, staged)
			}
			if recorded != scenario.recorded {
				t.Fatalf("completion recorded=%v, want %v", recorded, scenario.recorded)
			}
			body, err := root.ReadFile(testSave)
			if scenario.published {
				if err != nil || !bytes.Equal(body, testArchive) {
					t.Fatalf("published archive unavailable: %v", err)
				}
			} else if !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("archive changed without a confirmed claim: %v", err)
			}
		})
	}
}

func TestCleanupClaimedUploadUsesCurrentStoppedClaim(t *testing.T) {
	for _, test := range []struct {
		name string
		want error
	}{
		{name: "successor with exact grant"},
		{name: "changed attachment", want: ErrSaveClaimChanged},
		{name: "cancelled observation", want: context.Canceled},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := temporaryRoot(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			staged := stageForPublish(t, root)
			if err := PublishUpload(ctx, root, testOperation, staged); err != nil {
				t.Fatal(err)
			}
			replacement := []byte("replacement revision")
			if err := root.WriteFile("replacement.zip", replacement, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := root.Rename("replacement.zip", testSave); err != nil {
				t.Fatal(err)
			}
			claim := StoppedSaveClaim{
				Operation: testOperation, Namespace: "default", ServerName: "game", ServerUID: "server",
				Generation: 4, ClaimName: "world", ClaimUID: "claim", LeaseUID: "new-lease", Fence: "successor",
			}
			observe := func(context.Context) (StoppedSaveClaim, error) {
				observed := claim
				switch test.want {
				case ErrSaveClaimChanged:
					observed.ClaimUID = "unrelated-claim"
				case context.Canceled:
					cancel()
				}
				return observed, nil
			}
			err := CleanupClaimedUpload(ctx, root, claim, staged, observe)
			if test.want != nil {
				if !errors.Is(err, ErrCompletedStageCleanup) || !errors.Is(err, test.want) {
					t.Fatalf("unexpected denied cleanup: %v", err)
				}
				assertEntry(t, root, staged)
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if err := CleanupClaimedUpload(ctx, root, claim, staged, observe); err != nil {
					t.Fatalf("cleanup replay failed: %v", err)
				}
				if _, err := root.Lstat(staged.StageName); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("completed stage remains: %v", err)
				}
			}
			if data, err := root.ReadFile(testSave); err != nil || !bytes.Equal(data, replacement) {
				t.Fatalf("cleanup disturbed the new revision: %v", err)
			}
		})
	}
}
