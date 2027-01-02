// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package controller

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	arcade "github.com/gobha-me/arcadectl/api/v1alpha1"
	"github.com/gobha-me/arcadectl/internal/adminauth"
	"github.com/gobha-me/arcadectl/internal/apiserver"
	"github.com/gobha-me/arcadectl/internal/operations"
	platformkube "github.com/gobha-me/arcadectl/internal/platform/kube"
	"github.com/gobha-me/arcadectl/internal/privatefs"
	"github.com/gobha-me/arcadectl/internal/saveworker"
	batchv1 "k8s.io/api/batch/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

const syntheticSavePrincipal = "synthetic-save-admin"

type syntheticSaveAuth struct{ token string }

func (auth syntheticSaveAuth) Authenticate(_ context.Context, token string) (adminauth.Principal, error) {
	if token != auth.token {
		return adminauth.Principal{}, adminauth.ErrUnauthorized
	}
	return adminauth.Principal{
		ID: syntheticSavePrincipal, CredentialID: "synthetic-save-credential",
		Roles: []adminauth.Role{adminauth.RoleAdministrator}, ExpiresAt: time.Now().Add(time.Hour),
	}, nil
}
func (syntheticSaveAuth) Ready() bool { return true }

func (f stoppedSaveFixture) workerObjects() (StoppedSaveWorker, *batchv1.Job, *corev1.Pod) {
	job := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{
		Name: "save-" + f.grant.Claim.Operation, Namespace: f.server.Namespace, UID: "worker-job",
		Annotations: map[string]string{stoppedSaveOperationAnnotation: f.grant.Claim.Operation},
	}, Spec: batchv1.JobSpec{Template: corev1.PodTemplateSpec{Spec: stoppedSavePodSpec(f.claim.Name)}}}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name: "save-pod", Namespace: job.Namespace, UID: "worker-pod",
		OwnerReferences: []metav1.OwnerReference{{
			APIVersion: "batch/v1", Kind: "Job", Name: job.Name, UID: job.UID, Controller: ptr.To(true),
		}},
	}, Spec: stoppedSavePodSpec(f.claim.Name), Status: corev1.PodStatus{Phase: corev1.PodRunning}}
	pod.Spec.NodeName = "node"
	return StoppedSaveWorker{
		Job: arcade.ExactLocalReference{Name: job.Name, UID: string(job.UID)},
		Pod: arcade.ExactLocalReference{Name: pod.Name, UID: string(pod.UID)},
	}, job, pod
}

func TestStoppedSaveWorkerFenceLifecycle(t *testing.T) {
	f := newStoppedSaveFixture(t)
	r, kube := f.reconciler(t, interceptor.Funcs{})
	ctx := t.Context()
	worker, job, pod := f.workerObjects()
	attachment := stoppedSaveAttachment(f.volume.Name)
	attachment.Status.Attached = true
	checkLocked := func() {
		t.Helper()
		game := GameServerReconciler{APIReader: r.APIReader}
		running := f.server.DeepCopy()
		running.Spec.DesiredState = arcade.DesiredStateRunning
		locked, failure := game.dataOperationLocked(ctx, running, platformkube.Plan{DataIdentity: f.grant.DataIdentity})
		if !locked || failure != nil {
			t.Fatalf("start fence = %t, %v", locked, failure)
		}
		start := &arcade.ArcadeOperation{ObjectMeta: metav1.ObjectMeta{Namespace: running.Namespace, UID: "start-operation"}}
		if err := r.acquireOperationLease(ctx, start, running.Name, f.grant.DataIdentity); err == nil {
			t.Fatal("start acquired the save fence")
		}
		secondSave := f.lease.DeepCopy()
		secondSave.ResourceVersion = ""
		secondSave.Spec.HolderIdentity = ptr.To("second-save")
		if err := kube.Create(ctx, secondSave); !apierrors.IsAlreadyExists(err) {
			t.Fatalf("second save lease create = %v", err)
		}
	}
	checkReleaseBlocked := func(worker StoppedSaveWorker) {
		t.Helper()
		if err := r.ReleaseStoppedSave(ctx, f.grant, worker); !errors.Is(err, saveworker.ErrSaveClaimChanged) {
			t.Fatalf("release = %v", err)
		}
		checkLocked()
	}
	if got, err := r.StoppedSaveObserver(f.grant)(ctx); err != nil || got != f.grant.Claim {
		t.Fatalf("pre-launch = %+v, %v", got, err)
	}
	for _, obj := range []client.Object{job, pod, attachment} {
		if err := kube.Create(ctx, obj); err != nil {
			t.Fatal(err)
		}
	}
	assertStoppedSaveUnconfirmed(t, r.StoppedSaveObserver(f.grant))
	if got, err := r.StoppedSaveWorkerObserver(f.grant, worker)(ctx); err != nil || got != f.grant.Claim {
		t.Fatalf("active observation = %+v, %v", got, err)
	}
	for _, wrong := range []StoppedSaveWorker{
		{Job: worker.Job, Pod: arcade.ExactLocalReference{Name: pod.Name, UID: "replacement-pod"}},
		{Job: arcade.ExactLocalReference{Name: job.Name, UID: "replacement-job"}, Pod: worker.Pod},
	} {
		assertStoppedSaveUnconfirmed(t, r.StoppedSaveWorkerObserver(f.grant, wrong))
	}
	other := pod.DeepCopy()
	other.Name, other.UID, other.ResourceVersion = "other-pod", "other-pod-uid", ""
	other.OwnerReferences = nil
	if err := kube.Create(ctx, other); err != nil {
		t.Fatal(err)
	}
	assertStoppedSaveUnconfirmed(t, r.StoppedSaveWorkerObserver(f.grant, worker))
	if err := kube.Delete(ctx, other); err != nil {
		t.Fatal(err)
	}
	attachment.Spec.NodeName = "wrong-node"
	if err := kube.Update(ctx, attachment); err != nil {
		t.Fatal(err)
	}
	assertStoppedSaveUnconfirmed(t, r.StoppedSaveWorkerObserver(f.grant, worker))

	checkReleaseBlocked(worker)
	for _, obj := range []client.Object{job, pod} {
		if err := kube.Delete(ctx, obj); err != nil {
			t.Fatal(err)
		}
		checkReleaseBlocked(worker)
	}
	if err := kube.Delete(ctx, attachment); err != nil {
		t.Fatal(err)
	}
	if err := r.ReleaseStoppedSave(ctx, f.grant, worker); err != nil {
		t.Fatal(err)
	}
	game := GameServerReconciler{APIReader: r.APIReader}
	if locked, failure := game.dataOperationLocked(ctx, f.server, platformkube.Plan{DataIdentity: f.grant.DataIdentity}); locked || failure != nil {
		t.Fatalf("fence after verified release = %t, %v", locked, failure)
	}
}

func TestStoppedSaveReleaseWithoutPod(t *testing.T) {
	for _, launch := range []string{"aborted create", "Job retired without a Pod"} {
		t.Run(launch, func(t *testing.T) {
			f := newStoppedSaveFixture(t)
			r, kube := f.reconciler(t, interceptor.Funcs{})
			ctx := t.Context()
			worker, job, pod := f.workerObjects()
			worker.Pod = arcade.ExactLocalReference{}
			blocked := func(grant StoppedSaveGrant, worker StoppedSaveWorker) {
				t.Helper()
				if err := r.ReleaseStoppedSave(ctx, grant, worker); !errors.Is(err, saveworker.ErrSaveClaimChanged) {
					t.Fatalf("release = %v, want ErrSaveClaimChanged", err)
				}
				if err := kube.Get(ctx, client.ObjectKeyFromObject(f.lease), &coordinationv1.Lease{}); err != nil {
					t.Fatalf("original Lease missing after refusal: %v", err)
				}
			}
			blocked(f.grant, StoppedSaveWorker{Job: arcade.ExactLocalReference{Name: job.Name}})
			if launch == "aborted create" {
				worker.Job.UID = ""
				worker.JobCreateAborted = true
			}
			wrong := worker
			wrong.Job.Name = "save-another-operation"
			blocked(f.grant, wrong)
			wrongFence := f.grant
			wrongFence.Claim.Fence = StoppedSaveLeaseFence(metav1.NewMicroTime(f.lease.Spec.AcquireTime.Add(time.Second)))
			blocked(wrongFence, worker)
			// Even a terminal Job-owned Pod without the claim blocks retirement.
			pod.Spec.Volumes = nil
			pod.Status.Phase = corev1.PodFailed
			for _, obj := range []client.Object{job, pod, stoppedSaveAttachment(f.volume.Name)} {
				if err := kube.Create(ctx, obj); err != nil {
					t.Fatal(err)
				}
				blocked(f.grant, worker)
				if err := kube.Delete(ctx, obj); err != nil {
					t.Fatal(err)
				}
			}
			if err := r.ReleaseStoppedSave(ctx, f.grant, worker); err != nil {
				t.Fatal(err)
			}
			if err := kube.Get(ctx, client.ObjectKeyFromObject(f.lease), &coordinationv1.Lease{}); !apierrors.IsNotFound(err) {
				t.Fatalf("Lease after release = %v, want NotFound", err)
			}
		})
	}
}

func TestStoppedSaveReleaseReconcilesLostDeleteReply(t *testing.T) {
	f := newStoppedSaveFixture(t)
	r, kube := f.reconciler(t, interceptor.Funcs{})
	ctx := t.Context()
	worker, _, _ := f.workerObjects()
	lostReply := errors.New("Lease delete reply lost")
	deletes := 0
	r.Client = interceptor.NewClient(kube, interceptor.Funcs{Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
		deletes++
		pre := (&client.DeleteOptions{}).ApplyOptions(opts).Preconditions
		if pre == nil || pre.UID == nil || *pre.UID != f.lease.UID ||
			pre.ResourceVersion == nil || *pre.ResourceVersion == "" || *pre.ResourceVersion != obj.GetResourceVersion() {
			t.Fatalf("delete lacked original Lease preconditions: %+v", pre)
		}
		if err := c.Delete(ctx, obj, opts...); err != nil {
			return err
		}
		return lostReply
	}})
	if err := r.ReleaseStoppedSave(ctx, f.grant, worker); !errors.Is(err, lostReply) {
		t.Fatalf("first release = %v, want lost reply", err)
	}
	if err := r.ReleaseStoppedSave(ctx, f.grant, worker); err != nil {
		t.Fatalf("release with original gone = %v", err)
	}
	replacement := f.lease.DeepCopy()
	replacement.UID, replacement.ResourceVersion = "successor-lease", ""
	if err := kube.Create(ctx, replacement); err != nil {
		t.Fatal(err)
	}
	if err := r.ReleaseStoppedSave(ctx, f.grant, worker); err != nil {
		t.Fatalf("release with replacement present = %v", err)
	}
	var current coordinationv1.Lease
	if err := kube.Get(ctx, client.ObjectKeyFromObject(replacement), &current); err != nil ||
		current.UID != replacement.UID || current.ResourceVersion != replacement.ResourceVersion || deletes != 1 {
		t.Fatalf("replacement Lease = %s/%s, deletes = %d, read error = %v", current.UID, current.ResourceVersion, deletes, err)
	}
	assertStoppedSaveUnconfirmed(t, r.StoppedSaveObserver(f.grant))
}

func TestStoppedSaveGuardedRoutesOnOriginalVolume(t *testing.T) {
	var archive bytes.Buffer
	zipWriter := zip.NewWriter(&archive)
	entry, err := zipWriter.Create("synthetic/world.dat")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(entry, "synthetic save fixture"); err != nil {
		t.Fatal(err)
	}
	if err := zipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	const uploadKey, removalKey = "synthetic-upload-key", "synthetic-remove-key"
	f := newStoppedSaveFixture(t)
	r, kube := f.reconciler(t, interceptor.Funcs{})
	ctx := t.Context()
	// This is the same volume throughout. Fake Jobs and attachment rows
	// describe its lifecycle, while the directories model its mounted files.
	base := t.TempDir()
	saves := filepath.Join(base, "saves")
	if err := os.Mkdir(saves, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(saves)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	storePath := filepath.Join(base, "private")
	store, err := privatefs.Open(storePath, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	recorder := saveworker.NewLocalUploadCompletionRecorder(store)
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{19}, 32))
	api, err := apiserver.New(apiserver.Config{
		Authenticator: syntheticSaveAuth{token: token}, Authorizer: apiserver.AdministratorAuthorizer{},
		Audit: apiserver.NewJSONAudit(io.Discard), Namespace: f.server.Namespace,
	})
	if err != nil {
		t.Fatal(err)
	}
	operationID := func(key string) string {
		t.Helper()
		id, err := operations.ReceiptName(f.server.Namespace, syntheticSavePrincipal, key)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	mount := func(operation string) (StoppedSaveGrant, StoppedSaveWorker, func()) {
		t.Helper()
		grant := f.grant
		grant.Claim.Operation = operation
		grant.Claim.LeaseUID = operation + "-lease"
		lease := f.lease.DeepCopy()
		lease.UID, lease.ResourceVersion = types.UID(grant.Claim.LeaseUID), ""
		lease.Spec.HolderIdentity = &grant.Claim.Operation
		if err := kube.Create(ctx, lease); err != nil {
			t.Fatal(err)
		}
		if _, err := r.StoppedSaveObserver(grant)(ctx); err != nil {
			t.Fatal(err)
		}
		fixture := f
		fixture.grant = grant
		worker, job, pod := fixture.workerObjects()
		attachment := stoppedSaveAttachment(f.volume.Name)
		attachment.Status.Attached = true
		objects := []client.Object{job, pod, attachment}
		for _, obj := range objects {
			if err := kube.Create(ctx, obj); err != nil {
				t.Fatal(err)
			}
		}
		return grant, worker, func() {
			for _, obj := range objects {
				if err := kube.Delete(ctx, obj); err != nil {
					t.Fatal(err)
				}
			}
			if err := r.ReleaseStoppedSave(ctx, grant, worker); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := kube.Delete(ctx, f.lease); err != nil {
		t.Fatal(err)
	}

	path := "/v1/servers/" + f.server.Name + "/saves/world.zip"
	request := func(method, path, key string, body io.Reader, authorized bool, status int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, method, path, body)
		req.Header.Set("If-Match", fmt.Sprintf(`"server:%s:%d"`, f.server.UID, f.server.Generation))
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		if authorized {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		writer := httptest.NewRecorder()
		api.ServeHTTP(writer, req)
		if writer.Code != status {
			t.Fatalf("%s %s = %d %s, want %d", method, path, writer.Code, writer.Body.String(), status)
		}
		return writer
	}

	upload, worker, release := mount(operationID(uploadKey))
	uploadHandoff := apiserver.ResolvedSaveUpload{Claim: upload.Claim, Saves: root, Recorder: recorder,
		Observe: r.StoppedSaveWorkerObserver(upload, worker), Resolution: apiserver.SaveUploadFresh}
	if err := api.RegisterSaveUpload(func(ctx context.Context, req apiserver.SaveUploadRequest) error {
		return uploadHandoff.Upload(ctx, req)
	}); err != nil {
		t.Fatal(err)
	}
	request(http.MethodPost, path+"/upload", uploadKey, bytes.NewReader(archive.Bytes()), false, http.StatusUnauthorized)
	uploadReply := request(http.MethodPost, path+"/upload", uploadKey, bytes.NewReader(archive.Bytes()), true, http.StatusAccepted)
	if !strings.Contains(uploadReply.Body.String(), upload.Claim.Operation) {
		t.Fatalf("upload receipt response = %s", uploadReply.Body.String())
	}
	release()

	// Reopen the private store between the upload and the other operations.
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = privatefs.Open(storePath, false)
	if err != nil {
		t.Fatal(err)
	}
	recorder = saveworker.NewLocalUploadCompletionRecorder(store)
	read, worker, release := mount("synthetic-download")
	readObserver := r.StoppedSaveWorkerObserver(read, worker)
	source := apiserver.SaveReadSource{Reader: r.APIReader, Pin: func(ctx context.Context, _ apiserver.SaveReadIdentity) (apiserver.PinnedSaveRead, error) {
		claim, err := readObserver(ctx)
		if err != nil {
			return apiserver.PinnedSaveRead{}, err
		}
		pinned, err := os.OpenRoot(saves)
		if err != nil {
			return apiserver.PinnedSaveRead{}, err
		}
		return apiserver.PinnedSaveRead{
			Identity: apiserver.SaveReadIdentity{Namespace: claim.Namespace, Name: claim.ServerName, UID: claim.ServerUID, Generation: claim.Generation},
			Root:     pinned, Release: pinned.Close,
			Provenance: func(ctx context.Context, name string) (saveworker.FrozenSaveSelection, error) {
				return recorder.ConfirmedManagedSave(ctx, upload.Claim, name)
			},
		}, nil
	}}
	if err := api.RegisterSaveDownload(source.Download); err != nil {
		t.Fatal(err)
	}
	request(http.MethodGet, path+"/download", "", nil, false, http.StatusUnauthorized)
	download := request(http.MethodGet, path+"/download", "", nil, true, http.StatusOK)
	if !bytes.Equal(download.Body.Bytes(), archive.Bytes()) {
		t.Fatal("download differed from uploaded archive")
	}
	release()

	removal, worker, release := mount(operationID(removalKey))
	removeHandoff := apiserver.ResolvedSaveRemoval{Claim: removal.Claim, OriginalUpload: upload.Claim, Saves: root,
		Recorder: recorder, Observe: r.StoppedSaveWorkerObserver(removal, worker), AdmitNew: true}
	if err := api.RegisterSaveRemoval(func(ctx context.Context, req apiserver.SaveMutationRequest) error {
		return removeHandoff.Remove(ctx, req)
	}); err != nil {
		t.Fatal(err)
	}
	request(http.MethodDelete, path, removalKey, nil, false, http.StatusUnauthorized)
	changedPath := strings.TrimSuffix(path, "world.zip") + "another.zip"
	unknown := request(http.MethodDelete, changedPath, removalKey, nil, true, http.StatusServiceUnavailable)
	if !strings.Contains(unknown.Body.String(), `"commit_unknown"`) {
		t.Fatalf("unrecorded filename mismatch response = %s", unknown.Body.String())
	}
	removeReply := request(http.MethodDelete, path, removalKey, nil, true, http.StatusAccepted)
	if !strings.Contains(removeReply.Body.String(), removal.Claim.Operation) {
		t.Fatalf("removal receipt response = %s", removeReply.Body.String())
	}
	if _, err := root.Stat("world.zip"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("archive remains after removal: %v", err)
	}
	// A completed retry confirms its receipt without touching a replacement.
	if err := root.WriteFile("world.zip", []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	removeHandoff.AdmitNew = false
	conflict := request(http.MethodDelete, changedPath, removalKey, nil, true, http.StatusConflict)
	if !strings.Contains(conflict.Body.String(), `"idempotency_conflict"`) || !strings.Contains(conflict.Body.String(), removal.Claim.Operation) {
		t.Fatalf("recorded filename conflict response = %s", conflict.Body.String())
	}
	request(http.MethodDelete, path, removalKey, nil, true, http.StatusAccepted)
	if data, err := root.ReadFile("world.zip"); err != nil || string(data) != "replacement" {
		t.Fatalf("replacement changed by replay: %q, %v", data, err)
	}
	release()
}
