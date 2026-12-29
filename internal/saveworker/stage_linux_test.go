// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package saveworker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"testing"
)

var testOperation = "ao-" + strings.Repeat("a", 52)
var testArchive = []byte("PK\x03\x04opaque save bytes")

const testSave = "retained save.zip"

func temporaryRoot(t *testing.T) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root
}

type shortReader struct {
	body *bytes.Reader
	read int
}

func (r *shortReader) Read(p []byte) (int, error) {
	n, err := r.body.Read(p[:min(1, len(p))])
	r.read += n
	return n, err
}

func assertEntry(t *testing.T, root *os.Root, result StagedUpload) {
	t.Helper()
	body, err := fs.ReadFile(root.FS(), result.StageName)
	if err != nil || !bytes.Equal(body, testArchive) {
		t.Fatalf("staging entry bytes %q, error %v", body, err)
	}
	if result.SaveName != testSave || result.Bytes != int64(len(testArchive)) || result.Digest != sha256.Sum256(testArchive) {
		t.Fatalf("incorrect staging metadata: %+v", result)
	}
	pinned, err := root.Open(result.StageName)
	if err != nil {
		t.Fatal(err)
	}
	defer pinned.Close()
	observed, err := identity(pinned)
	if err != nil || observed != result.File || result.Directory.Device != observed.Device {
		t.Fatalf("incorrect receipt file identity: %+v, %v", observed, err)
	}
}

func assertEmpty(t *testing.T, root *os.Root) {
	t.Helper()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected no staging files, got %v, %v", entries, err)
	}
}

func TestStageUploadAtExactLimit(t *testing.T) {
	root := temporaryRoot(t)
	reader := &shortReader{body: bytes.NewReader(testArchive)}
	if err := root.WriteFile(testSave, []byte("existing final save"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := stageUpload(t.Context(), root, testOperation, testSave, reader, int64(len(testArchive)), stageSync{(*os.File).Sync, (*os.File).Sync})
	if err != nil || reader.read != len(testArchive) {
		t.Fatalf("unexpected read result: %d, %v", reader.read, err)
	}
	assertEntry(t, root, result)
	final, err := fs.ReadFile(root.FS(), testSave)
	if err != nil || string(final) != "existing final save" {
		t.Fatalf("staging touched the final name: %q, %v", final, err)
	}
}

func TestStageUploadRejectsOversizeWithoutReadingPastProbe(t *testing.T) {
	root := temporaryRoot(t)
	input := append(bytes.Clone(testArchive), []byte("unread remainder")...)
	reader := &shortReader{body: bytes.NewReader(input)}
	_, err := stageUpload(t.Context(), root, testOperation, testSave, reader, int64(len(testArchive)), stageSync{(*os.File).Sync, (*os.File).Sync})
	if !errors.Is(err, ErrTooLarge) || reader.read != len(testArchive)+1 {
		t.Fatalf("expected overflow at one extra byte, got %d, %v", reader.read, err)
	}
	assertEmpty(t, root)
}

func TestStageUploadRejectsInvalidInputs(t *testing.T) {
	for _, tc := range []struct{ test, name, body string }{
		{"truncated signature", testSave, "PK\x03"},
		{"wrong signature", testSave, "ordinary text"},
		{"wrong extension", "ordinary.txt", string(testArchive)},
		{"hidden name", ".hidden.zip", string(testArchive)},
	} {
		t.Run(tc.test, func(t *testing.T) {
			root := temporaryRoot(t)
			_, err := StageUpload(t.Context(), root, testOperation, tc.name, strings.NewReader(tc.body))
			if !errors.Is(err, ErrInput) {
				t.Fatalf("expected invalid input error, got %v", err)
			}
			assertEmpty(t, root)
		})
	}
}

func TestStageUploadPreservesAReadErrorWithTheCompleteSignature(t *testing.T) {
	root := temporaryRoot(t)
	first := true
	body := readerFunc(func(p []byte) (int, error) {
		if !first {
			return 0, io.EOF
		}
		first = false
		return copy(p, zipSignature[:]), syscall.EIO
	})
	_, err := StageUpload(t.Context(), root, testOperation, testSave, body)
	if !errors.Is(err, syscall.EIO) {
		t.Fatalf("expected the source failure to survive the signature read, got %v", err)
	}
	assertEmpty(t, root)
}

func TestStageUploadExclusiveByReceipt(t *testing.T) {
	root := temporaryRoot(t)
	type reply struct {
		result StagedUpload
		err    error
	}
	start := make(chan struct{})
	results := make(chan reply, 2)
	for range 2 {
		go func() {
			<-start
			result, err := StageUpload(t.Context(), root, testOperation, testSave, bytes.NewReader(testArchive))
			results <- reply{result, err}
		}()
	}
	close(start)
	got, other := <-results, <-results
	if got.err != nil {
		got, other = other, got
	}
	if got.err != nil || !errors.Is(other.err, ErrPending) {
		t.Fatalf("duplicate attempts returned %v and %v", got.err, other.err)
	}
	assertEntry(t, root, got.result)
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected exactly one retained staging file, got %v, %v", entries, err)
	}
}

func TestStageUploadSynchronizesDataBeforeName(t *testing.T) {
	t.Run("data sync failure removes stage", func(t *testing.T) {
		root := temporaryRoot(t)
		ops := stageSync{
			file:      func(*os.File) error { return syscall.EIO },
			directory: func(*os.File) error { t.Fatal("directory synced after data sync failure"); return nil },
		}
		_, err := stageUpload(t.Context(), root, testOperation, testSave, bytes.NewReader(testArchive), MaxUploadBytes, ops)
		if !errors.Is(err, ErrStorage) {
			t.Fatalf("expected staging error, got %v", err)
		}
		assertEmpty(t, root)
	})

	t.Run("directory sync failure retains exact staging identity", func(t *testing.T) {
		root := temporaryRoot(t)
		ops := stageSync{file: (*os.File).Sync, directory: func(*os.File) error { return syscall.EIO }}
		result, err := stageUpload(t.Context(), root, testOperation, testSave, bytes.NewReader(testArchive), MaxUploadBytes, ops)
		if !errors.Is(err, ErrUnconfirmed) {
			t.Fatalf("expected unresolved durability, got %v", err)
		}
		assertEntry(t, root, result)
	})
}

type readerFunc func([]byte) (int, error)

func (read readerFunc) Read(p []byte) (int, error) {
	return read(p)
}

func TestStageUploadCancellationRespectsDurabilityBoundary(t *testing.T) {
	t.Run("cancelled before last input byte", func(t *testing.T) {
		root := temporaryRoot(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		input := bytes.NewReader(testArchive)
		read := readerFunc(func(p []byte) (int, error) {
			n, err := input.Read(p[:min(4, len(p))])
			if input.Len() == len(testArchive)-8 {
				cancel()
			}
			return n, err
		})
		_, err := StageUpload(ctx, root, testOperation, testSave, read)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected interrupted staging, got %v", err)
		}
		assertEmpty(t, root)
	})

	t.Run("cancelled during data sync", func(t *testing.T) {
		root := temporaryRoot(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		ops := stageSync{file: func(file *os.File) error { cancel(); return file.Sync() }, directory: (*os.File).Sync}
		_, err := stageUpload(ctx, root, testOperation, testSave, bytes.NewReader(testArchive), MaxUploadBytes, ops)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected cancellation, got %v", err)
		}
		assertEmpty(t, root)
	})

	t.Run("cancelled after retention decision", func(t *testing.T) {
		root := temporaryRoot(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		ops := stageSync{file: (*os.File).Sync, directory: func(dir *os.File) error { cancel(); return dir.Sync() }}
		result, err := stageUpload(ctx, root, testOperation, testSave, bytes.NewReader(testArchive), MaxUploadBytes, ops)
		if err != nil {
			t.Fatal(err)
		}
		assertEntry(t, root, result)
	})
}
