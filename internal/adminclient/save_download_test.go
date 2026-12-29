// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package adminclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/adminauth"
)

func TestUIReaderStreamsAttestedSaveDownload(t *testing.T) {
	const statusTag = "\"server:original:7\""
	const archive = "test binary archive"
	const filename = "world save.zip"
	for _, tc := range []struct {
		name, attestation string
		want              bool
	}{
		{"match", statusTag, true},
		{"missing", "", false},
		{"different", "\"server:other:7\"", false},
		{"duplicate", statusTag, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			credential := uiCredential(t)
			config, ca := uiFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.EscapedPath() {
				case "/v1/auth/self":
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(uiSelf(credential))
				case "/v1/servers/factory/saves/world%20save.zip/download":
					if r.Method != http.MethodGet || r.Header.Get("If-Match") != statusTag || r.Header.Get("Accept") != "application/zip" ||
						r.Header.Get("Authorization") != "Bearer "+credential.Token || r.URL.RawQuery != "" {
						t.Error("unexpected archive request")
					}
					w.Header().Set("Content-Type", "application/zip")
					w.Header().Set("Content-Disposition", "attachment; filename=\""+filename+"\"")
					w.Header().Set("Content-Length", strconv.Itoa(len(archive)))
					if tc.attestation != "" {
						w.Header().Set(adminv1.SaveServerETagHeader, tc.attestation)
						if tc.name == "duplicate" {
							w.Header().Add(adminv1.SaveServerETagHeader, statusTag)
						}
					}
					_, _ = io.WriteString(w, archive)
				default:
					t.Error("unexpected upstream path")
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			uiProjection(t, config, "first", credential.Token, ca)
			reader := newUIFixtureReader(t, config)
			var body bytes.Buffer
			opened := false
			err := reader.StreamSaveDownload(context.Background(), "factory", filename, statusTag, func(size int64) io.Writer {
				opened = true
				if size != int64(len(archive)) {
					t.Errorf("size = %d", size)
				}
				return &body
			})
			if tc.want && (err != nil || !opened || body.String() != archive) ||
				!tc.want && (err == nil || opened || body.Len() != 0) {
				t.Fatalf("download %t, %q, error: %v", opened, body.String(), err)
			}
		})
	}
}

func TestCopySaveArchiveChecksBlockBoundaries(t *testing.T) {
	const token = "configured-artifact-transfer-value"
	for _, value := range []string{token, adminauth.TokenDigest(token)} {
		for offset := 1; offset < len(value); offset++ {
			input := strings.Repeat("a", saveCopyBlock-offset) + value + "end"
			var output bytes.Buffer
			err := copySaveArchive(&output, strings.NewReader(input), int64(len(input)), token)
			if err == nil || output.Len() != 0 {
				t.Fatalf("boundary offset %d produced %d bytes without a refusal: %v", offset, output.Len(), err)
			}
		}
	}
	ordinary := strings.Repeat("a", saveCopyBlock+91)
	var output bytes.Buffer
	if err := copySaveArchive(&output, strings.NewReader(ordinary), int64(len(ordinary)), token); err != nil || output.String() != ordinary {
		t.Fatalf("ordinary copy: %v, %d bytes", err, output.Len())
	}
	output.Reset()
	if err := copySaveArchive(&output, strings.NewReader("short"), 42, token); err == nil || output.Len() != 0 {
		t.Fatalf("truncated copy: %v, %d bytes", err, output.Len())
	}
}

type stoppedArchiveWriter struct{}

func (stoppedArchiveWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestCopySaveArchiveStopsAfterWriterFailure(t *testing.T) {
	const token = "configured-artifact-transfer-value"
	body := strings.NewReader(strings.Repeat("a", 3*saveCopyBlock))
	if err := copySaveArchive(stoppedArchiveWriter{}, body, int64(body.Len()), token); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("copy error = %v", err)
	}
	if body.Len() <= saveCopyBlock {
		t.Fatalf("writer failure drained the source, %d bytes remain", body.Len())
	}
}
