// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package saveworker

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func TestWriteFrozenSaveDownloadCommitsHeadersOnlyForVerifiedArchive(t *testing.T) {
	root := temporaryRoot(t)
	if err := root.WriteFile("old world.zip", testArchive, 0o600); err != nil {
		t.Fatal(err)
	}
	writer := httptest.NewRecorder()
	releaseErr := errors.New("cleanup pending")
	selection := FrozenSaveSelection{Name: "old world.zip", Origin: ManagedSaveOrigin}
	result, err := WriteFrozenSaveDownload(t.Context(), writer, root, selection, func() error { return nil })
	if result.HeadersCommitted || writer.Body.Len() != 0 || writer.Header().Get("Content-Length") != "" || !errors.Is(err, ErrDownloadMismatch) {
		t.Fatalf("verification error committed a response: %+v, %v", result, err)
	}

	selection.Origin = PreexistingSaveOrigin
	result, err = WriteFrozenSaveDownload(t.Context(), writer, root, selection, func() error { return releaseErr })
	if !result.HeadersCommitted || result.BytesWritten != int64(len(testArchive)) || !errors.Is(err, releaseErr) {
		t.Fatalf("full response with cleanup failure was misclassified: %+v, %v", result, err)
	}
	if writer.Code != http.StatusOK || !bytes.Equal(writer.Body.Bytes(), testArchive) {
		t.Fatalf("wrong response status or body: %d, %q", writer.Code, writer.Body.Bytes())
	}
	disposition, parameters, parseErr := mime.ParseMediaType(writer.Header().Get("Content-Disposition"))
	if writer.Header().Get("Content-Type") != "application/zip" ||
		writer.Header().Get("Content-Length") != strconv.Itoa(len(testArchive)) ||
		parseErr != nil || disposition != "attachment" || parameters["filename"] != "old world.zip" {
		t.Fatalf("wrong archive headers: %v", writer.Header())
	}
}

type partialArchiveWriter struct {
	http.ResponseWriter
	err error
}

func (writer partialArchiveWriter) Write(data []byte) (int, error) {
	count, err := writer.ResponseWriter.Write(data[:min(3, len(data))])
	if err != nil {
		return count, err
	}
	return count, writer.err
}

func TestWriteFrozenSaveDownloadPartialWriteReachesClientAsTruncation(t *testing.T) {
	root := temporaryRoot(t)
	if err := root.WriteFile("old.zip", testArchive, 0o600); err != nil {
		t.Fatal(err)
	}
	selection := FrozenSaveSelection{Name: "old.zip", Origin: PreexistingSaveOrigin}
	writeErr := errors.New("partial writer failure")
	releaseErr := errors.New("snapshot release failure")
	type outcome struct {
		result   SaveDownloadResult
		err      error
		releases int
	}
	done := make(chan outcome, 1)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		releases := 0
		result, err := WriteFrozenSaveDownload(request.Context(), partialArchiveWriter{writer, writeErr}, root, selection, func() error {
			releases++
			return releaseErr
		})
		done <- outcome{result, err, releases}
	}))
	defer server.Close()

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusOK || response.ContentLength != int64(len(testArchive)) ||
		!bytes.Equal(body, testArchive[:3]) || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("client did not observe a truncated archive: status=%d size=%d body=%q err=%v",
			response.StatusCode, response.ContentLength, body, err)
	}
	got := <-done
	if !got.result.HeadersCommitted || got.result.BytesWritten != 3 ||
		!errors.Is(got.err, writeErr) || !errors.Is(got.err, releaseErr) || got.releases != 1 {
		t.Fatalf("incorrect partial response outcome: %+v", got)
	}
}
