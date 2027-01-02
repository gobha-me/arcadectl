// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package saveworker

import (
	"context"
	"io"
	"mime"
	"net/http"
	"os"
	"strconv"
)

// SaveDownloadResult reports what the handler committed to its response writer.
type SaveDownloadResult struct {
	HeadersCommitted bool
	BytesWritten     int64
}

// WriteFrozenSaveDownload writes a full archive to an already authorized HTTP
// response. The caller supplies trusted provenance and delegates snapshot
// release. Format an error response only if HeadersCommitted is false. A later
// error belongs in the request outcome, not in the archive body.
func WriteFrozenSaveDownload(
	ctx context.Context, writer http.ResponseWriter, root *os.Root, selection FrozenSaveSelection,
	release func() error,
) (SaveDownloadResult, error) {
	var result SaveDownloadResult
	if writer == nil {
		return result, StreamFrozenSave(ctx, root, selection, release, nil)
	}

	err := StreamFrozenSave(ctx, root, selection, release, func(entry SaveEntry, body io.Reader) error {
		header := writer.Header()
		header.Set("Content-Type", "application/zip")
		header.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": entry.Name}))
		header.Set("Content-Length", strconv.FormatInt(entry.Bytes, 10))
		writer.WriteHeader(http.StatusOK)
		result.HeadersCommitted = true

		var writeErr error
		result.BytesWritten, writeErr = io.Copy(writer, body)
		return writeErr
	})
	return result, err
}
