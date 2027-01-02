// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package adminclient

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"mime"
	"net/http"
	"net/url"

	adminv1 "github.com/gobha-me/arcadectl/api/admin/v1"
	"github.com/gobha-me/arcadectl/internal/adminauth"
)

// StreamSaveDownload copies the exact server's archive through the projected
// credential. open is called only after validating the upstream success headers.
// A later error means a downstream response that has started must be aborted.
func (r *UIReader) StreamSaveDownload(ctx context.Context, server, save, etag string, open func(int64) io.Writer) error {
	if !labelPattern.MatchString(server) || !adminv1.ValidSaveName(save) ||
		!validConditional("/v1/servers/{name}/saves", etag) || open == nil {
		return problem("invalid_request")
	}
	if err := r.acquire(ctx); err != nil {
		return err
	}
	defer r.release()
	path := "/v1/servers/" + server + "/saves/" + url.PathEscape(save) + "/download"
	err := r.client.withResponse(ctx, http.MethodGet, path, "application/zip", nil, "",
		Conditional{IfMatch: etag}, false, func(response *http.Response, token string) error {
			if response.StatusCode != http.StatusOK {
				return &Error{Code: "download_unavailable", HTTPStatus: response.StatusCode}
			}
			media, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
			disposition, parameters, dispositionErr := mime.ParseMediaType(response.Header.Get("Content-Disposition"))
			matches := response.Header.Values(adminv1.SaveServerETagHeader)
			if len(matches) != 1 || matches[0] != etag ||
				len(response.Header.Values("Content-Type")) != 1 ||
				len(response.Header.Values("Content-Disposition")) != 1 ||
				mediaErr != nil || media != "application/zip" || dispositionErr != nil ||
				disposition != "attachment" || parameters["filename"] != save ||
				response.ContentLength < 0 || len(response.Header.Values("Content-Encoding")) != 0 {
				return problem("invalid_response")
			}
			target := open(response.ContentLength)
			if target == nil {
				return problem("interrupted")
			}
			return copySaveArchive(target, response.Body, response.ContentLength, token)
		})
	return r.checkedError(err)
}

const saveCopyBlock = 32 * 1024

func copySaveArchive(dst io.Writer, src io.Reader, remaining int64, token string) error {
	raw, digest := []byte(token), []byte(adminauth.TokenDigest(token))
	lookahead := max(len(raw), len(digest)) - 1
	buffer := bufio.NewReaderSize(src, saveCopyBlock+lookahead)
	for remaining > 0 {
		size := min(remaining, saveCopyBlock)
		window, err := buffer.Peek(int(min(remaining, size+int64(lookahead))))
		if err != nil {
			return err
		}
		if bytes.Contains(window, raw) || bytes.Contains(window, digest) {
			return problem("invalid_response")
		}
		if _, err := io.CopyN(dst, buffer, size); err != nil {
			return err
		}
		remaining -= size
	}
	return nil
}
