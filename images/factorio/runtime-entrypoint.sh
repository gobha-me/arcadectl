#!/bin/bash
# Copyright 2026 gobha-me
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

readonly url=https://factorio.com/get-download/2.1.28/headless/linux64
readonly sha256=5f207455970c4cfb9eee40c258c08122c7544a2b1f2bcf9d02bb94d901c33cbb
readonly max_archive_bytes=$((256 * 1024 * 1024))
readonly scratch=/opt/factorio-runtime
readonly install_dir="$scratch/install"
readonly archive="$install_dir/headless.tar.xz"
readonly runtime="$install_dir/factorio"

fail() {
  printf 'Factorio runtime bootstrap: %s\n' "$1" >&2
  exit 1
}

# An emptyDir survives container restarts. Replace only this bootstrap's tree.
[[ -d "$scratch" && ! -L "$scratch" ]] || fail 'runtime scratch is missing'
rm -rf -- "$install_dir" && mkdir -m 0700 -- "$install_dir" || fail 'cannot prepare runtime scratch'
trap 'rm -rf -- "$install_dir"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Cap the file even when the server omits Content-Length.
download_status=0
curl --disable --fail --silent --show-error --location \
  --proto '=https' --proto-redir '=https' --max-redirs 5 \
  --connect-timeout 10 --max-time 90 --max-filesize "$max_archive_bytes" "$url" \
  | head -c "$((max_archive_bytes + 1))" > "$archive" || download_status=$?
archive_bytes=$(wc -c < "$archive") || fail 'cannot measure downloaded archive'
# curl exits 63 when it enforces --max-filesize itself.
if (( download_status == 63 || archive_bytes > max_archive_bytes )); then
  fail 'download exceeds the 256 MiB archive limit'
fi
(( download_status == 0 )) || fail 'official headless archive download failed'

printf '%s  %s\n' "$sha256" "$archive" | sha256sum --check --status \
  || fail 'official headless archive SHA-256 verification failed'
tar --extract --xz --file "$archive" --directory "$install_dir" \
  --no-same-owner --no-same-permissions || fail 'cannot extract verified headless archive'
[[ -x "$runtime/bin/x64/factorio" && -f "$runtime/bin/x64/factorio" \
   && -d "$runtime/data" ]] || fail 'verified archive lacks the headless runtime layout'

# The launcher expects a writable config and the container's retained paths.
mkdir -p -- "$runtime/config" \
  && printf '%s\n' '[path]' 'read-data=__PATH__executable__/../../data' 'write-data=/factorio' \
    > "$runtime/config/config.ini" \
  && ln -sT -- /factorio/saves "$runtime/saves" \
  && ln -sT -- /factorio/scenarios "$runtime/scenarios" \
  || fail 'cannot prepare the launcher filesystem layout'
rm -- "$archive" || fail 'cannot remove verified archive from scratch'

# The unbundled image points /opt/factorio at install/factorio on scratch.
# Preserve the secure upstream launch path and its signal handling.
trap - EXIT INT TERM
exec /arcadectl/secure-entrypoint.sh "$@"
