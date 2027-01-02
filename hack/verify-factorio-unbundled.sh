#!/usr/bin/env bash
# Copyright 2026 gobha-me
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

readonly root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly source="$root/images/factorio"
readonly recipe="$source/Dockerfile.unbundled"
readonly bootstrap="$source/runtime-entrypoint.sh"
readonly launcher="$source/launch-factorio.sh"
readonly readiness="$source/readiness-rcon.py"
readonly base='debian:trixie-20261218-slim@sha256:110eb7328fd5fe79e6ffe98b9049db1d444f645f6978f5b3575aefdf998d4dea'
readonly launcher_commit='0099d8864f6fc7a4ffbf72439990eb8df6751a67'
readonly launcher_sha='d6ee01961cedb2542fd875d8b2ad5a0f4b3d22eb7a591851c297fed1802b1233'
readonly version='2.1.28'
readonly archive_url="https://factorio.com/get-download/$version/headless/linux64"
readonly archive_sha='5f207455970c4cfb9eee40c258c08122c7544a2b1f2bcf9d02bb94d901c33cbb'

require_line() {
  if ! grep -Fxq -- "$1" "$2"; then
    printf '%s is missing its expected contract line: %s\n' "${2#"$root/"}" "$1" >&2
    exit 1
  fi
}

# Only the pinned non-game image, exact launcher source and three local scripts
# are inputs. Reject implicit build-context copies and extra sources or entrypoints.
diff -u --label 'expected unbundled recipe inputs and runtime metadata' \
  --label "${recipe#"$root/"}" - <(
    sed -En 's/^[[:space:]]*((FROM|ADD|COPY|USER|CMD|ENTRYPOINT|STOPSIGNAL|VOLUME|ARG|ONBUILD)[[:space:]].*)$/\1/Ip' "$recipe"
  ) <<EOF
FROM scratch AS launcher-source
ADD https://github.com/factoriotools/factorio-docker.git#$launcher_commit /upstream/
FROM --platform=linux/amd64 $base
COPY --from=launcher-source --chmod=0555 /upstream/docker/files/*.sh /
COPY --from=launcher-source --chmod=0444 /upstream/LICENSE /usr/share/doc/factoriotools-factorio/copyright
COPY --chmod=0555 runtime-entrypoint.sh /arcadectl/runtime-entrypoint.sh
COPY --chmod=0555 launch-factorio.sh /arcadectl/launch-factorio.sh
COPY --chmod=0555 readiness-rcon.py /arcadectl/readiness
VOLUME /factorio
USER 845:845
STOPSIGNAL SIGTERM
ENTRYPOINT ["/arcadectl/runtime-entrypoint.sh"]
EOF

if grep -Eiv '^[[:space:]]*(#|ADD[[:space:]])' "$recipe" \
  | grep -Ei 'https?://|get-download|headless.*\.(tar|xz)|(^|[;&|])[[:space:]]*(curl|wget|tar)[[:space:]]'; then
  echo 'The unbundled recipe must acquire the headless archive only at startup' >&2
  exit 1
fi

require_line "LABEL factorio.version=\"$version\"" "$recipe"
require_line "ENV VERSION=$version \\" "$recipe"
require_line '    PUID=845 \' "$recipe"
require_line '    PGID=845 \' "$recipe"
require_line '    PORT=34197 \' "$recipe"
require_line '    RCON_PORT=27015 \' "$recipe"
require_line '    SAVES=/factorio/saves \' "$recipe"
require_line '    CONFIG=/factorio/config \' "$recipe"
require_line '    MODS=/factorio/mods \' "$recipe"
require_line '    SCENARIOS=/factorio/scenarios \' "$recipe"
require_line '    SCRIPTOUTPUT=/factorio/script-output \' "$recipe"
require_line '    DLC_SPACE_AGE=true' "$recipe"
require_line '        bash ca-certificates coreutils curl findutils jq libstdc++6 passwd python3 sed tar util-linux xz-utils \' "$recipe"
require_line '    && install -d -m 0755 -o 845 -g 845 /factorio \' "$recipe"
require_line '    && install -d -m 0755 -o 845 -g 845 /opt/factorio-runtime \' "$recipe"
require_line '    && ln -sT /opt/factorio-runtime/install/factorio /opt/factorio \' "$recipe"
require_line '    && test -s /etc/ssl/certs/ca-certificates.crt' "$recipe"
require_line "RUN echo \"$launcher_sha  /docker-entrypoint.sh\" | sha256sum -c - \\" "$recipe"
require_line "readonly url=$archive_url" "$bootstrap"
require_line "readonly sha256=$archive_sha" "$bootstrap"
require_line '  --connect-timeout 10 --max-time 90 --max-filesize "$max_archive_bytes" "$url" \' "$bootstrap"
require_line 'printf '\''%s  %s\n'\'' "$sha256" "$archive" | sha256sum --check --status \' "$bootstrap"
require_line "  || fail 'official headless archive SHA-256 verification failed'" "$bootstrap"
require_line 'readonly scratch=/opt/factorio-runtime' "$bootstrap"
require_line 'exec /arcadectl/launch-factorio.sh "$@"' "$bootstrap"
grep -Fq -- "$base" "$source/README.md"
grep -Fq -- "$archive_url" "$source/README.md"
grep -Fq -- "$archive_sha" "$source/README.md"

for script in "$bootstrap" "$launcher" "$readiness"; do
  test -x "$script"
done
for script in "$bootstrap" "$launcher"; do
  bash -n "$script"
done
python3 -c 'import sys, tokenize; compile(tokenize.open(sys.argv[1]).read(), sys.argv[1], "exec")' "$readiness"
echo 'Unbundled Factorio source contract passed.'
