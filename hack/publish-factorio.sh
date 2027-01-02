#!/usr/bin/env bash
# Copyright 2027 gobha-me
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

readonly repository=gobha-me/arcadectl
readonly reviewed_source=b8bfd28cea89c70979e3365bed3e102c41404c48
# The exact #457 exception in README.md is the sole image-tree change from reviewed_source.
readonly reviewed_tree=d83a03483b99b0d6eb00217992da9964caeef467
readonly source_dir=images/factorio
readonly recipe="$source_dir/Dockerfile.unbundled"
readonly dockerfile_frontend=docker.io/docker/dockerfile:1.8@sha256:e87caa74dcb7d46cd820352bfea12591f3dba3ddc4285e19c7dcd13359f7cefd
readonly checksum_url=https://factorio.com/download/sha256sums/
readonly destination=ghcr.io/gobha-me/arcadectl-factorio
readonly scanner=ghcr.io/aquasecurity/trivy:0.77.0@sha256:2549d88efbca87517ad102cbd43e741624b5ecd04cb86fa17798774f5a80844c

fail() { printf 'Factorio publication: %s\n' "$1" >&2; exit 1; }

verify_checkout() {
  [[ ${GITHUB_REPOSITORY:-} == "$repository" && ${GITHUB_EVENT_NAME:-} == workflow_dispatch &&
     ${GITHUB_REF:-} == refs/heads/main && ${GITHUB_REF_PROTECTED:-} == true &&
     ${RUNNER_ENVIRONMENT:-} == github-hosted && ${RUNNER_ARCH:-} == X64 ]] ||
    fail 'requires protected main in the canonical repository on a GitHub-hosted x64 runner'
  [[ ${APPROVED_SHA:-} =~ ^[0-9a-f]{40}$ && $GITHUB_SHA == "$APPROVED_SHA" &&
     ${WORKFLOW_SHA:-} == "$APPROVED_SHA" && $(git rev-parse HEAD) == "$APPROVED_SHA" &&
     ${CI_RUN_ID:-} =~ ^[1-9][0-9]{0,17}$ ]] ||
    fail 'requires the owner-approved workflow and checkout SHA and exact CI run ID'
}

verify_main() {
  local main_sha
  main_sha=$(gh api --hostname github.com "repos/$repository/branches/main" \
    --jq 'select(.name == "main" and .protected == true) | .commit.sha')
  [[ $main_sha == "$GITHUB_SHA" ]] || fail 'protected main moved or could not be verified'
}

image_pins() {
  local source_status
  source_status=$(git status --porcelain --untracked-files=all --ignored -- "$source_dir")
  [[ $(git rev-parse "HEAD:$source_dir") == "$reviewed_tree" && -z $source_status ]] ||
    fail 'image source differs from the pinned candidate tree'
  bash hack/verify-factorio-unbundled.sh
  version=$(sed -nE 's/^LABEL factorio\.version="([0-9]+\.[0-9]+\.[0-9]+)"$/\1/p' "$recipe")
  base=$(sed -nE 's/^FROM --platform=linux\/amd64 (.*@sha256:[0-9a-f]{64})$/\1/p' "$recipe")
  archive_sha=$(sed -nE 's/^readonly sha256=([0-9a-f]{64})$/\1/p' "$source_dir/runtime-entrypoint.sh")
  [[ $version =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ &&
     -n $base && $archive_sha =~ ^[0-9a-f]{64}$ ]] || fail 'invalid image pins'
}

verify_upstream_checksum() {
  local filename="factorio-headless_linux_$version.tar.xz"
  # Only fetch the public checksum list. Require one exact amd64 headless row.
  curl --disable --fail --silent --show-error --proto '=https' --connect-timeout 10 \
    --max-time 30 --max-filesize 4194304 "$checksum_url" |
    awk -v name="$filename" -v sha="$archive_sha" '
      $2 == name || $2 == "*" name { rows++; if (NF == 2 && $1 == sha) matches++ }
      END { exit !(rows == 1 && matches == 1) }
    ' || fail 'official Linux x86-64 headless checksum missing, ambiguous, unavailable, or mismatched'
}

scan_image() {
  docker run --rm --platform linux/amd64 --read-only --cap-drop ALL \
    --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev \
    --mount "type=bind,src=$work/image.tar,dst=/candidate.tar,readonly" \
    "$scanner" --cache-dir /tmp/trivy image --input /candidate.tar \
    --no-progress --offline-scan --ignorefile '' "$@"
}

verify_reports() {
  local image_id=$1
  jq -e --arg id "$image_id" '
    .bomFormat == "CycloneDX" and (.components | type == "array" and length > 0) and
    any(.metadata.component.properties[]; .name == "aquasecurity:trivy:ImageID" and .value == $id)' \
    "$evidence/sbom.cdx.json" > /dev/null
  jq -e --arg id "$image_id" '
    .Metadata.ImageID == $id and .Metadata.OS.Family == "debian" and
    any(.Results[]; .Class == "os-pkgs" and (.Packages | type == "array" and length > 0)) and
    all(.Results[]; (.Vulnerabilities | length) == 0)' "$evidence/scan.json" > /dev/null
}

prepare() {
  local local_image="localhost/arcadectl-factorio-review:$version"
  local base_layers inspect image_id config_member config_sha saved_sha
  verify_upstream_checksum
  mkdir -m 700 -- "$work" "$evidence"
  docker pull --platform linux/amd64 "$base"
  base_layers=$(docker image inspect --format '{{json .RootFS.Layers}}' "$base")

  docker buildx build --platform linux/amd64 --pull --no-cache --load \
    --build-arg "BUILDKIT_SYNTAX=$dockerfile_frontend" \
    --provenance=false --sbom=false \
    --label "org.opencontainers.image.source=https://github.com/$repository" \
    --label "org.opencontainers.image.revision=$GITHUB_SHA" \
    --label "org.opencontainers.image.base.digest=${base##*@}" \
    --file "$recipe" --tag "$local_image" "$source_dir"

  inspect=$(docker image inspect --format '{{json .}}' "$local_image")
  image_id=$(jq -er --argjson base "$base_layers" --arg version "$version" '
    select(.Os == "linux" and .Architecture == "amd64" and
      .Config.User == "845:845" and .Config.Labels["factorio.version"] == $version and
      (.Config.Env | index("VERSION=" + $version)) != null and
      .Config.Entrypoint == ["/arcadectl/runtime-entrypoint.sh"] and
      ($base | type == "array" and length > 0) and
      (.RootFS.Layers | length) > ($base | length) and
      .RootFS.Layers[:($base | length)] == $base) |
    .Id | select(test("^sha256:[0-9a-f]{64}$"))' <<< "$inspect")
  docker image save --output "$work/image.tar" "$local_image"
  python3 hack/verify-factorio-layers.py "$work/image.tar" --require-tag "$local_image"
  config_member=$(tar -xOf "$work/image.tar" manifest.json | jq -er --arg tag "$local_image" '
    select(length == 1 and .[0].RepoTags == [$tag]) | .[0].Config |
    select(test("^([0-9a-f]{64}\\.json|blobs/sha256/[0-9a-f]{64})$"))')
  config_sha=$(tar -xOf "$work/image.tar" -- "$config_member" | sha256sum)
  [[ sha256:${config_sha%% *} == "$image_id" ]] || fail 'saved image differs from the built image ID'
  saved_sha=$(sha256sum < "$work/image.tar")

  jq -n --arg source "https://github.com/$repository" --arg revision "$GITHUB_SHA" \
    --arg reviewed_source "$reviewed_source" --arg source_tree "$reviewed_tree" \
    --arg recipe "$recipe" --arg base "$base" --arg version "$version" \
    --arg checksum "$archive_sha" --arg checksum_url "$checksum_url" --arg ci_run "$CI_RUN_ID" \
    --arg image_id "$image_id" --arg archive_sha256 "${saved_sha%% *}" --arg scanner "$scanner" \
    --arg target "$destination:$version" \
    '{$source, $revision, $reviewed_source, $source_tree, $recipe, $base, $version,
      upstream_headless_sha256: $checksum, $checksum_url, $ci_run, $image_id,
      $archive_sha256, $scanner, $target}' > "$evidence/build.json"

  scan_image --format cyclonedx --list-all-pkgs > "$evidence/sbom.cdx.json"
  scan_image --scanners vuln --format json --severity HIGH,CRITICAL \
    --exit-code 1 --exit-on-eol 1 --list-all-pkgs > "$evidence/scan.json"
  verify_reports "$image_id"
}

publish() {
  local image_id saved_sha digest
  saved_sha=$(sha256sum < "$work/image.tar")
  image_id=$(jq -er --arg sha "${saved_sha%% *}" --arg revision "$GITHUB_SHA" \
    --arg target "$destination:$version" '
      select(.archive_sha256 == $sha and .revision == $revision and .target == $target) |
      .image_id | select(test("^sha256:[0-9a-f]{64}$"))' "$evidence/build.json")
  verify_reports "$image_id"
  [[ $(docker image inspect --format '{{.Id}}' "$image_id") == "$image_id" ]] ||
    fail 'the scanned image ID is unavailable'
  verify_main
  gh api --hostname github.com "repos/$repository/actions/runs/$CI_RUN_ID" |
    jq -e --arg sha "$GITHUB_SHA" --arg run "$CI_RUN_ID" '
      (.id | tostring) == $run and .head_sha == $sha and .head_branch == "main" and
      .path == ".github/workflows/ci.yml" and .run_attempt == 1 and
      .status == "completed" and .conclusion == "success"' > /dev/null

  export DOCKER_CONFIG
  DOCKER_CONFIG=$(mktemp -d "$RUNNER_TEMP/factorio-auth.XXXXXXXX")
  trap 'docker logout ghcr.io >/dev/null 2>&1 || true; rm -rf -- "$DOCKER_CONFIG"' EXIT
  # Preselect the ephemeral file store and prevent use of a host credential helper.
  printf '%s\n' '{"auths":{"ghcr.io":{}}}' > "$DOCKER_CONFIG/config.json"
  printf '%s' "$GH_TOKEN" | docker login ghcr.io --username "$GITHUB_ACTOR" --password-stdin
  docker image tag "$image_id" "$destination:$version"
  python3 hack/factorio-ghcr-manifest.py absent "$version"
  docker image push --platform linux/amd64 "$destination:$version"
  digest=$(python3 hack/factorio-ghcr-manifest.py verify "$version" "$image_id")
  {
    printf '### Factorio wrapper publication\n\n'
    printf -- '- Published `%s:%s` as `%s@%s`\n' "$destination" "$version" "$destination" "$digest"
    printf -- '- Integrated revision `%s`, reviewed image source `%s`, base `%s`\n' \
      "$GITHUB_SHA" "$reviewed_source" "$base"
    printf -- '- CI run `%s`, scanned image config `%s`, archive SHA-256 `%s`\n' \
      "$CI_RUN_ID" "$image_id" "${saved_sha%% *}"
  } >> "$GITHUB_STEP_SUMMARY"
}

verify_checkout
case ${1:-} in
  verify-main) verify_main ;;
  prepare|publish)
    readonly work="$RUNNER_TEMP/factorio-work"
    readonly evidence="$RUNNER_TEMP/factorio-evidence"
    image_pins
    "$1"
    ;;
  *) fail 'expected verify-main, prepare, or publish' ;;
esac
