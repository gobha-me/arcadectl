#!/bin/bash
# Copyright 2027 gobha-me
# SPDX-License-Identifier: Apache-2.0

set +x
set -euo pipefail

readonly factorio=/opt/factorio/bin/x64/factorio
readonly examples=/opt/factorio/data
readonly rcon_file=/opt/factorio-runtime/install/rcon-password
readonly rcon_port="${RCON_PORT:-27015}"

fail() {
  printf 'Factorio launcher: %s\n' "$1" >&2
  exit 1
}

# The certified container has no command arguments. Keep control of the bind
# and password options and report unexpected arguments without echoing them.
(( $# == 0 )) || fail 'unexpected container arguments'
[[ "$rcon_port" =~ ^[0-9]{1,5}$ ]] && (( 10#$rcon_port >= 1 && 10#$rcon_port <= 65535 )) \
  || fail 'invalid RCON port'

mkdir -p -- "$SAVES" "$CONFIG" "$MODS" "$SCENARIOS" "$SCRIPTOUTPUT"
for settings in server-settings map-gen-settings map-settings; do
  if [[ ! -f "$CONFIG/$settings.json" ]]; then
    cp -- "$examples/$settings.example.json" "$CONFIG/$settings.json"
  fi
done

# Retain the upstream DLC setup and first-world creation behavior.
shopt -s nullglob
incomplete_saves=("$SAVES"/*.tmp.zip)
if (( ${#incomplete_saves[@]} )); then
  rm -f -- "${incomplete_saves[@]}"
fi
/docker-dlc.sh

generate_new_save=${GENERATE_NEW_SAVE:-false}
save_name=${SAVE_NAME:-}
saves=$(find -L "$SAVES" -iname '*.zip' -mindepth 1 -printf x -quit)
if [[ "$generate_new_save" != true && -z "$saves" ]]; then
  generate_new_save=true
  save_name=_autosave1
fi

if [[ "$generate_new_save" == true ]]; then
  [[ -n "$save_name" ]] || fail 'GENERATE_NEW_SAVE requires SAVE_NAME'
  if [[ ! -f "$SAVES/$save_name.zip" ]]; then
    create=(--create "$SAVES/$save_name.zip"
      --map-gen-settings "$CONFIG/map-gen-settings.json"
      --map-settings "$CONFIG/map-settings.json"
      --mod-directory "$MODS")
    if [[ -n "${PRESET:-}" ]]; then
      create+=(--preset "$PRESET")
    fi
    "$factorio" "${create[@]}" &
    creator=$!
    trap 'kill -TERM "$creator" 2>/dev/null || true; wait "$creator" || true; exit 143' TERM
    wait "$creator"
    trap - TERM
  fi
fi

flags=(--port "$PORT"
  --server-settings "$CONFIG/server-settings.json"
  --server-banlist "$CONFIG/server-banlist.json"
  --server-whitelist "$CONFIG/server-whitelist.json"
  --use-server-whitelist
  --server-adminlist "$CONFIG/server-adminlist.json"
  --server-id /factorio/config/server-id.json
  --mod-directory "$MODS"
  --rcon-bind "127.0.0.1:$((10#$rcon_port))")
if [[ -n "${BIND:-}" ]]; then
  flags+=(--bind "$BIND")
fi
if [[ -n "${CONSOLE_LOG_LOCATION:-}" ]]; then
  flags+=(--console-log "$CONSOLE_LOG_LOCATION")
fi
if [[ "${LOAD_LATEST_SAVE:-true}" == true ]]; then
  flags+=(--start-server-load-latest)
else
  flags+=(--start-server "$save_name")
fi

# The bootstrap recreates the owner-only install directory on every start.
# Keep the password out of the environment and the retained world.
ulimit -c 0
unset rcon_password
rcon_password=$(od -An -v -N32 -tx1 /dev/urandom | tr -d ' \n')
[[ "$rcon_password" =~ ^[0-9a-f]{64}$ ]] || fail 'cannot generate RCON password'
(umask 077 && printf '%s\n' "$rcon_password" > "$rcon_file")

# Factorio replaces PID 1 and handles SIGTERM itself.
exec "$factorio" "${flags[@]}" --rcon-password "$rcon_password"
