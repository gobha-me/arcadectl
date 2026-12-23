#!/usr/bin/env bash
# Copyright 2026 gobha-me
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

if [[ $# != 3 ]]; then
  echo 'Usage: test-installengine-selection.sh LANE TIMEOUT RUN_PATTERN' >&2
  exit 2
fi
if [[ $3 == */* ]]; then
  echo 'Required installer selectors must run whole test trees' >&2
  exit 2
fi
lane=$1
case "$lane" in
  auth)
    parent=TestWarmNativeBaselineSeedReceiptDisallowsBareOriginal
    expected=(
      TestKindTargetAuthenticatedNativeKubelet
      TestKindAdmissionFixturesWarmControllers
      TestWarmNativeLeaderClockDomainsRemainBounded
      TestInstallerBinaryCPURecordClosedCustody
      TestInstallerBinaryCPURefusalRecordVersionAndClosedDomain
      TestInstallerBinaryCPUSetupFailureRunsUnchangedCommandOnce
      "$parent"
      "$parent"/guard-diagnostic-{resourceVersion,spec,status,PRIVATE-CANARY,missing,extra,fixture,leader}
    )
    ;;
  warm-v2)
    parent=TestKindAdmissionFixturesRecipeV2WarmControllers
    expected=("$parent" "$parent/kubernetes-1.35.8" "$parent/kubernetes-1.37.0")
    ;;
  *)
    echo 'Unknown required installer test lane' >&2
    exit 2
    ;;
esac

if ! command -v jq >/dev/null; then
  echo 'jq is required to verify installer test events' >&2
  exit 1
fi
events=$(mktemp)
trap 'rm -f -- "$events"' EXIT
# Override any inherited skip pattern with one that matches no test name.
if ! go test -json -tags=kindinstall -p 1 -timeout="$2" -run "$3" -skip '^$' -count=1 ./internal/installengine | tee "$events"; then
  echo "Go test or event capture failed for $lane" >&2
  exit 1
fi

# Read structured events from this invocation. Check all skips and failures,
# including deeper descendants. Require exact roots and the direct children of
# the receipt or V2 parent, using expectations independent of the run pattern.
if ! jq -ne --arg package github.com/gobha-me/arcadectl/internal/installengine --arg parent "$parent" '
  reduce inputs as $event (
    {started: false, finished: false, tests: {}};
    if $event.Action == "build-fail" then error("Go build failed")
    elif $event.Package != $package then .
    elif .finished then error("event after package pass")
    elif $event.Action == "start" and $event.Test == null and (.started | not) then .started = true
    elif (.started | not) or $event.Action == "start" then error("invalid package start")
    elif $event.Action == "fail" or $event.Action == "skip" then error("failed or skipped test or package")
    elif $event.Action == "pass" and $event.Test == null then .finished = true
    elif $event.Action == "run" or $event.Action == "pass" then
      $event.Test as $name
      | ($name | split("/")) as $path
      | if ($path | length) > 2 or (($path | length) == 2 and $path[0] != $parent) then .
        elif ($path | length) == 2 and .tests[$parent] != "run" then
          error("direct child outside its parent run")
        elif $event.Action == "run" and .tests[$name] == null then .tests[$name] = "run"
        elif $event.Action == "pass" and .tests[$name] == "run" then .tests[$name] = "pass"
        else error("duplicate or misordered test event")
        end
    else .
    end
  )
  | .finished and (.tests == ($ARGS.positional | map({key: ., value: "pass"}) | from_entries))
' --args "${expected[@]}" < "$events" >/dev/null; then
  echo "Required test selection was incomplete or unsuccessful for $lane" >&2
  exit 1
fi
