# Exact-source release evidence

Tracking: [#41](https://github.com/gobha-me/arcadectl/issues/41).

Arcadectl has no supported v1 release until the complete release decision is
approved. A green check, successful focused test, unmerged repair, or this
evidence collector alone cannot authorize a tag, publication, or deployment.

## Full CI evidence collector

`hack/ci-evidence` reads the requested source commit from local Git and reads
GitHub Actions through the existing `gh` login. It makes no forge writes: it
does not set statuses, rerun jobs, merge, tag, sign, publish, or contact a cluster.

The collector loads `.github/workflows/ci.yml` from the **requested Git object**,
not the current working-tree file. It derives every expected job display name
from that workflow's finite matrices and exclusions. It binds the run and every
job to the requested repository, run ID, exact SHA, and valid attempt. It fetches
all pages of latest job results and rereads run metadata to reject a changing
run/attempt snapshot. The report records the workflow blob identity, run and
per-job attempts, results, and public evidence URLs.

For candidate evidence, after the requested source object is locally available:

```sh
candidate_sha=$(git rev-parse HEAD)
go run ./hack/ci-evidence --sha "$candidate_sha" \
  --run-id "$CANDIDATE_RUN_ID" > candidate-ci.json
```

`CANDIDATE_RUN_ID` must identify the complete CI workflow for that exact source.
It is not a job ID or a diagnostic/performance-only run. The source commit must
be fetched before collection; the collector never fetches or changes Git refs.

For the exact integrated main commit, after the normal approved merge process:

```sh
git fetch origin main
main_sha=$(git rev-parse origin/main)
go run ./hack/ci-evidence --sha "$main_sha" --run-id "$MAIN_RUN_ID" \
  --main --first-attempt > main-ci.json
```

`--main` requires a main push, scheduled run, or manual main run. The stricter
`--first-attempt` option refuses a rerun as first-attempt evidence. Without that
option, reused successful jobs from earlier attempts of the same run/SHA remain
visible with their original attempt numbers; they are not relabeled as fresh.
Archive earlier failures separately rather than erasing their history.

| JSON verdict | Binary exit | Meaning |
| --- | ---: | --- |
| `pass` | 0 | Every expected CI job is present exactly once and successful; identity and policy checks passed. |
| `fail` | 1 | A failed, cancelled, skipped, missing, duplicate, unexpected, inconsistent or incorrectly bound proof prevents a complete pass. |
| `unavailable` | 2 | Arguments, Git history, supported workflow shape, API retrieval or a stable snapshot could not establish evidence. Never interpret this as a pass. |
| `pending` | 3 | No completed failure was observed, but the run or its complete job set is unfinished. |

`go run` itself exits nonzero for nonzero program exits and may print the
program's exit status. Build the binary if automation needs the exact numeric
exit values above. Always retain and inspect the versioned JSON verdict.

The collector requests 64 jobs per page and verifies the declared total across
at most 32 pages (2,048 jobs). This limits individual API response sizes while
preserving complete enumeration and the two-minute collection deadline. An API
retrieval error remains `unavailable`, including for an otherwise successful run.

The collector is deliberately strict. Dynamic matrices, matrix `include`,
unresolved name expressions, implicit matrix display names, ambiguous duplicate
names, excessive expansion, and incomplete pagination are unsupported evidence,
not a reason to accept a partial proof. Update its independent regression tests
when the workflow requires a new supported form.

An intentionally cheap/docs-only CI run with native jobs skipped cannot satisfy
the full-proof collector. If the CI policy uses cheap main pushes, require a
successful full scheduled/manual run on that same main SHA. A first-attempt
result for a different commit, branch, workflow file or workflow name is not a
substitute.

This collector evaluates the complete job set of **the CI workflow only**.
Security, mutation, signing, compatibility and other independent workflows or
approvals must be checked separately on the exact SHA. Provider JSON is read
over GitHub's API and is not a signed offline attestation; the JSON report alone
must not become an artifact trust root.

## Factorio wrapper publication

[#457](https://github.com/gobha-me/arcadectl/issues/457) authorizes a narrow
custom image for RCON log privacy and fixed in-image private readiness. The
approved package destination is `ghcr.io/gobha-me/arcadectl-factorio`. The
[unbundled image source](../images/factorio/README.md#457-unbundled-candidate)
uses a digest-pinned Debian amd64 base, its documented runtime prerequisites,
the pinned FactorioTools shell launcher and license, and Arcadectl's three shell
helpers. Wube serves the game over HTTPS at Pod startup. The server archive and
game files stay out of the build, registry, CI artifacts, caches, and logs. The
Pod needs outbound HTTPS to Wube and its download redirects. Its verified
runtime sits in bounded scratch apart from the persistent world and backups.

**Known v1 limit.** Every server start downloads Factorio again. A restart
fails while the download host is unreachable, even when the world volume is
intact.

The [publishing workflow](../.github/workflows/publish-factorio.yml) remains a
draft based on the main commit that merged [#468](https://github.com/gobha-me/arcadectl/pull/468).
It records the source baseline
`b8bfd28cea89c70979e3365bed3e102c41404c48`, containing the reviewed #468 runtime
and #473 restart guidance. The integrated `images/factorio` tree
`d83a03483b99b0d6eb00217992da9964caeef467` differs from that baseline only in the
README's publication exception. Publish requires this exact tree and a clean
image directory. Any image-source change requires fresh review and an explicit
pin update. The [Aegis publication conditions](https://github.com/gobha-me/arcadectl/issues/457#issuecomment-8187155340),
[Aegis design conditions](https://github.com/gobha-me/arcadectl/issues/457#issuecomment-8187219706),
and [owner schedule](https://github.com/gobha-me/arcadectl/issues/457#issuecomment-8287523203)
govern this draft. Direct anonymous readback of those comments was unavailable
during drafting. Reconcile the draft against all three before approving it.

Before authorizing a dispatch, complete Aegis, Argus and Atlas review, the
scheduled [native disposable lifecycle proof](TESTING.md#unbundled-factorio-candidate)
with local image digests, and any independent mandatory release checks on the
integrated SHA. The local lifecycle includes restricted Pod Security, native
Wube startup, log and Event privacy, and world retention. Prove upgrade using
an approved copy of a 2.0 save and retain the untouched original. Verify the
package is absent or private and that this workflow will be its sole writer
during publication. Record the owner go/no-go decision and links to the review,
lifecycle and CI evidence.

Use a locally built #468 image for the January 4 disposable checks. Keep the
publishing draft and its review on the separate track in the owner schedule.

For a future approved release, the owner supplies the exact protected main SHA
and its reviewed CI run ID through `FACTORIO_PUBLISH_SHA` and
`FACTORIO_PUBLISH_CI_RUN_ID`. These are repository configuration variables and
both are required. The manual workflow takes no inputs. It verifies the
workflow and checkout SHA against the approved SHA and current protected main.
The existing evidence collector requires every job and matrix cell in the
mandatory `ci.yml` workflow to have passed on that exact main SHA on the first
attempt. The existing merge and release gates still apply, including approval
of any required evidence outside that CI workflow.

The publishing job checks the exact Linux x86-64 headless checksum entry
against [Wube's official list](https://factorio.com/download/sha256sums/). It
builds once with a digest-pinned Dockerfile frontend selected through
`BUILDKIT_SYNTAX`. It checks the base layer prefix and every saved layer, then uses the
same Docker save archive for a CycloneDX SBOM and its high/critical vulnerability
gate. A missing report, scanner failure, expired OS, or high or critical finding
blocks publication. The run retains the exact CI verdict, image identity, SBOM
and vulnerability report for review. Only the future publishing job requests
`packages: write`. Its ephemeral registry login comes after verification.

The publication workflow and protected main ref share one non-cancelling
concurrency group for manual dispatches. Just before
push, the job verifies main and the CI result again and requires an explicit
missing-tag response from the authenticated registry. GHCR's documented
manifest API does not provide an atomic create-only tag operation. The owner
must ensure there are no other package writers for the duration of the run.
Existing or ambiguous tags stop the workflow. If a push succeeds and readback
fails, investigate the existing tag and record its digest before deciding how
to proceed. Never delete or replace the tag as part of a retry.

The only release tag is the pinned server version in the existing `X.Y.Z`
format (`2.1.28` for this source). A same-version rebuild waits for a separate
owner and security decision. The adapter's tag and digest acceptance continues
to apply. The job summary records the reviewed source, integrated revision,
base, CI run, scanned image identity and verified `ghcr.io` manifest digest.
Retain that summary with the review artifacts in the release evidence record.

Package visibility is a separate manual owner action after security review of
the pushed digest, the SBOM, vulnerability results, license and provenance
evidence. After the owner makes the package public, run the separate anonymous
API/one-click proof in a disposable cluster that pulls the image from GHCR.
Confirm that anonymous version resolution matches the pushed digest and the
one-click create reaches Ready and displays the player endpoint. Keep that
evidence with the release record. See [the disposable proof](TESTING.md#unbundled-factorio-candidate).
Publication of the wrapper does not close #39 or #41.

Validate the source offline with `python3 hack/test-publish-factorio.py`,
`python3 hack/test-verify-factorio-layers.py` and
`bash hack/verify-factorio-unbundled.sh`. The publication test uses inert image
archives and stubs for Docker, GitHub, GHCR and the Wube checksum response.

## Remaining release decision

| Gate | Required evidence / tracking |
| --- | --- |
| Operator and recovery journey | Clean disposable-cluster CLI journey, backup/isolated restore, deliberate-destroy refusals, install/upgrade/rollback/uninstall and retained-world recovery; #27, #28, #29. |
| Reliability | Repeatable restart/fault/upgrade soak thresholds, convergence or stable actionable refusal, retained identity and singleton safety; #36. |
| Security | No unresolved critical/high security or data-loss findings, all redaction paths and authority boundaries reviewed on the integrated candidate; #37. |
| Observability | Compatible finite metrics/events/logs, dependency-aware health and operator guidance; #38. |
| Artifact identity | Images, CLI, manifests, SBOMs, signatures, provenance and compatibility/certification metadata resolve to the exact source SHA; #39. |
| Documentation | Supported versions/limitations and tested operator/recovery/upgrade commands, generated examples and internal links; #40. |
| Exact CI | Complete candidate proof, every other required workflow, and complete exact-main evidence before a tag or publication; #41. |

The release maintainer records a go/no-go decision with those artifacts and
review approvals. Missing or red evidence means no release. Future adapters,
hosted accounts, UI, billing and tenant-isolation claims are outside this first
Factorio release decision.
