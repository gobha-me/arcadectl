# Certified Factorio runtime

Arcadectl uses a thin image derived from the pinned `factoriotools/factorio`
image. It adds an entrypoint wrapper that keeps the upstream Bash trace stream
out of container logs and a silent `/arcadectl/readiness` helper that checks
the loopback RCON listener without putting its administrator port or diagnostic
output in the Pod spec or kubelet Events. The wrapper is required because the
upstream entrypoint expands its generated RCON password while tracing commands.

The pinned base manifest contains the upstream entrypoint from commit
`0099d8864f6fc7a4ffbf72439990eb8df6751a67`, with SHA-256
`d6ee01961cedb2542fd875d8b2ad5a0f4b3d22eb7a591851c297fed1802b1233`.
The Docker build verifies that hash before adding the wrapper and fixed helper.

The adapter accepts only digests from
`ghcr.io/gobha-me/arcadectl-factorio`. Updating the certified runtime requires
an explicit pin change, a new immutable image digest, and isolated lifecycle
evidence.

The public image is not published by this slice. Publication remains gated on
the release supply-chain work, including provenance, SBOM, vulnerability and
license review. Local isolated-cluster validation may build this Dockerfile
without pushing it publicly. `make test-kind-factorio` builds two local
label-only variants, resolves both through a task-owned registry, and proves
the real server lifecycle by immutable digest in a disposable kind cluster.

## #457 unbundled candidate

[`Dockerfile.unbundled`](Dockerfile.unbundled) uses the `images/factorio` build
context. The Linux amd64 base is
`debian:trixie-20261218-slim@sha256:110eb7328fd5fe79e6ffe98b9049db1d444f645f6978f5b3575aefdf998d4dea`.
The recipe selects the platform manifest listed in [Docker Official Images
metadata](https://github.com/docker-library/repo-info/blob/master/repos/debian/remote/trixie-20261218-slim.md).
It includes the Debian runtime tools and CA bundle, the launcher shell files
and license from the pinned FactorioTools source commit above, and Arcadectl's
bootstrap, secure wrapper and readiness helper. The launcher SHA-256 check
applies to both recipes.

At startup the candidate fetches Wube's fixed Factorio 2.1.28 Linux x86-64
headless archive from `https://factorio.com/get-download/2.1.28/headless/linux64`.
The startup script verifies SHA-256
`5f207455970c4cfb9eee40c258c08122c7544a2b1f2bcf9d02bb94d901c33cbb`
before extraction. The archive is a startup input. The image owns the
`/opt/factorio` symlink, which points into the adapter's disk-backed scratch
at `/opt/factorio-runtime/install/factorio`. UID/GID 845 stages the runtime and
passes control to the secure launcher through `exec`. The world and server
settings live under `/factorio`. The Pod checks `/arcadectl/readiness` and
allows 120 seconds for SIGTERM shutdown.

### Save versions

The approved startup pin targets 2.1.28. Save compatibility depends on the
Factorio version that wrote the save. Treat cross-version loads and downgrades
as unverified for this candidate. Retain a pre-upgrade backup made under the
previous version before opening a retained world with 2.1.28. The D1 handoff
references the [#457 design note](https://github.com/gobha-me/arcadectl/issues/457#issuecomment-8187219706).
The source-only evidence contains the approved artifact pin. The exact
owner-approved save-version ranges still need verification against the note.

Run `bash hack/verify-factorio-unbundled.sh` from the repository root for the
local source contract. Candidate image and retained-save validation are
separate release gates.
