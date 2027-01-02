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
bootstrap, launcher and authenticated readiness helper. Both recipes verify the
upstream launcher SHA-256. The unbundled candidate uses the pinned DLC helper
and launches Factorio directly.

At startup the candidate fetches Wube's fixed Factorio 2.1.28 Linux x86-64
headless archive from `https://factorio.com/get-download/2.1.28/headless/linux64`.
The startup script verifies SHA-256
`5f207455970c4cfb9eee40c258c08122c7544a2b1f2bcf9d02bb94d901c33cbb`
before extraction. The image contains no Factorio game files. The image owns the
`/opt/factorio` symlink, which points into the adapter's 512 MiB disk-backed
scratch `emptyDir` at `/opt/factorio-runtime/install/factorio`. UID/GID 845 stages
the runtime and generates a fresh RCON password under the owner-only install
directory. The password file has mode 0600 and the install directory is replaced
at each start. The Pod checks `/arcadectl/readiness`, which authenticates on
IPv4 loopback at `RCON_PORT` (27015 by default). The certified entrypoint controls
the RCON bind and password and rejects extra container arguments. It uses
the rendered server settings under `/factorio` and replaces itself with Factorio,
which receives SIGTERM directly and has 120 seconds to save and exit. The Pod needs
outbound HTTPS to Wube's download endpoint and the HTTPS hosts it redirects to.

### Known v1 restart limit

Every server start downloads Factorio again. A restart fails while Wube's
download service or one of its HTTPS redirect destinations is unreachable,
even if the saved world is intact.

### Save versions

Moving a Factorio 2.0 save to 2.1.28 is a one-way upgrade. Factorio 2.0 cannot
open saves written by 2.1. Keep an untouched 2.0 backup and validate a copy
with 2.1.28 before upgrading a retained world. Restore the untouched 2.0 backup
if you need to return to 2.0.

Run `bash hack/verify-factorio-unbundled.sh` from the repository root for the
source contract. Run `python3 hack/verify-factorio-layers.py IMAGE.tar` on a
saved image to check every layer for Factorio archives and runtime files.
The [D1 disposable proof](../../docs/TESTING.md#unbundled-factorio-candidate)
runs the layer check and exercises startup using immutable locally built digests.
The [release-gate exception](../../docs/RELEASE_GATE.md#factorio-wrapper-publication)
covers only this unbundled wrapper. Arcadectl's supported release still requires
its separate release gates. The `2.1.28` tag requires separate approval for
manual publication.
Once the GHCR package is public, verify anonymous API tag resolution and a
one-click UI create in a disposable cluster pulling from GHCR. The server must
reach Ready and show the player endpoint.
