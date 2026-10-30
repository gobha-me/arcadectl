# Seven Days to Die image acceptance record

Status: blocked before runtime image selection. Game version, Steam build/depot
manifest IDs, redistributable payload checksum, base runtime image digest and
final game image digest are **unknown**. Reviewed wrapper/configuration source
is recorded in the [requirements spike](../../docs/adapters/seven-days-to-die-requirements.md).
No game image was downloaded, built, started or published in this lane.

A Dockerfile with a guessed digest or a mutable Steam download would give a
misleading reproducibility claim, so this directory records the acceptance
requirements until verified immutable inputs exist. This is not a runnable
image and must not be included in a release manifest.

The intended candidate must:

- bake the complete reviewed Linux amd64 server payload and runtime libraries
  into an immutable image, with source/build/depot provenance and checksums;
- pin every base image by its verified digest; record the final repository and
  digest and the actual game version from payload/build provenance;
- disable runtime installers, SteamCMD downloads, automatic updates and task
  schedulers; never execute arbitrary administrator-provided startup arguments;
- run as UID/GID/FSGroup 1000 without root initialization, extra capabilities,
  privilege escalation or a service-account token;
- read only `/srv/sevendays/config/serverconfig.xml` for desired non-secret
  settings; keep every save/generated world/admin state file below the declared
  retained `/srv/sevendays` root and keep game executables outside it;
- leave web/telnet administration disabled for this restricted fixture; do not
  derive safety merely from absent Service ports;
- translate the platform termination signal into a verified committed save and
  process exit within the existing termination window, using only reviewed
  image-local code if needed; this behavior is currently unknown;
- prove player TCP readiness correlates with the initialized playable world;
  unknown signal/readiness semantics are promotion blockers, not implicit hooks;
- include applicable redistribution approvals, license notices and provenance
  before publication. No Steam credentials or game binaries are committed here.

An owner-approved isolated hosted PR-CI proof must inspect the resulting image,
its listeners, writable paths and real save/recovery behavior at the exact
candidate SHA/digest. Existing synthetic/Factorio CI is not that proof. If a
measured image requirement exceeds contract 1.0, return to the generic capability
review before extending the adapter. No real cluster or local Kind proof is
part of this record.
