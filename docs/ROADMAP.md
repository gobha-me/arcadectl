# Factorio-first v2 roadmap

Status: proposed roadmap for review, 2026-10-30. Tracks
[epic #45](https://github.com/gobha-me/arcadectl/issues/45); does not close it.
The issue states below are a discovery snapshot, not a completion or release claim.

## Product decisions

1. Arcadectl is a Kubernetes-native game-server platform. Factorio is its first
   certified adapter and supported journey. The initial product has one
   administrator, one cluster, and one Factorio journey.
2. Deliver the Factorio-first v1.0 release before starting second-game or hosted
   implementation. Design discovery may happen earlier; it does not authorize
   implementation, public hosting, pricing, or release publication.
3. Preserve GaaS through constrained, versioned adapter data and certification.
   Missing capabilities must become separately reviewed generic contracts before
   a second adapter uses them. No game-specific controller branches or arbitrary
   commands, objects, host paths, privileges, or inline secrets.
4. Preserve SaaS through the API authentication/authorization seams and durable
   operation boundary. Organizations and commercial policy belong outside game
   definitions and the core lifecycle. A browser is another API client.
5. Native data identity, exact UID binding, fail-closed ownership checks, digest
   selection, and separate backup-gated destruction remain mandatory across all
   delivery profiles. Stop, restart, update, redeploy, uninstall, and ordinary
   server removal retain worlds. Backup plus isolated restore precede destruction.

The [architecture](ARCHITECTURE.md), [admin API](ADMIN_API.md),
[lifecycle](LIFECYCLE.md), [backup/restore](BACKUP_RESTORE.md),
[destroy](DESTROY.md), and [security policy](../SECURITY.md) define today's
supported boundary. This roadmap does not expand those support claims.

## Milestones and dependency graph

M0 foundation is complete. M1 deployable alpha and M2 recoverable worlds have
implementation evidence, but their successor gates still require exact-candidate
proof. M3 completes the single-admin journey; M4 makes the v1.0 release decision;
M5 proves the multi-game contract. SaaS/UI remains a discovery lane.

Arrows below mean prerequisites, not dates. Solid edges reproduce explicit issue
prerequisites within #27–#45 (and referenced earlier blockers). Dashed edges are
additional roadmap sequencing/review decisions. In particular #30 names #29 as
its issue dependency; release-before-M5 is an additional product gate.

```mermaid
flowchart TD
  Foundation["M0 → M1 → M2: #1–#23; #35 compatibility"] --> API["#24 API → #25 operations → #26 CLI"]
  API --> I27["#27 packaging"]
  I24["#24 authenticated API"] --> I28["#28 preflight / diagnostics"]
  I25["#25 operations"] --> I28
  I26["#26 CLI"] --> I29["#29 complete CLI journey"]
  I27 --> I29
  I28 --> I29
  I29 --> I36["#36 reliability / soak"]
  I23["#23 recovery proof"] --> I36
  I36 --> I41["#41 exact-SHA v1.0 gate"]
  I37["#37 security review"] --> I41
  I38["#38 observability"] --> I41
  I39["#39 supply chain"] --> I41
  I40["#40 documentation"] --> I41
  I28 -.-> I38
  I29 --> I30["#30 versioned adapter contract"]
  I41 -. "release before M5 implementation" .-> I30
  I30 --> I31["#31 certification kit"]
  I30 --> I32["#32 typed second-game capability spike"]
  I31 --> I32
  I32 --> I33["#33 Seven Days to Die adapter"]
  I31 --> I33
  I33 --> I34["#34 shared two-game proof"]
  I31 --> I34
  I41 --> I42["#42 tenant / ownership design"]
  I30 -. "compatibility and auth seam evidence" .-> I42
  I42 --> I43["#43 hosted service contracts"]
  I29 --> I44["#44 API-client UI design"]
  I42 -. "required for hosted UI" .-> I44
  I45["#45 roadmap / review record"] -. "tracks gates, closes no epics" .-> I41
```

The grouped foundation node gives context, not a substitute dependency inventory
for #1–#26. Issue dependency sections remain authoritative. No dependency on #43
is imposed on a self-hosted UI; commercial screens require its approved contracts.

## Consolidated issue inventory

All linked issues were open at discovery except #35. An existing implementation
or PR is not evidence that an epic's full acceptance gate has passed.

| Issue | Delivery / prerequisite | Required evidence or decision |
| --- | --- | --- |
| [#27](https://github.com/gobha-me/arcadectl/issues/27) | M3 packaging; API/CLI foundation | Clean install, supported upgrade/rollback, storage-version checks, retaining uninstall, signed reproducible package |
| [#28](https://github.com/gobha-me/arcadectl/issues/28) | M3; #24, #25 | Mandatory preflight has zero partial mutation; deterministic redacted diagnostics and stable failure guidance |
| [#29](https://github.com/gobha-me/arcadectl/issues/29) | M3; #26, #27, #28 | Complete CLI-only journey, rotation/refusal paths, reinstall/reattach and exact candidate CI |
| [#30](https://github.com/gobha-me/arcadectl/issues/30) | M5; #29 plus M4 release gate | Reviewed public extension boundary, version negotiation, rejection before mutation, backward compatibility |
| [#31](https://github.com/gobha-me/arcadectl/issues/31) | M5; #30 | Shared conformance, unsafe-fixture rejection, reproducible versioned certification reports |
| [#32](https://github.com/gobha-me/arcadectl/issues/32) | M5; #30, #31 | Seven Days to Die requirements classified as existing/data/new typed capability/unsupported; reviewed threat model |
| [#33](https://github.com/gobha-me/arcadectl/issues/33) | M5; #32, #31 | Experimental adapter passes shared and game-specific safety/recovery tests before certification |
| [#34](https://github.com/gobha-me/arcadectl/issues/34) | M5; #33, #31 | Two real games use the same contract; no game-specific core changes, cross-adoption, or credential leaks |
| [#35](https://github.com/gobha-me/arcadectl/issues/35) | M1 compatibility; closed | Coordinated toolchain/Kubernetes line; retain matrix and generated-artifact evidence; future bumps require review |
| [#36](https://github.com/gobha-me/arcadectl/issues/36) | M4; #29, #23 | Documented soak durations/thresholds, restart/drain/fault recovery, singleton runtime, immutable world identity |
| [#37](https://github.com/gobha-me/arcadectl/issues/37) | M4 security | Reviewed threat model; critical/high findings block release; no multi-tenant readiness claim |
| [#38](https://github.com/gobha-me/arcadectl/issues/38) | M4 observability | Stable reason schemas, low-cardinality metrics, truthful health, redaction and #28 integration |
| [#39](https://github.com/gobha-me/arcadectl/issues/39) | M4 supply chain | Reproducible exact-SHA artifacts, signatures/provenance/SBOMs, vulnerability policy, protected publication |
| [#40](https://github.com/gobha-me/arcadectl/issues/40) | M4 documentation | Candidate-tested operator/recovery runbooks, destructive scope, links, accurate support limitations |
| [#41](https://github.com/gobha-me/arcadectl/issues/41) | M4; #36–#40 | One go/no-go decision: supported journey, no critical/high data/security blockers, coherent artifacts, PR and exact-main CI |
| [#42](https://github.com/gobha-me/arcadectl/issues/42) | Future; v1.0 and compatible adapter/API seams | Tenant/ownership/auth decisions, optional migration, abuse suite; approved isolation and cost gates before implementation |
| [#43](https://github.com/gobha-me/arcadectl/issues/43) | Future; #42 | Network/quota/metering/billing contracts, compensation and build/buy review; no automatic destruction on suspension |
| [#44](https://github.com/gobha-me/arcadectl/issues/44) | Future; #29; approved #42 for hosted UI | API-only accessible flows, exact action mapping, versioned typed forms, round-trip/coverage evidence; no UI-local auth |
| [#45](https://github.com/gobha-me/arcadectl/issues/45) | Cross-cutting roadmap | This inventory, dependency graph, gates, and explicit deferrals stay consistent with reviewed issue decisions |

## Design outputs and review gates

The planned design artifacts are `docs/design/tenancy.md` (#42),
`docs/design/hosted-contracts.md` (#43), and `docs/design/ui-client.md` (#44).
Their proposal status must remain visible until reviewed. A cross-cutting hosted
STRIDE review can follow those decisions. Discovery documents record decisions,
alternatives, residual risks, open questions with decision owners, and measurable
acceptance criteria. Writing a document does not itself satisfy "reviewed."

| Gate | Accountable review role | Evidence required to approve |
| --- | --- | --- |
| Factorio release | Release maintainer, security and operations reviewers | #41 evidence on exact candidate and subsequently exact merge SHA before any publication |
| Second game | Adapter and platform maintainers, security reviewer | #30–#34 certification and capability decisions; no core special-case escape hatch |
| Hosted isolation | Security and platform reviewers | #42/#43 abuse cases, cluster trust limits, revocation/disconnection, data/backup ownership, deployment isolation proof |
| Hosted economics and operations | Product and operations reviewers | Bounded resource/provider costs, metering reconciliation, incident/support model, build/buy and regional/legal decisions |
| UI contract | API/adapter maintainers and accessibility reviewer | #44 route parity, catalog gaps resolved via API, keyboard/mobile/destruction and form round-trip evidence |

No individuals or approval dates are assigned here. Maintainers must record
actual reviewers, dispositions, evidence SHA and unresolved blocking findings in
the relevant issue/PR before implementation starts. Release and hosted gates are
independent: passing v1 does not approve a hosted service.

## Roadmap threat model

Assets are retained worlds, backups, credentials, operation authority, release
artifacts and honest support claims. Boundaries are browser/CLI → API → operation
receipts → controllers → cluster resources, plus curated adapters and release CI.

| Abuse / failure | Decision and acceptance evidence |
| --- | --- |
| Hosted or UI prototype bypasses the API to meet a deadline | No direct cluster mutation; route/permission review blocks implementation lacking a supported operation |
| Adapter escapes into commands, secrets, or privileged pods | Typed contract and unsafe-fixture certification failures are mandatory before another adapter is accepted |
| Removal, billing failure, or failed upgrade deletes a world | Retention invariant and isolated recovery proof gate each delivery profile; destroy remains a separate exact operation |
| Old successful CI or a mutable tag is presented as release evidence | Exact-candidate and exact-main SHAs, immutable artifact digests, protected publication gate |
| Namespace isolation is mistaken for a safe hostile-tenant sandbox | #42 isolation review and #43 cost review must approve a deployment profile before SaaS implementation |

These are design risks and future verification obligations, not new executable
security coverage. Single-admin boundaries and risks remain governed by #37.

## Open questions

- Release maintainer: what dated support matrix and soak thresholds will #36/#41
  approve? No calendar release date is promised until the evidence is available.
- Adapter maintainers: which Seven Days to Die requirements truly need typed
  capabilities? #32 decides before #33 or UI support claims.
- Security/platform reviewers: dedicated cluster per hosted organization or a
  separately certified shared-cluster profile? Cost cannot waive isolation.
- Product/operations reviewers: customer-managed clusters, provider-managed
  hosting, or both for a first hosted experiment? Each needs its own threat and
  cost evidence; neither is silently included in v1.
- API/accessibility reviewers: which missing catalog/session/read contracts must
  precede a browser prototype? A prototype must show unavailable features honestly.

## Acceptance and maintenance

Reviewers can accept this roadmap when every issue #27–#45 appears once in the
inventory, declared dependencies and added product gates are distinguished,
the critical path M0 → M1 → M2 → M3 → M4 is intact, and M5/hosted implementation
cannot start by treating discovery as approval. Cross-check every linked
contract and relative link at the reviewed commit. Any future support claim must
name its exact test evidence and limitations. Changes to dependencies or gates
require an issue-linked review; this document has no authority to merge PRs,
close epics, publish releases, or run destructive tests on live worlds.
