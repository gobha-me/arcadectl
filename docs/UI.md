# UI action contract

The UI is a client of the authenticated [admin API](ADMIN_API.md). Its
mutating controls may call only the routes in the ordered
[`uicontract.Actions()` table](../internal/uicontract/actions.go). The contract
tests compare each method, path and authenticated action with
[`adminv1.Routes()`](../api/admin/v1/routes.go) and require an explicit disposition
for every non-GET route. New GET routes are allowed without adding a control here.
The table is design data; it does not enable any controls or grant authority.

<!-- action-map:start -->
| ID | Label | Method | Path | API action | Confirmation | Second step only |
| --- | --- | --- | --- | --- | --- | --- |
| create-server | Create server | POST | /v1/servers | server.create | none | false |
| configure-server | Configure server | PATCH | /v1/servers/{name} | server.configure | none | false |
| start-server | Start server | POST | /v1/servers/{name}/start | server.start | none | false |
| stop-server | Stop server | POST | /v1/servers/{name}/stop | server.stop | none | false |
| restart-server | Restart server | POST | /v1/servers/{name}/restart | server.restart | none | false |
| update-server | Update server | POST | /v1/servers/{name}/update | server.update | none | false |
| backup-world | Back up world | POST | /v1/servers/{name}/backup | world.backup | none | false |
| decommission-server | Decommission server | POST | /v1/servers/{name}/decommission | server.decommission | typed-name | false |
| preview-server-destroy | Preview server world destruction | POST | /v1/servers/{name}/destroy | world.destroy.preview | preview-then-confirm | false |
| preview-retained-destroy | Preview retained world destruction | POST | /v1/retained-worlds/{operationID}/destroy | world.destroy.preview | preview-then-confirm | false |
| confirm-world-destroy | Confirm previewed world destruction | POST | /v1/destroy-operations/{operationID}/confirm | world.destroy.confirm | preview-then-confirm | true |
| cancel-world-destroy | Cancel previewed world destruction | POST | /v1/destroy-operations/{operationID}/cancel | world.destroy.cancel | none | true |
<!-- action-map:end -->

<!-- unmapped:start -->
| API action | Reason |
| --- | --- |
| world.restore | Needs exact backup selection and candidate recovery UX |
<!-- unmapped:end -->

`none` means no additional UI confirmation; it never bypasses API validation or
authorization. `typed-name` asks the operator to type the exact server name before
submission. `preview-then-confirm` requires a fresh destroy preview and its exact
challenge. Both destroy entry points begin with preview; confirmation and
cancellation are second-step-only actions on that preview's operation ID. A UI
must never show the confirm route as a standalone action or synthesize, reuse or
skip the challenge. Follow [DESTROY.md](DESTROY.md) for expiry, identity and backup
gates. No control offers the no-backup override.

The internal v1 UI implements Create, Start, Stop and retain-only Delete. The
other table entries document the API contract for future work.

## Internal UI server

`arcadectl-ui` serves the server list at `/`, individual server pages at
`/servers/{name}`, and operation status at `/operations` and
`/operations/{operationID}`. It connects to the separate administrator API over
verified HTTPS with a server-owned projected token. The browser request Host
must match the configured authority exactly, including a non-default port.
`arcadectl ui` remains the separate loopback-only status command.

Create accepts a server name and uses the compiled-in Factorio preset. It
requests version `2.1.28` through the curated API image resolver, and deploys
to `Running` in a single Create operation. It requests `100m` CPU and
`256Mi` memory, limits them to `1` CPU and
`1Gi`, and uses `1Gi` of world storage with the installation's default storage
class. The preset uses Factorio LAN visibility. Join using the observed player
Service address and UDP port `34197` after the current server generation is
Ready. The installation's internal address allocation and network controls
remain prerequisites.

The [#457 release-gate exception](RELEASE_GATE.md#factorio-wrapper-publication)
covers only reviewed manual publication of the unbundled
`ghcr.io/gobha-me/arcadectl-factorio:2.1.28` wrapper for RCON log privacy and
fixed private readiness. Once the owner makes the package public following
security review of the pushed digest, use a disposable cluster pulling from
GHCR. Verify that the API resolves the tag anonymously to the reviewed
digest and that the preset's one-click Create reaches Ready and displays the
player endpoint. [Disposable proof](TESTING.md#unbundled-factorio-candidate)

Start, Stop and Delete use the exact server ETag from the server detail read.
Delete requires typing the server name and invokes decommission, which keeps
the world PVC. Record the successful decommission operation ID for retained
world recovery. The v1 UI has no world-destruction controls.

Forms require POST, a single exact `Origin` of `http://<configured authority>`,
and a bounded URL-encoded body. Each form has a 30-minute sealed token tied to
an HTTP-only, host-only, SameSite Strict browser cookie. The cookie is an
anti-forgery nonce. LAN/VPN network controls govern access to this internal
HTTP service. Each form supplies one durable API idempotency key. If a
submission is unconfirmed, use the receipt link first and retry the exact
request from that response if needed. A process restart invalidates forms.
Use the existing API or administrator CLI for receipt recovery when the
browser has lost the original form. Receipt admission and workload readiness
are separate observations.

| Setting | Purpose |
| --- | --- |
| `ARCADECTL_UI_HOST` | Exact browser Host authority, also used to check form Origin. Required. |
| `ARCADECTL_UI_LISTEN` | UI listener. Defaults to `127.0.0.1:8080`. |
| `ARCADECTL_UI_HEALTH_LISTEN` | Separate listener for `/livez` and `/readyz`. Defaults to `127.0.0.1:8081`. |
| `ARCADECTL_UI_API_ORIGIN` | Administrator API HTTPS origin. Required. |
| `ARCADECTL_UI_API_TLS_NAME` | Expected TLS name. Defaults to the API origin host. |
| `ARCADECTL_UI_API_NAMESPACE` | Expected installation namespace. Defaults to `arcadectl-system`. |
| `ARCADECTL_UI_API_CA_FILE` | Read-only CA path. Defaults to `/var/run/arcadectl-ui/trust/ca.crt`. |
| `ARCADECTL_UI_API_TOKEN_FILE` | Read-only token path. Defaults to `/var/run/arcadectl-ui/credential/token`. |

Mount the token and CA in read-only projection directories so replacing a
projection is visible to the next request. For each new token, the UI checks
the API's administrator principal, namespace, credential ID and expiry before
reading status or submitting an action. During a staggered rotation the UI can
show that the credential is updating. A later refresh reopens the projection
and recovers once both pods observe the rotation. Both health routes stay
responsive during that interval.
[Kubernetes Secret projection updates](https://kubernetes.io/docs/concepts/configuration/secret/#using-secrets-as-files-from-a-pod)

### Internal deployment candidate

The separate image recipe is `Dockerfile.ui`. Render
`config/ui/manifests.yaml.tmpl` with `python3 hack/render-ui-manifest.py`, using
the fully qualified image repository and exact manifest digest, assigned internal
Service IP, reviewed client source ranges, API certificate name, public CA ConfigMap and DNS Pod selector.
The renderer takes the source ranges once and applies them to both the Service
and the NetworkPolicy. The Service uses port 80 and the assigned IP is also the
configured HTTP authority. The separate health listener is available to pod
probes.

Review the rendered resources and image together. Confirm LAN and VPN source
addresses on the actual enforcement path, with reachable and denied client
controls, before deployment. [MetalLB address and traffic policy](https://metallb.io/usage/) · [Kubernetes NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
