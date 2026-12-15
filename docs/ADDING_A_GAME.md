# Adding a game

## Shutdown grace period

Set `shutdownGraceSeconds` to the number of seconds the image needs to save
its world and exit after receiving its normal stop signal. The allowed range
is **30 through 300 seconds**, inclusive. Omitting the field gives the Pod
30 seconds, including for existing definitions. Explicit zero is invalid.

The compiled adapter field is `game.Definition.ShutdownGraceSeconds`.
Factorio sets it to 120 seconds. The planner writes the value to the Pod's
`terminationGracePeriodSeconds`. Definitions cannot set a custom stop
signal, run a shell command, or install a `preStop` hook.

Before selecting a budget, stop the image with a representative large world.
Verify that the game receives the signal and finishes saving within the
budget, then restart it on the same volume and check the saved state.
Kubernetes can forcibly terminate a process that outlasts the grace period.
See the [lifecycle contract](LIFECYCLE.md) for retained storage behavior.

## Option descriptions

Adapters can publish a complete inventory in `Definition.Options`. A nil pointer
keeps legacy definitions valid and offers no discovery. Version 1 accepts up to
128 entries across `Supported` and `Unsupported`. Each stable, case-sensitive
ID starts with an ASCII letter and contains at most 63 letters, digits, hyphens
or underscores. Each supported ID names exactly one top-level schema property.
Use a short reason for each known unsupported choice. Unlisted choices are
unsupported too. Labels, help, groups, reasons and enum values are nonblank,
single-line UTF-8 text up to 256 bytes. Publish only non-secret settings and
plain display text. Never embed credentials, commands or dependency expressions.

Use a closed object with only `type`, `additionalProperties: false`, `properties`
and optional `required`. Each property must exactly match one description:

- Boolean values have no bounds.
- Integers specify inclusive minimum and maximum.
- Strings specify a positive maximum length and optionally a positive minimum
  length, or an ordered enum of up to 64 distinct strings.

Leave unused bounds zero. Unknown keywords and metadata versions fail validation.
Extend the contract with a reviewed version before using other schema features.

`Required` matches the schema's required list. `UseDefault` documents an
explicit, schema-valid JSON value (up to 1024 bytes) equivalent to omission.
`RendererDefined` leaves omission to the renderer. Neither required nor
renderer-defined options carry a default. Discovery never fills in settings.
For example, Factorio emits an empty description when omitted. Omitted
`maxPlayers` renders as zero for unlimited players, while an explicit limit
must be between 1 and 65535.

`Restart` and `CreateOnly` describe when a setting takes effect. Optional
`Since` and `Through` are inclusive numeric major.minor.patch releases accepted
by the adapter version policy. An empty endpoint leaves that side open.
These descriptions do not enforce lifecycle transitions or select images.
