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
