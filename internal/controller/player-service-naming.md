# Player Service names

GameServer names can begin with a lowercase letter or a digit. This applies to
direct Kubernetes GameServer resources and to API create and start operations.
Kubernetes 1.35.8 uses DNS-1035 Service names by default, and Kubernetes 1.37.0
uses relaxed DNS-1123 labels. Arcadectl creates player Services with DNS-1035
names on both profiles.

For a GameServer whose name begins with a letter, the player Service uses the
same name. For a name beginning with a digit, the Service name is `player-`
followed by the first 48 lowercase hexadecimal characters of the SHA-256 hash
of the GameServer name. The Service belongs to the exact GameServer UID.
Use the GameServer's observed endpoints to find the current player address.

An existing player Service whose digit-leading name matches its owning
GameServer remains in use while it exists. If a rollback leaves both Services
under the same GameServer UID, the controller removes the portable duplicate
and keeps the legacy endpoint. Stop removes the owned player Service, and
the next start creates the portable Service. The load balancer may publish
a different address after the restart.

A digit-leading server whose Service failed to create on Kubernetes 1.35.8
can reconcile with its existing GameServer and world after the controller is
upgraded. If the server is stopped, start it and wait for the player endpoint.
If an unrelated Service occupies the portable name, check its owner and have
that owner resolve the collision before retrying. Keep the existing GameServer
and retained claims in place. The Service name is independent of retained world
identity, which continues to use the exact claim names and UIDs.
