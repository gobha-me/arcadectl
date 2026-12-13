# Resolve a server name blocked by storage

For `storage_claim_conflict`, ask the cluster administrator to inspect the existing claim and its ownership. Use a different server name for a fresh world. Do not delete or relabel the conflicting claim.

For `retained_world_required`, verify the original decommission receipt and its claims in step 1, then follow step 4. If a prior create already occupies the server name, follow all four steps.

## Recover a name stranded by an earlier create

Use this procedure if an earlier create receipt is still waiting and its GameServer occupies the name needed to reattach a decommissioned world. This is cluster administrator recovery for an already stranded name.

1. Run `arcadectl retained-world status DECOMMISSION_ID` for the original successful decommission and record every claim name and UID. Read those exact PVCs in the controller namespace and verify their UIDs, retained data identity, bound state, storage class and absence of owner references. Preserve the original receipt, PVCs and volumes.
2. Read the stalled create receipt and the same-name GameServer. Verify that the receipt's journaled GameServer child matches the live name, UID and generation, that the GameServer carries that receipt's create markers, and that native storage status identifies the retained-claim conflict. Check that the stranded server has no active or observed data selection, that no live workload from it is using the claims, and that no other operation is working on the retained world. Stop and investigate if any identity or runtime check is inconclusive.
3. Remove only the stranded GameServer through the Kubernetes API. Use foreground propagation and a DeleteOptions body with both the verified GameServer UID and current resourceVersion as preconditions. If a precondition fails, inspect the identities and state again before issuing a new delete. Wait for the GameServer to disappear and the stalled create receipt to settle as `child_changed` and release its own fence. Leave PVCs, PVs and Leases in place.
4. Recheck the original receipt and claim UIDs. Run `arcadectl server create NAME … --retained-world DECOMMISSION_ID` with a fresh idempotency key and the original adapter and compatible storage size. Pass the observed named class with `--storage-class`, pass an explicit empty class if the PVC class is explicitly empty, or omit the flag if the PVC class is unset. Create it stopped first and verify that the observed data selection contains the original claim UIDs before starting it.
