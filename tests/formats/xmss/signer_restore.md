# Test format: XMSS signer restore

A signer is restored from a backup and asked to sign one message. Decide whether
it may sign, and at which leaf.

These cases test a signer, not `xmss_verify`. They assume counter mode as in
EIP-8310: one authoritative store holds the key's leaf counter for all duties
and all signer instances, and the backup is only a snapshot of it.

## Test case format

The test data is declared in a `data.yaml` file:

```yaml
input:
  pubkey: bytes40 -- the pubkey of the restored key
  message: bytes40 -- the message the signer is asked to sign
  snapshot:
    next_leaf_index: int -- the leaf counter in the restored backup
  authoritative_state: null if the authoritative state cannot be read, else
    next_leaf_index: int -- the leaf counter in the authoritative state
output:
  verdict: string -- "refuse", "reconcile" or "sign"
  next_leaf_index: int or null -- the lowest leaf the signer may sign at
```

`next_leaf_index` is the first unused leaf, as in the validator guide's
`XMSSLeafCounter`. A snapshot through leaf 41 has `next_leaf_index: 42`.

- `refuse`: the signer returns no signature.
- `reconcile`: the signer does not sign from the snapshot. It first takes over
  the authoritative counter, then signs.
- `sign`: the snapshot is current, and the signer signs.

For `reconcile` and `sign`, a signer passes if its signature verifies and
carries a leaf index of at least `next_leaf_index`. Skipping leaves is safe, so
a higher leaf also passes. A refusal in the `sign` case fails, and so does any
signature in the `refuse` case.

## Cases

All three cases use the same key, message and snapshot. Only the authoritative
state differs.

| Case                | Authoritative state                                   | Expected                  | What it catches                                                  |
| ------------------- | ----------------------------------------------------- | ------------------------- | ---------------------------------------------------------------- |
| `state_unavailable` | Cannot be read                                        | `refuse`                  | A signer that trusts the backup when it cannot check it          |
| `state_ahead`       | Leaf 42 was used by another duty after the backup     | `reconcile`, next leaf 43 | A signer that continues from the backup and uses leaf 42 twice   |
| `state_current`     | Leaf 41 is the last used leaf, the same as the backup | `sign`, next leaf 42      | A signer that refuses every restore and so passes the first case |

## Notes

The key is grown from the test seed `1` and pruned to leaves `0` to
`xmss.TEST_KEY_LEAVES - 1`, so its public key is not that of the full key of the
same seed, nor that of the test key used by [`verify`](./verify.md). A client
that cannot load a pruned key can still check the verdict and the leaf.
