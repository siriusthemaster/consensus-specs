# Test format: XMSS signer restore with leaf ranges

A signer imports the used leaf ranges of a key from an EIP-8559 interchange file
and is asked to sign one message. Decide whether it may sign, and at which leaf.

These cases test a signer, not `xmss_verify`. They follow condition 2 of
EIP-8559: a signer refuses to sign at any leaf that lies in any of the key's
`used_leaf_ranges`. Both ends of a range are included, and ranges may overlap
and come in any order. They extend the counter mode cases of
[`signer_restore`](./signer_restore.md) to ranges.

The expected results come from a model of that rule in the test file. No client
has run them.

## Test case format

The test data is declared in a `data.yaml` file:

```yaml
input:
  pubkey: bytes40 -- the pubkey of the restored key
  message: bytes40 -- the message the signer is asked to sign
  used_leaf_ranges: list of {first: string, last: string} -- the ranges of the imported file, decimal as in EIP-8559
  authoritative_state: one of
    null -- a live signing protection store exists but cannot be read
    "absent" -- the signer has no live store and relies on the file alone
    {used_leaf_ranges: list of {first, last}} -- the ranges of the live store
  wanted_leaf_index: int -- the leaf the signer would pick without the file
output:
  verdict: string -- "refuse", "reconcile" or "sign"
  next_leaf_index: int or null -- the lowest unused leaf at or above wanted_leaf_index
```

- `refuse`: the signer returns no signature.
- `reconcile`: the file is behind the live store. The signer first takes over
  the live ranges, then signs.
- `sign`: the signer signs.

For `reconcile` and `sign`, a signer passes if its signature verifies and its
leaf index is at least `next_leaf_index` and outside every range of the file and
of the live store. Skipping leaves is safe, so a higher unused leaf also passes.
Any signature in a `refuse` case fails.

## Cases

| Case                                | Ranges                     | Live store     | Wanted leaf | Expected                  | What it catches                                                 |
| ----------------------------------- | -------------------------- | -------------- | ----------- | ------------------------- | --------------------------------------------------------------- |
| `overlap_inside_both`               | 43-50, 0-0, 40-45          | absent         | 44          | `sign`, next leaf 51      | A signer that skips only to the end of the first matching range |
| `overlap_inside_first_listed_later` | 43-50, 0-0, 40-45          | absent         | 41          | `sign`, next leaf 51      | A signer that assumes the ranges are sorted                     |
| `overlap_last_leaf_included`        | 43-50, 0-0, 40-45          | absent         | 50          | `sign`, next leaf 51      | A signer that treats `last` as excluded                         |
| `overlap_gap_below`                 | 43-50, 0-0, 40-45          | absent         | 1           | `sign`, next leaf 1       | A signer that refuses every leaf below the highest range        |
| `exhausted_whole_key`               | 0-4294967295               | absent         | 0           | `refuse`                  | A signer that signs once every leaf is used                     |
| `exhausted_tail`                    | 0-0, 4294967200-4294967295 | absent         | 4294967250  | `refuse`                  | A signer that wraps past the last leaf to leaf 1                |
| `stale_state_unavailable`           | 0-41                       | cannot be read | 0           | `refuse`                  | A signer that trusts a file it cannot check                     |
| `stale_state_ahead`                 | 0-41                       | 0-42           | 0           | `reconcile`, next leaf 43 | A signer that signs at leaf 42 from a file exported too early   |
| `stale_state_current`               | 0-42                       | 0-42           | 0           | `sign`, next leaf 43      | A signer that refuses every restore                             |

## Notes

The key is the pruned test key of [`signer_restore`](./signer_restore.md), with
leaves `0` to `xmss.TEST_KEY_LEAVES - 1`. Where `next_leaf_index` is below that
bound, the test makes a real signature at it, and both leanXMSS implementations
accept it. The `exhausted` cases name leaves the pruned key does not hold, so
they check only the verdict.

The stale cases follow EIP-8559's security considerations: an export must only
be made while the signer is stopped, because a file exported while it runs can
be behind the live store. How a signer finds its live store is outside EIP-8559.
