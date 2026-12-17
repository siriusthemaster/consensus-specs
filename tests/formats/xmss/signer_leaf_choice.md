# Test format: XMSS signer leaf choice after leaf ranges

A signer holds the used leaf ranges of a key, for example from an EIP-8559
interchange file, and a next leaf index. Which unused leaf does it sign at?

EIP-8559 does not say. Its condition 2 only says which leaves a signer must
refuse: every leaf in any of the key's `used_leaf_ranges`. These cases put four
candidate rules side by side, each of which meets that condition, and show where
they pick different leaves. They are informative: none of the rules is required
by EIP-8559, and no client has run them. The expected results come from models
of the rules in the test file.

| Rule                  | Leaf it signs at                                                     |
| --------------------- | -------------------------------------------------------------------- |
| `lowest_from_next`    | the lowest unused leaf at or above `next_leaf_index`                 |
| `first_unused_in_key` | the lowest unused leaf of the key, from leaf 0                       |
| `above_highest`       | the leaf after the highest used leaf, and at least `next_leaf_index` |
| `random_from_next`    | a uniformly random unused leaf at or above `next_leaf_index`         |

`lowest_from_next` is the rule that the
[`signer_restore_ranges`](./signer_restore_ranges.md) cases expect.

## Test case format

The test data is declared in a `data.yaml` file:

```yaml
input:
  pubkey: bytes40 -- the pubkey of the key
  message: bytes40 -- the message the signer is asked to sign
  used_leaf_ranges: list of {first: string, last: string} -- decimal as in EIP-8559
  next_leaf_index: int -- the leaf the signer would pick without the ranges
output:
  lowest_from_next: int or null -- null means the rule refuses
  first_unused_in_key: int or null
  above_highest: int or null
  random_from_next_eligible: int -- the number of leaves random_from_next may pick
```

A signer that follows one of the deterministic rules passes a case if its
signature verifies at the leaf given for that rule, or if it refuses where the
rule gives `null`. A signer that picks at random passes if its leaf is at or
above `next_leaf_index` and outside every range. It must refuse where
`random_from_next_eligible` is `0`.

## Cases

| Case                  | Ranges                     | Next leaf  | `lowest_from_next` | `first_unused_in_key` | `above_highest` |
| --------------------- | -------------------------- | ---------- | ------------------ | --------------------- | --------------- |
| `fresh_key`           | none                       | 0          | 0                  | 0                     | 0               |
| `after_one_range`     | 0-41                       | 42         | 42                 | 42                    | 42              |
| `gap_below_next`      | 0-10, 20-30                | 25         | 31                 | 11                    | 31              |
| `gap_above_next`      | 0-10, 20-30                | 5          | 11                 | 11                    | 31              |
| `next_past_ranges`    | 0-10                       | 100        | 100                | 11                    | 100             |
| `overlap_next_inside` | 43-50, 0-0, 40-45          | 44         | 51                 | 1                     | 51              |
| `schedule_next_epoch` | 32768-35776                | 35777      | 35777              | 0                     | 35777           |
| `exhausted_tail`      | 0-0, 4294967200-4294967295 | 4294967250 | refuse             | 1                     | refuse          |

## Where the rules differ

- `first_unused_in_key` goes back below `next_leaf_index` whenever a lower leaf
  lies outside every range (`gap_below_next`, `next_past_ranges`,
  `overlap_next_inside`). In `exhausted_tail` it wraps to leaf 1, which the
  `signer_restore_ranges` cases treat as a fault. EIP-8559 allows it: "Every
  leaf outside them is treated as unused."
- With a leaf schedule, as in the example of EIP-8559 (the attestation of target
  epoch `e` at leaf `32768 + e`), `first_unused_in_key` signs the next
  attestation at leaf 0 (`schedule_next_epoch`). A leaf outside the schedule is
  then used, and a later export must cover it with a range of its own.
- `above_highest` never fills a gap above `next_leaf_index` (`gap_above_next`).
  It wastes those leaves but never needs to look at more than the highest range.
- `random_from_next` cannot be pinned to one leaf, so its cases give only the
  number of leaves it may pick. The test draws five seeded picks per case and
  checks each one against the ranges.

## Notes

The key is the pruned test key of [`signer_restore`](./signer_restore.md), with
leaves `0` to `xmss.TEST_KEY_LEAVES - 1`. Where a deterministic rule gives a
leaf below that bound, the test makes a real signature at it, and both leanXMSS
implementations accept it.
