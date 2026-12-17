import random
from functools import lru_cache

import py_lean_pq as leanpq
from eth_utils import encode_hex

from eth_consensus_specs.test.context import single_phase, spec_test, with_phases
from eth_consensus_specs.test.helpers.constants import PQ
from eth_consensus_specs.test.utils.manifest import manifest
from eth_consensus_specs.test.utils.template_test import template_test
from eth_consensus_specs.utils import xmss, xmss_ref

KEY = 1
MESSAGE = b"\x44" * 40

# The highest leaf of a leanXMSS key (EIP-8559: ranges lie in 0 to 2**32 - 1).
LAST_LEAF = 2**32 - 1

# Seeds of the random rule. Each seed gives one pick, and every pick must pass.
RANDOM_SEEDS = (1, 2, 3, 4, 5)


@lru_cache(maxsize=1)
def _key():
    """A key of seed KEY pruned to the first TEST_KEY_LEAVES leaves."""
    seed = KEY.to_bytes(xmss.SEED_SIZE, "big")
    return leanpq.XmssSecretKey.from_seed_pruned(seed, 0, xmss.TEST_KEY_LEAVES - 1)


def _is_used(ranges, leaf_index):
    """Condition 2 of EIP-8559: a leaf inside any range, both ends included, is used."""
    return any(first <= leaf_index <= last for first, last in ranges)


def _lowest_unused_from(ranges, leaf_index):
    """The lowest unused leaf at or above ``leaf_index``, or None past the last leaf."""
    while leaf_index <= LAST_LEAF:
        ends = [last for first, last in ranges if first <= leaf_index <= last]
        if not ends:
            return leaf_index
        leaf_index = max(ends) + 1
    return None


def _unused_count_from(ranges, leaf_index):
    """How many unused leaves lie at or above ``leaf_index``."""
    covered = 0
    position = leaf_index
    for first, last in sorted(ranges):
        first = max(first, position)
        if last >= first:
            covered += last - first + 1
            position = last + 1
    return LAST_LEAF - leaf_index + 1 - covered


# The candidate rules. EIP-8559 only says which leaves to refuse (condition 2),
# not which unused leaf to sign at, so each of them meets its text.


def lowest_from_next(ranges, next_leaf_index):
    """The lowest unused leaf at or above the signer's next leaf index."""
    return _lowest_unused_from(ranges, next_leaf_index)


def first_unused_in_key(ranges, next_leaf_index):
    """The first unused leaf of the key, from leaf 0, whatever the next leaf index."""
    return _lowest_unused_from(ranges, 0)


def above_highest(ranges, next_leaf_index):
    """The leaf after the highest used leaf, and not below the next leaf index."""
    leaf_index = max([next_leaf_index] + [last + 1 for _, last in ranges])
    return leaf_index if leaf_index <= LAST_LEAF else None


def random_from_next(ranges, next_leaf_index, seed):
    """A uniformly random unused leaf at or above the next leaf index."""
    count = _unused_count_from(ranges, next_leaf_index)
    if count == 0:
        return None
    rank = random.Random(seed).randrange(count)
    # Walk the unused stretches in order to the leaf of this rank.
    position = next_leaf_index
    for first, last in sorted(ranges) + [(LAST_LEAF + 1, LAST_LEAF + 1)]:
        if last < position:
            continue
        gap = max(0, first - position)
        if rank < gap:
            return position + rank
        rank -= gap
        position = max(position, last + 1)
    raise AssertionError("rank past the last unused leaf")


DETERMINISTIC_RULES = {
    "lowest_from_next": lowest_from_next,
    "first_unused_in_key": first_unused_in_key,
    "above_highest": above_highest,
}


def _ranges_json(ranges):
    return [{"first": str(first), "last": str(last)} for first, last in ranges]


def _check_signature(spec, leaf_index):
    """Sign at a leaf the pruned test key holds, and check both verifiers accept."""
    signature = _key().sign(MESSAGE, leaf_index)
    assert xmss.LeafIndex(signature) == leaf_index
    assert spec.xmss_verify(_key().public_key, MESSAGE, signature)
    assert xmss_ref.verify(_key().public_key, MESSAGE, signature)


@template_test
def _template_xmss_signer_leaf_choice(ranges, next_leaf_index, expected, label: str):
    @manifest(preset_name="general", suite_name="xmss")
    @with_phases([PQ])
    @spec_test
    @single_phase
    def the_test(spec):
        output = {}
        for name, rule in DETERMINISTIC_RULES.items():
            leaf_index = rule(ranges, next_leaf_index)
            assert leaf_index == expected[name], (name, leaf_index)
            if leaf_index is not None:
                # Every rule meets condition 2 of EIP-8559.
                assert not _is_used(ranges, leaf_index)
                if leaf_index < xmss.TEST_KEY_LEAVES:
                    _check_signature(spec, leaf_index)
            output[name] = leaf_index

        eligible = _unused_count_from(ranges, next_leaf_index)
        assert eligible == expected["random_from_next_eligible"]
        for seed in RANDOM_SEEDS:
            leaf_index = random_from_next(ranges, next_leaf_index, seed)
            if eligible == 0:
                assert leaf_index is None
                continue
            assert next_leaf_index <= leaf_index <= LAST_LEAF
            assert not _is_used(ranges, leaf_index)
        output["random_from_next_eligible"] = eligible

        yield (
            "data",
            "data",
            {
                "input": {
                    "pubkey": encode_hex(_key().public_key),
                    "message": encode_hex(MESSAGE),
                    "used_leaf_ranges": _ranges_json(ranges),
                    "next_leaf_index": next_leaf_index,
                },
                "output": output,
            },
        )

    return (the_test, f"test_xmss_signer_leaf_choice_{label}")


# Ranges of the EIP-8559 example: attestations of target epoch e at leaf 32768 + e,
# exported as one range up to the attestation of target epoch 3,008.
SCHEDULE = [(32768, 35776)]
# Two ranges that overlap, given out of order, after a single leaf 0 (as in signer_restore_ranges).
OVERLAP = [(43, 50), (0, 0), (40, 45)]
GAPS = [(0, 10), (20, 30)]
TAIL = [(0, 0), (LAST_LEAF - 95, LAST_LEAF)]


def _expect(lowest, first, highest, eligible):
    return {
        "lowest_from_next": lowest,
        "first_unused_in_key": first,
        "above_highest": highest,
        "random_from_next_eligible": eligible,
    }


for ranges, next_leaf_index, expected, label in (
    # Every rule agrees on a fresh key.
    ([], 0, _expect(0, 0, 0, 2**32), "fresh_key"),
    # The next leaf index sits right after the only range.
    ([(0, 41)], 42, _expect(42, 42, 42, 2**32 - 42), "after_one_range"),
    # A gap below the next leaf index: only first_unused_in_key goes back into it.
    (GAPS, 25, _expect(31, 11, 31, 2**32 - 31), "gap_below_next"),
    # A gap above the next leaf index: above_highest skips it.
    (GAPS, 5, _expect(11, 11, 31, 2**32 - 11 - 11), "gap_above_next"),
    # The counter ran past the ranges: first_unused_in_key goes back below it.
    ([(0, 10)], 100, _expect(100, 11, 100, 2**32 - 100), "next_past_ranges"),
    # Overlapping ranges out of order, next leaf inside them.
    (OVERLAP, 44, _expect(51, 1, 51, 2**32 - 51), "overlap_next_inside"),
    # The EIP-8559 example: the next attestation is at leaf 35,777.
    (SCHEDULE, 35777, _expect(35777, 0, 35777, 2**32 - 35777), "schedule_next_epoch"),
    # The tail is used: two rules refuse, first_unused_in_key wraps to leaf 1.
    (TAIL, LAST_LEAF - 45, _expect(None, 1, None, 0), "exhausted_tail"),
):
    _template_xmss_signer_leaf_choice(ranges, next_leaf_index, expected, label)
