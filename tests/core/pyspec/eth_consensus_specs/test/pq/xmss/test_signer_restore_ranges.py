from functools import lru_cache

import py_lean_pq as leanpq
from eth_utils import encode_hex

from eth_consensus_specs.test.context import single_phase, spec_test, with_phases
from eth_consensus_specs.test.helpers.constants import PQ
from eth_consensus_specs.test.utils.manifest import manifest
from eth_consensus_specs.test.utils.template_test import template_test
from eth_consensus_specs.utils import xmss, xmss_ref

KEY = 1
MESSAGE = b"\x33" * 40

# The highest leaf of a leanXMSS key (EIP-8559: ranges lie in 0 to 2**32 - 1).
LAST_LEAF = 2**32 - 1

REFUSE = "refuse"
RECONCILE = "reconcile"
SIGN = "sign"


@lru_cache(maxsize=1)
def _key():
    """A key of seed KEY pruned to the first TEST_KEY_LEAVES leaves."""
    seed = KEY.to_bytes(xmss.SEED_SIZE, "big")
    return leanpq.XmssSecretKey.from_seed_pruned(seed, 0, xmss.TEST_KEY_LEAVES - 1)


def _is_used(ranges, leaf_index):
    """Condition 2 of EIP-8559: a leaf inside any range, both ends included, is used."""
    return any(first <= leaf_index <= last for first, last in ranges)


def _next_unused_leaf(ranges, leaf_index):
    """The lowest unused leaf at or above ``leaf_index``, or None past the last leaf."""
    while leaf_index <= LAST_LEAF:
        # Jump to the end of every range that holds the leaf, in any order.
        ends = [last for first, last in ranges if first <= leaf_index <= last]
        if not ends:
            return leaf_index
        leaf_index = max(ends) + 1
    return None


def _restore(imported, authoritative, wanted_leaf):
    """
    What a range mode signer does after importing the ``imported`` ranges of an
    EIP-8559 file, asked to sign at ``wanted_leaf``: the verdict and the leaf it
    may sign at. ``authoritative`` holds the ranges of the live signing protection
    store, ``None`` if it cannot be read, or ``"absent"`` if the signer has no such
    store and relies on the file alone.
    """
    if authoritative is None:
        return REFUSE, None
    if authoritative == "absent":
        ranges, verdict = imported, SIGN
    else:
        # The union of both sets: a range in either one is used.
        ranges = imported + [r for r in authoritative if r not in imported]
        # The file is current if every live used leaf is used in the file too.
        is_current = all(
            _next_unused_leaf(imported, first) is None or _next_unused_leaf(imported, first) > last
            for first, last in authoritative
        )
        verdict = SIGN if is_current else RECONCILE
    leaf_index = _next_unused_leaf(ranges, wanted_leaf)
    if leaf_index is None:
        return REFUSE, None
    return verdict, leaf_index


def _ranges_json(ranges):
    return [{"first": str(first), "last": str(last)} for first, last in ranges]


@template_test
def _template_xmss_signer_restore_ranges(
    imported, authoritative, wanted_leaf, verdict, expected_leaf, label: str
):
    @manifest(preset_name="general", suite_name="xmss")
    @with_phases([PQ])
    @spec_test
    @single_phase
    def the_test(spec):
        result = _restore(imported, authoritative, wanted_leaf)
        assert result == (verdict, expected_leaf)
        if expected_leaf is not None:
            # Condition 2 of EIP-8559 holds for the imported ranges.
            assert not _is_used(imported, expected_leaf)
            assert expected_leaf >= wanted_leaf

        if expected_leaf is not None and expected_leaf < xmss.TEST_KEY_LEAVES:
            # The key can sign at the expected leaf, and both verifiers accept.
            signature = _key().sign(MESSAGE, expected_leaf)
            assert xmss.LeafIndex(signature) == expected_leaf
            assert spec.xmss_verify(_key().public_key, MESSAGE, signature)
            assert xmss_ref.verify(_key().public_key, MESSAGE, signature)

        yield (
            "data",
            "data",
            {
                "input": {
                    "pubkey": encode_hex(_key().public_key),
                    "message": encode_hex(MESSAGE),
                    "used_leaf_ranges": _ranges_json(imported),
                    "authoritative_state": (
                        None
                        if authoritative is None
                        else "absent"
                        if authoritative == "absent"
                        else {"used_leaf_ranges": _ranges_json(authoritative)}
                    ),
                    "wanted_leaf_index": wanted_leaf,
                },
                "output": {"verdict": verdict, "next_leaf_index": expected_leaf},
            },
        )

    return (the_test, f"test_xmss_signer_restore_ranges_{label}")


# Two ranges that overlap, given out of order, after a single leaf 0.
OVERLAP = [(43, 50), (0, 0), (40, 45)]
# A file exported while the signer still ran: leaf 42 was used after the export.
STALE = [(0, 41)]
LIVE = [(0, 42)]

for imported, authoritative, wanted_leaf, verdict, expected_leaf, label in (
    # Range overlap: the rule holds for every range, overlapping or not, in any order.
    (OVERLAP, "absent", 44, SIGN, 51, "overlap_inside_both"),
    (OVERLAP, "absent", 41, SIGN, 51, "overlap_inside_first_listed_later"),
    (OVERLAP, "absent", 50, SIGN, 51, "overlap_last_leaf_included"),
    (OVERLAP, "absent", 1, SIGN, 1, "overlap_gap_below"),
    # Exhausted range: no unused leaf at or above the wanted one, and no wrap to leaf 1.
    ([(0, LAST_LEAF)], "absent", 0, REFUSE, None, "exhausted_whole_key"),
    (
        [(0, 0), (LAST_LEAF - 95, LAST_LEAF)],
        "absent",
        LAST_LEAF - 45,
        REFUSE,
        None,
        "exhausted_tail",
    ),
    # Restore with a stale range: the file is behind the live store.
    (STALE, None, 0, REFUSE, None, "stale_state_unavailable"),
    (STALE, LIVE, 0, RECONCILE, 43, "stale_state_ahead"),
    (LIVE, LIVE, 0, SIGN, 43, "stale_state_current"),
):
    _template_xmss_signer_restore_ranges(
        imported, authoritative, wanted_leaf, verdict, expected_leaf, label
    )
