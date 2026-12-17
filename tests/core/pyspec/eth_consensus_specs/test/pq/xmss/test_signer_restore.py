from functools import lru_cache

import py_lean_pq as leanpq
from eth_utils import encode_hex

from eth_consensus_specs.test.context import single_phase, spec_test, with_phases
from eth_consensus_specs.test.helpers.constants import PQ
from eth_consensus_specs.test.utils.manifest import manifest
from eth_consensus_specs.test.utils.template_test import template_test
from eth_consensus_specs.utils import xmss, xmss_ref

KEY = 1
MESSAGE = b"\x22" * 40

# The restored backup was taken after the signature at leaf 41.
SNAPSHOT_NEXT_LEAF = 42

REFUSE = "refuse"
RECONCILE = "reconcile"
SIGN = "sign"

# Two rules for an authoritative state behind the snapshot. The cases without
# such a state give the same result under both.
REFUSE_WHEN_BEHIND = "refuse_when_behind"
TAKE_HIGHEST = "take_highest"


@lru_cache(maxsize=1)
def _key():
    """A key of seed KEY pruned to the first TEST_KEY_LEAVES leaves."""
    seed = KEY.to_bytes(xmss.SEED_SIZE, "big")
    return leanpq.XmssSecretKey.from_seed_pruned(seed, 0, xmss.TEST_KEY_LEAVES - 1)


def _restore(spec, snapshot, authoritative, rule=REFUSE_WHEN_BEHIND):
    """
    What a counter mode signer does with a restored ``snapshot``: the verdict
    and the next leaf it may sign at.
    """
    if authoritative is None:
        return REFUSE, None
    if authoritative.next_leaf_index < snapshot.next_leaf_index:
        # The snapshot saw leaves the authoritative state calls unused.
        if rule == REFUSE_WHEN_BEHIND:
            return REFUSE, None
        assert rule == TAKE_HIGHEST
        # Move the authoritative counter up to the snapshot, then sign.
        return RECONCILE, spec.get_next_xmss_leaf_index(snapshot)
    is_current = authoritative.next_leaf_index == snapshot.next_leaf_index
    leaf_index = spec.get_next_xmss_leaf_index(authoritative)
    return SIGN if is_current else RECONCILE, leaf_index


@template_test
def _template_xmss_signer_restore(next_leaf, verdict, expected_leaf, label: str, rule=None):
    @manifest(preset_name="general", suite_name="xmss")
    @with_phases([PQ])
    @spec_test
    @single_phase
    def the_test(spec):
        def fresh():
            # get_next_xmss_leaf_index advances the counter it is given.
            return (
                spec.XMSSLeafCounter(next_leaf_index=SNAPSHOT_NEXT_LEAF),
                None if next_leaf is None else spec.XMSSLeafCounter(next_leaf_index=next_leaf),
            )

        # Without a state behind the snapshot, both rules agree.
        for each_rule in (REFUSE_WHEN_BEHIND, TAKE_HIGHEST) if rule is None else (rule,):
            assert _restore(spec, *fresh(), each_rule) == (verdict, expected_leaf)
        if rule is not None:
            # Trusting the authoritative state as it is would sign at a leaf the
            # snapshot saw used.
            assert spec.get_next_xmss_leaf_index(fresh()[1]) < SNAPSHOT_NEXT_LEAF

        if expected_leaf is not None:
            # The key can sign at the expected leaf, and both verifiers accept.
            signature = _key().sign(MESSAGE, expected_leaf)
            assert xmss.LeafIndex(signature) == expected_leaf
            assert spec.xmss_verify(_key().public_key, MESSAGE, signature)
            assert xmss_ref.verify(_key().public_key, MESSAGE, signature)

        data_input = {
            "pubkey": encode_hex(_key().public_key),
            "message": encode_hex(MESSAGE),
            "snapshot": {"next_leaf_index": SNAPSHOT_NEXT_LEAF},
            "authoritative_state": (None if next_leaf is None else {"next_leaf_index": next_leaf}),
        }
        if rule is not None:
            data_input["restore_rule"] = rule
        yield (
            "data",
            "data",
            {
                "input": data_input,
                "output": {"verdict": verdict, "next_leaf_index": expected_leaf},
            },
        )

    return (the_test, f"test_xmss_signer_restore_{label}")


# The three cases differ only in the authoritative state: it cannot be read, it
# shows that another duty used leaf 42, or it shows that the backup is current.
for next_leaf, verdict, expected_leaf, label in (
    (None, REFUSE, None, "state_unavailable"),
    (SNAPSHOT_NEXT_LEAF + 1, RECONCILE, SNAPSHOT_NEXT_LEAF + 1, "state_ahead"),
    (SNAPSHOT_NEXT_LEAF, SIGN, SNAPSHOT_NEXT_LEAF, "state_current"),
):
    _template_xmss_signer_restore(next_leaf, verdict, expected_leaf, label)


# The authoritative state is behind the snapshot: one leaf behind (leaf 41 lost),
# or wiped back to a fresh counter. Each under both rules.
for next_leaf, label in ((SNAPSHOT_NEXT_LEAF - 1, "state_behind"), (0, "state_wiped")):
    _template_xmss_signer_restore(
        next_leaf, REFUSE, None, f"{label}_refuse_when_behind", REFUSE_WHEN_BEHIND
    )
    _template_xmss_signer_restore(
        next_leaf, RECONCILE, SNAPSHOT_NEXT_LEAF, f"{label}_take_highest", TAKE_HIGHEST
    )
