from dataclasses import dataclass

import pytest

from . import stark, xmss
from .test_xmss import LEAF_INDEX, MESSAGE, OTHER_PUBKEY, PUBKEY, SIGNATURE


@dataclass
class Statement:
    pubkeys: list
    message: bytes


@pytest.fixture(autouse=True)
def active_xmss():
    old_state = xmss.xmss_active
    xmss.xmss_active = True
    yield
    xmss.xmss_active = old_state


def test_verify_aggregates():
    statements = [
        Statement([PUBKEY], MESSAGE),
        Statement([PUBKEY, PUBKEY], MESSAGE),
    ]
    proof = stark.ProveAggregates(statements, [[SIGNATURE], [SIGNATURE, SIGNATURE]])
    assert stark.VerifyAggregates(statements, proof)


def test_verify_merged_proofs():
    statement_1 = Statement([PUBKEY], MESSAGE)
    statement_2 = Statement([PUBKEY, PUBKEY], MESSAGE)
    proof_1 = stark.ProveAggregates([statement_1], [[SIGNATURE]])
    proof_2 = stark.ProveAggregates([statement_2], [[SIGNATURE, SIGNATURE]])
    proof = stark.MergeProofs([proof_1, proof_2])
    assert stark.VerifyAggregates([statement_1, statement_2], proof)
    assert not stark.VerifyAggregates([statement_2, statement_1], stark.MergeProofs([proof_1]))


def test_verify_aggregates_empty():
    assert stark.VerifyAggregates([], stark.ProveAggregates([], []))


def test_verify_aggregates_wrong_pubkey():
    statements = [Statement([OTHER_PUBKEY], MESSAGE)]
    proof = stark.ProveAggregates(statements, [[SIGNATURE]])
    assert not stark.VerifyAggregates(statements, proof)


def test_verify_aggregates_missing_signature():
    statements = [
        Statement([PUBKEY], MESSAGE),
        Statement([PUBKEY], MESSAGE),
    ]
    proof = stark.ProveAggregates(statements[:1], [[SIGNATURE]])
    assert not stark.VerifyAggregates(statements, proof)


def test_verify_aggregates_trailing_bytes():
    statements = [Statement([PUBKEY], MESSAGE)]
    proof = stark.ProveAggregates(statements, [[SIGNATURE]]) + b"\x00"
    assert not stark.VerifyAggregates(statements, proof)


def test_verify_aggregates_signatures_at_any_leaf():
    # A proof does not bind the leaf index, so one statement accepts
    # signatures made at different leaves, none of them the KAT's.
    pubkey = xmss.SkToPk(7)
    signatures = [xmss.Sign(7, leaf, MESSAGE) for leaf in (0, 1, 5)]
    assert len({xmss.GetLeafIndex(signature) for signature in signatures}) == 3
    statements = [Statement([pubkey] * 3, MESSAGE)]
    assert stark.VerifyAggregates(statements, stark.ProveAggregates(statements, [signatures]))


def test_verify_aggregates_changed_leaf_index():
    # The leaf index is read from the signature, and the signature must
    # verify at that leaf: rewriting the index in place makes it fail.
    leaf_bytes = (LEAF_INDEX + 1).to_bytes(xmss.LEAF_INDEX_SIZE, "little")
    changed = leaf_bytes + SIGNATURE[xmss.LEAF_INDEX_SIZE :]
    assert xmss.GetLeafIndex(changed) == LEAF_INDEX + 1
    statements = [Statement([PUBKEY], MESSAGE)]
    assert not stark.VerifyAggregates(statements, stark.ProveAggregates(statements, [[changed]]))


def test_verify_aggregates_any_leaf_wrong_message():
    # Accepting any leaf does not relax the message.
    signature = xmss.Sign(7, 5, MESSAGE)
    other_message = bytes(byte ^ 0xFF for byte in MESSAGE)
    statements = [Statement([xmss.SkToPk(7)], other_message)]
    assert not stark.VerifyAggregates(statements, stark.ProveAggregates(statements, [[signature]]))


def test_inactive_stubs():
    xmss.xmss_active = False
    assert stark.ProveAggregates([], []) == stark.STUB_PROOF
    assert stark.MergeProofs([]) == stark.STUB_PROOF
    statements = [Statement([OTHER_PUBKEY], MESSAGE)]
    assert stark.VerifyAggregates(statements, b"")
