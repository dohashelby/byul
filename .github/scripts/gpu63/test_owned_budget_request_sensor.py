from collections import defaultdict
from dataclasses import dataclass
from types import SimpleNamespace

from owned_budget_request_sensor import block_changes, snapshot, weak_block_counts


class Pool:
    pass


@dataclass(slots=True)
class Block:
    block_id: int
    ref_cnt: int
    pool: Pool
    is_null: bool = False


def test_lookup_never_creates_an_entry_and_deduplicates_the_same_physical_pool_reference():
    pool = Pool()
    block = Block(1, 1, pool)
    pool.blocks = [Block(0, 0, pool, is_null=True), block]
    mapping = defaultdict(list, {'known': [block, pool.blocks[0]]})
    first_group = SimpleNamespace(req_to_blocks=mapping)
    other_group = SimpleNamespace(req_to_blocks={'known': [block]})
    manager = SimpleNamespace(coordinator=SimpleNamespace(single_type_managers=(first_group, other_group)))
    assert snapshot(manager, 'missing') == [[], []] and 'missing' not in mapping
    watches = weak_block_counts(snapshot(manager, 'known'))
    assert len(watches) == 1
    block.ref_cnt = 0
    assert block_changes(watches) == [{'before_refcount': 1, 'after_refcount': 0}]
    pool.blocks[1] = Block(1, 0, pool)
    assert block_changes(watches) == [{'before_refcount': 1, 'after_refcount': None}]
