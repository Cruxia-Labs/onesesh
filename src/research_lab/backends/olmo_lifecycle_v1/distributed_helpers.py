"""Exact partition/finite helpers; no historical dispatcher imports."""
import torch
import torch.distributed as dist

def assert_finite_collective(value, *, group=None):
    bad = (~torch.isfinite(value.detach())).any().to(dtype=torch.int64)
    if dist.is_available() and dist.is_initialized():
        dist.all_reduce(bad, op=dist.ReduceOp.MAX, group=group)
    if bad.item():
        raise FloatingPointError('nonfinite objective on at least one rank; abort update')


def partition_update(task_ids, world_size):
    """Stable partition, no duplicated/padded examples. Schedule equal forwards."""
    if (type(world_size) is not int or world_size not in (1, 2)
            or not isinstance(task_ids, (list, tuple)) or not task_ids
            or any(type(t) is not str or not t for t in task_ids)
            or len(set(task_ids)) != len(task_ids)
            or len(task_ids) % world_size):
        raise ValueError('unique tasks and complete aligned global batch required')
    return tuple(tuple(task_ids[r::world_size]) for r in range(world_size))
