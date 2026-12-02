"""Internal byte-vector helper for process handles; RVAs 10024/11262.

This models the source resize primitive, not the 35D1140 collector route.
"""
from .primary_vm import PrimarySemanticUnavailable
from .primary_worker_consumer import _invoke

_MAX_SIZE = (1 << 63) - 1


def _resize(runtime, descriptor_address, target):
    memory = runtime.memory
    begin = memory.load(descriptor_address, 8)
    end = memory.load(descriptor_address + 8, 8)
    capacity_end = memory.load(descriptor_address + 16, 8)
    size = end - begin
    capacity = capacity_end - begin
    if not 0 <= target <= _MAX_SIZE:
        raise PrimarySemanticUnavailable('5440 byte vector requires original length exception')
    if target <= size:
        if target != size:
            memory.store(descriptor_address + 8, begin + target, 8, source='10024.byte_vector_shrink')
        return
    if target <= capacity:
        memory.write(end, bytes(target - size), source='1132A.byte_vector_zero_tail')
        memory.store(descriptor_address + 8, begin + target, 8, source='1132A.byte_vector_end')
        return
    recommended = _MAX_SIZE if capacity >= _MAX_SIZE // 2 else max(target, capacity * 2)
    replacement = _invoke(runtime, 0xB75000, recommended)
    memory.write(replacement + size, bytes(target - size), source='11394.byte_vector_zero_tail')
    if size:
        memory.write(replacement, memory.read(begin, size), source='113B4.byte_vector_copy')
    memory.store(descriptor_address, replacement, 8, source='113B4.byte_vector_begin')
    memory.store(descriptor_address + 8, replacement + target, 8, source='113B4.byte_vector_end')
    memory.store(descriptor_address + 16, replacement + recommended, 8, source='113B4.byte_vector_capacity')
    if begin:
        _invoke(runtime, 0xB75029, begin)
