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


from dataclasses import dataclass
from .errors import InputError
from .primary_worker_response import _frame


@dataclass(frozen=True)
class ObjectQueryRequest:
    target: int
    handle: int
    information_class: int
    buffer: int
    size: int
    preimage: bytes
    returned_length: int


@dataclass(frozen=True)
class ObjectQueryResult:
    status: int
    returned_length: int
    afterbytes: bytes
    guest_writes: tuple = ()


def _query_object(runtime, handle, information_class, buffer, size, returned_length):
    observer = getattr(runtime, 'notification_process_handle_observations', None)
    if observer is None:
        raise PrimarySemanticUnavailable('NtQueryObject observations are missing')
    request = ObjectQueryRequest(runtime.memory.load(runtime.image_base + 0x6D891D8, 8),
                                 handle, information_class, buffer, size,
                                 runtime.memory.read(buffer, size), returned_length)
    result = observer.query_object(runtime, request)
    if (type(result) is not ObjectQueryResult or type(result.status) is not int or
            not 0 <= result.status <= 0xFFFFFFFF or type(result.returned_length) is not int or
            not 0 <= result.returned_length <= 0xFFFFFFFF or
            type(result.afterbytes) is not bytes or len(result.afterbytes) != size):
        raise InputError('invalid raw NtQueryObject result')
    # The complete snapshot is the only permitted memory effect. Native payloads
    # must be relocated into this same query backing before entering this boundary.
    if result.guest_writes:
        raise PrimarySemanticUnavailable('external NtQueryObject guest effects are unsupported')
    if result.status < 0x80000000:
        if size < 16:
            raise PrimarySemanticUnavailable('NtQueryObject header is outside query backing')
        length = int.from_bytes(result.afterbytes[:2], 'little') >> 1
        pointer = int.from_bytes(result.afterbytes[8:16], 'little')
        if pointer and length and not (buffer <= pointer and pointer + length * 2 <= buffer + size):
            raise PrimarySemanticUnavailable('NtQueryObject payload is outside query backing')
    runtime.memory.write(buffer, result.afterbytes, source='NtQueryObject.raw_afterbytes')
    return result.status, result.returned_length


def _write_wide(runtime, out, payload, byte_length):
    memory = runtime.memory
    chars = byte_length >> 1
    payload = payload[:chars * 2]
    if byte_length < 22:
        memory.write(out, bytes((chars * 2, 0)) + payload + bytes(22 - len(payload)),
                     source='object_query.short_wide')
    else:
        capacity = (chars + 8) & ~7
        pointer = _invoke(runtime, 0xB75000, capacity * 2)
        memory.write(pointer, payload + b'\0\0', source='object_query.long_wide_payload')
        memory.store(out, capacity | 1, 8, source='object_query.long_wide_capacity')
        memory.store(out + 8, chars, 8, source='object_query.long_wide_length')
        memory.store(out + 16, pointer, 8, source='object_query.long_wide_pointer')


def _destroy_wide(runtime, address):
    if runtime.memory.load(address, 1) & 1:
        _invoke(runtime, 0xB75029, runtime.memory.load(address + 16, 8))


def _object_string(runtime, out, handle, information_class):
    memory = runtime.memory
    descriptor, _ = _frame(runtime, 24, 'object_query.byte_vector')
    buffer = _invoke(runtime, 0xB75000, 4096)
    memory.write(buffer, bytes(4096), source='object_query.initial_zero')
    for offset, value in ((0, buffer), (8, buffer + 4096), (16, buffer + 4096)):
        memory.store(descriptor + offset, value, 8, source='object_query.initial_vector')
    status, returned = _query_object(runtime, handle, information_class, buffer, 4096, 0)
    if status == 0xC0000004:
        _resize(runtime, descriptor, returned)
        buffer = memory.load(descriptor, 8)
        status, returned = _query_object(runtime, handle, information_class, buffer, returned, returned)
    payload = b''
    length = 0
    if status < 0x80000000:
        length = memory.load(buffer, 2)
        pointer = memory.load(buffer + 8, 8)
        if pointer:
            payload = memory.read(pointer, (length >> 1) * 2) if length >> 1 else b''
        elif information_class == 2:
            payload = '<Unknown>'.encode('utf-16-le'); length = len(payload)
        else:
            length = 0
    elif information_class == 2:
        payload = '<Unknown>'.encode('utf-16-le'); length = len(payload)
    _write_wide(runtime, out, payload, length)
    _invoke(runtime, 0xB75029, memory.load(descriptor, 8))
    memory.unmap(descriptor)
    return out


def _object_type(runtime, out, handle):
    """35D0E00: fresh caller-owned wide String24, borrowed handle."""
    return _object_string(runtime, out, handle, 2)


def _object_name(runtime, out, handle):
    """35D0FA0: fresh caller-owned wide String24, borrowed handle."""
    return _object_string(runtime, out, handle, 1)
