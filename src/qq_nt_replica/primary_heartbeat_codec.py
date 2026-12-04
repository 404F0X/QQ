"""Pure QQ52230 M/W payload codecs; no runtime memory or task ownership.

Field names retain Source PB numbers where business semantics are unproved.
"""

from dataclasses import dataclass

from .errors import InputError, LibraryLimitError
from .wire import bytes_field, message, require_bytes, require_uint, u32_field


@dataclass(frozen=True)
class HeartbeatAggregate:
    """1C2F470 aggregate: DWORDs +8/+88, six length-preserving Strings."""

    f1: int = 0
    f2: bytes = b''
    f3: bytes = b''
    f4: bytes = b''
    f5: bytes = b''
    f6: bytes = b''
    f7: int = 0
    f8: bytes = b''


@dataclass(frozen=True)
class HeartbeatDescriptor:
    """1C2D3F0 descriptor fields, including the normalized task ID."""

    f1: int = 0
    f2: bytes = b''
    f3: bytes = b''


@dataclass(frozen=True)
class HeartbeatTaskRecord:
    """1C31810 record Strings +8/+20; no task-ID field is serialized."""

    f1: bytes = b''
    f2: bytes = b''


@dataclass(frozen=True)
class HeartbeatReply:
    response_string: bytes = b''
    descriptors: tuple[HeartbeatDescriptor, ...] = ()


@dataclass(frozen=True)
class HeartbeatParseResult:
    """Source status 100h means success; failures never publish partial fields."""

    status: int
    reply: HeartbeatReply | None = None


def encode_aggregate(aggregate: HeartbeatAggregate) -> bytes:
    """Serialize 1C2F470 fields in ascending order, omitting zero/empty."""
    if not isinstance(aggregate, HeartbeatAggregate):
        raise InputError('heartbeat requires an explicit HeartbeatAggregate')
    parts = []
    for number in range(1, 9):
        value = getattr(aggregate, f'f{number}')
        if number in (1, 7):
            require_uint(value, 32, f'aggregate f{number}')
            encoded = u32_field(number, value) if value else b''
        else:
            require_bytes(value, f'aggregate f{number}')
            encoded = bytes_field(number, value) if value else b''
        parts.append(encoded)
    return message(*parts)


def encode_heartbeat(aggregate: HeartbeatAggregate, task_counter: int, period: int) -> bytes:
    """1C36210 mode1: aggregate bytes, old task counter, current period."""
    require_uint(task_counter, 32, 'heartbeat task counter')
    require_uint(period, 32, 'heartbeat period')
    encoded = encode_aggregate(aggregate)
    return message(bytes_field(1, encoded) if encoded else b'',
                   u32_field(2, task_counter) if task_counter else b'',
                   u32_field(3, period) if period else b'')


def encode_task_record(record: HeartbeatTaskRecord) -> bytes:
    """1C31810 record encoding, omitting empty byteStrings."""
    if not isinstance(record, HeartbeatTaskRecord):
        raise InputError('task report requires explicit HeartbeatTaskRecord values')
    require_bytes(record.f1, 'task record f1')
    require_bytes(record.f2, 'task record f2')
    return message(bytes_field(1, record.f1) if record.f1 else b'',
                   bytes_field(2, record.f2) if record.f2 else b'')


def encode_task_report(aggregate: HeartbeatAggregate, response_value: bytes,
                       records: tuple[HeartbeatTaskRecord, ...] | list[HeartbeatTaskRecord]) -> bytes:
    """1C3F330 mode2: aggregate, opaque response value, repeated field10."""
    require_bytes(response_value, 'task report response value')
    if not isinstance(records, (tuple, list)):
        raise InputError('task report records require an ordered tuple or list')
    encoded = encode_aggregate(aggregate)
    parts = [bytes_field(1, encoded) if encoded else b'',
             bytes_field(2, response_value) if response_value else b'']
    for record in records:
        value = encode_task_record(record)
        if value:
            parts.append(bytes_field(10, value))
    return message(*parts)


def encode_task_ack(aggregate: HeartbeatAggregate, response_value: bytes) -> bytes:
    """1C3E950 mode3: aggregate and opaque response value, empty omitted."""
    require_bytes(response_value, 'task ack response value')
    encoded = encode_aggregate(aggregate)
    return message(bytes_field(1, encoded) if encoded else b'',
                   bytes_field(2, response_value) if response_value else b'')


def _read_varint(raw: bytes, cursor: int) -> tuple[bool, int, int]:
    """Source accumulator: ten bytes, modulo 64 bits, no minimality check."""
    value = 0
    for index in range(10):
        if cursor == len(raw):
            return False, value, cursor
        byte = raw[cursor]
        cursor += 1
        value = (value | ((byte & 0x7f) << (index * 7))) & 0xffffffffffffffff
        if byte < 0x80:
            return True, value, cursor
    return False, value, cursor


def _string_span(raw: bytes, cursor: int, value: int) -> tuple[bool, bytes, int]:
    count = value & 0xffffffff
    following = (cursor + count) & 0xffffffff
    if following > len(raw):
        return False, b'', cursor
    # 75CAD0 clamps its substring copy; the parser advances by the requested
    # DWORD, so a wrapped cursor can differ from the actual copied span.
    return True, raw[cursor:cursor + count], following


def _skip_unknown(raw: bytes, cursor: int, wire: int) -> int:
    # Other wire types consume only their tag, including fixed32/fixed64.
    if wire not in (0, 2):
        return cursor
    valid, value, cursor = _read_varint(raw, cursor)
    if valid and wire == 2:
        valid, ignored, following = _string_span(raw, cursor, value)
        if valid:
            return following
    # Truncated varints and failed length bounds are not parse errors here.
    return cursor


def _parse_descriptor(raw: bytes) -> tuple[int, HeartbeatDescriptor | None]:
    cursor, f1, f2, f3 = 0, 0, b'', b''
    visited = set()
    while cursor < len(raw):
        if cursor in visited:
            raise LibraryLimitError('nonterminating Source descriptor parser cycle')
        visited.add(cursor)
        valid, tag, cursor = _read_varint(raw, cursor)
        if not valid:
            return 0x102, None
        number = (tag >> 3) & 0xffffffff
        if number == 1:
            valid, value, cursor = _read_varint(raw, cursor)
            if not valid:
                return 0x150, None
            f1 = value & 0xffffffff
            if f1 >= 17:
                f1 = 0
        elif number in (2, 3):
            valid, value, cursor = _read_varint(raw, cursor)
            if not valid:
                return 0x150 + number, None
            valid, value, cursor = _string_span(raw, cursor, value)
            if not valid:
                return 0x150 + number, None
            if number == 2:
                f2 += value
            else:
                f3 += value
        else:
            cursor = _skip_unknown(raw, cursor, tag & 7)
    return 0x100, HeartbeatDescriptor(f1, f2, f3)


def parse_heartbeat_reply(payload: bytes) -> HeartbeatParseResult:
    """Parse 1C39B40/1C2D3F0 fields, publishing only a complete reply.

    Known fields deliberately ignore wire bits. Unknown fields preserve the
    Source skip behavior instead of enforcing a strict protobuf grammar.
    Repeated String fields append (75CAD0); repeated descriptor IDs replace.
    A wrapped cursor cycle raises LibraryLimitError, not a Source status.
    External callback error/pointer/empty-response guards belong to the caller.
    """
    require_bytes(payload, 'heartbeat reply')
    require_uint(len(payload), 32, 'heartbeat reply length')
    cursor, response, descriptors = 0, b'', []
    visited = set()
    while cursor < len(payload):
        if cursor in visited:
            raise LibraryLimitError('nonterminating Source heartbeat parser cycle')
        visited.add(cursor)
        valid, tag, cursor = _read_varint(payload, cursor)
        if not valid:
            return HeartbeatParseResult(0x102)
        number = (tag >> 3) & 0xffffffff
        if number == 1:
            valid, value, cursor = _read_varint(payload, cursor)
            if not valid:
                return HeartbeatParseResult(0x154)
            valid, value, cursor = _string_span(payload, cursor, value)
            if not valid:
                return HeartbeatParseResult(0x154)
            response += value
        elif number == 2:
            if cursor == len(payload):
                return HeartbeatParseResult(0x101)
            valid, value, cursor = _read_varint(payload, cursor)
            if not valid or not value & 0xffffffff:
                return HeartbeatParseResult(0x102)
            valid, value, cursor = _string_span(payload, cursor, value)
            if not valid:
                return HeartbeatParseResult(0x101)
            status, descriptor = _parse_descriptor(value)
            if status != 0x100:
                return HeartbeatParseResult(status)
            descriptors.append(descriptor)
        else:
            cursor = _skip_unknown(payload, cursor, tag & 7)
    return HeartbeatParseResult(0x100, HeartbeatReply(response, tuple(descriptors)))
