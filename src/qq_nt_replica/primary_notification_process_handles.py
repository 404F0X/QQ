"""Internal byte-vector helper for process handles; RVAs 10024/11262.

This models the source resize primitive, not the 35D1140 collector route.
"""
from .primary_vm import PrimarySemanticUnavailable
from .primary_worker_consumer import _invoke

_MAX_SIZE = (1 << 63) - 1


def install_image(memory, base):
    # Fixed52230 .data virtual zero tail; only the fresh-image chain installs it.
    address = base + 0x6D891D0
    if any(r.address < address + 16 and address < r.address + len(r.data)
           for r in memory._region_snapshot()):
        raise InputError('process handle target image slots overlap an existing region')
    memory.map(address, bytearray(16), name='fixed52230 process handle target zero tail', initialized=True)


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
    with _cleanup_scope() as cleanup:
        cleanup.callback(memory.unmap, descriptor)
        buffer = _invoke(runtime, 0xB75000, 4096)
        memory.store(descriptor, buffer, 8, source='object_query.owned_begin')
        cleanup.callback(lambda: _invoke(runtime, 0xB75029, memory.load(descriptor, 8)))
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
        return out



def _object_type(runtime, out, handle):
    """35D0E00: fresh caller-owned wide String24, borrowed handle."""
    return _object_string(runtime, out, handle, 2)


def _object_name(runtime, out, handle):
    """35D0FA0: fresh caller-owned wide String24, borrowed handle."""
    return _object_string(runtime, out, handle, 1)


from .primary_logger import _Tree

# 35CD280 search order, folded from fixed source literal bytes and dispatcher.
_PATH_NEEDLES = ((92, 110, 116, 95, 113, 113, 92), (92, 87, 105, 110, 100, 111, 119, 115, 92), (92, 77, 105, 99, 114, 111, 115, 111, 102, 116, 92), (92, 87, 105, 110, 100, 111, 119, 115, 65, 112, 112, 115, 92), (92, 65, 112, 112, 68, 97, 116, 97, 92, 82, 111, 97, 109, 105, 110, 103, 92, 81, 81, 92), (92, 68, 97, 119, 110, 87, 101, 98, 71, 80, 85, 67, 97, 99, 104, 101, 92), (92, 81, 81, 78, 84, 92, 118, 101, 114, 115, 105, 111, 110, 115, 92), (92, 84, 101, 110, 99, 101, 110, 116, 92, 81, 81, 78, 84), (92, 83, 111, 103, 111, 117, 80, 89, 92), (92, 83, 111, 103, 111, 117, 73, 110, 112, 117, 116, 92, 67, 111, 109, 112, 111, 110, 101, 110, 116, 115, 92), (92, 68, 101, 118, 105, 99, 101, 92, 78, 97, 109, 101, 100, 80, 105, 112, 101, 92, 109, 111, 106, 111, 46), (92, 68, 101, 118, 105, 99, 101, 92, 78, 97, 109, 101, 100, 80, 105, 112, 101, 92, 119, 107, 115, 115, 118, 99), (92, 68, 101, 118, 105, 99, 101, 92, 78, 97, 109, 101, 100, 80, 105, 112, 101, 92, 85, 73, 65, 95, 80, 73, 80, 69, 95), (92, 68, 101, 118, 105, 99, 101, 92, 78, 97, 109, 101, 100, 80, 105, 112, 101, 92, 117, 118, 92), (92, 83, 101, 115, 115, 105, 111, 110, 115, 92, 49, 92, 66, 97, 115, 101, 78, 97, 109, 101, 100, 79, 98, 106, 101, 99, 116, 115), (92, 68, 101, 118, 105, 99, 101, 92, 68, 68, 57, 65, 68, 65, 65, 65, 45, 50, 53, 56, 53, 45, 52, 49, 67, 53, 45, 57, 56, 52, 55, 45, 50, 56, 65, 49, 57, 66, 65, 57, 70, 51, 52, 52), (92, 81, 81, 78, 84, 92, 98, 101, 97, 99, 111, 110, 95, 114, 101, 112, 111, 114, 116, 46, 108, 111, 103), (92, 68, 101, 118, 105, 99, 101, 92, 78, 97, 109, 101, 100, 80, 105, 112, 101, 92, 115, 111, 103, 111, 117, 67, 108, 111, 117, 100, 73, 109, 101, 65, 103, 101, 110, 116, 80, 105, 112, 101), (92, 84, 101, 110, 99, 101, 110, 116, 92, 81, 81, 80, 105, 110, 121, 105, 110, 92, 70, 97, 99, 101, 73, 109, 97, 103, 101, 92))


def _wide_units(runtime, address):
    memory = runtime.memory
    long = memory.load(address, 1) & 1
    length = memory.load(address + 8, 8) if long else memory.load(address, 1) >> 1
    pointer = memory.load(address + 16, 8) if long else address + 2
    return tuple(memory.load(pointer + 2 * i, 2) for i in range(length))


def _path_predicate(runtime, address):
    units = _wide_units(runtime, address)
    for needle in _PATH_NEEDLES:
        if any(units[i:i + len(needle)] == needle for i in range(len(units) - len(needle) + 1)):
            return False
    return True


class _WideTree(_Tree):
    """6FE07C upper-owned wide set; borrowed valid tree24 descriptor."""
    def insert_wide(self, address):
        units = _wide_units(self.runtime, address)
        parent = slot = self.address + 8
        node = self.load(slot)
        while node:
            present = _wide_units(self.runtime, node + 32)
            if units == present:
                return node, False
            parent, slot = node, node + (0 if units < present else 8)
            node = self.load(slot)
        node = _invoke(self.runtime, 0xB75000, 56)
        payload = b''.join(unit.to_bytes(2, 'little') for unit in units)
        _write_wide(self.runtime, node + 32, payload, len(payload))
        self.memory.write(node, bytes(16), source='42FC.wide_tree_children')
        self.store(node, 16, parent)
        self.store(slot, 0, node)
        begin = self.load(self.address)
        left = self.load(begin)
        if left:
            self.store(self.address, 0, left)
        self.balance(self.load(self.address, 8), node)
        self.store(self.address, 16, self.load(self.address, 16) + 1)
        return node, True

    def destroy_nodes(self):
        # 461C leaves descriptor reset to its caller; only owned nodes die here.
        pending = [(self.load(self.address, 8), False)]
        while pending:
            node, visited = pending.pop()
            if not node:
                continue
            if visited:
                _destroy_wide(self.runtime, node + 32)
                _invoke(self.runtime, 0xB75029, node)
            else:
                pending.extend(((node, True), (self.load(node, 8), False), (self.load(node), False)))


@dataclass(frozen=True)
class ProcessQueryRequest:
    target: int
    process: int
    information_class: int
    buffer: int
    size: int
    preimage: bytes
    returned_length: int


@dataclass(frozen=True)
class ProcessQueryResult:
    status: int
    returned_length: int
    afterbytes: bytes


@dataclass(frozen=True)
class HandleAPIRequest:
    name: str
    arguments: tuple


@dataclass(frozen=True)
class HandleAPIResult:
    value: int
    output: bytes = b''


def _handle_api(runtime, name, *arguments):
    observer = getattr(runtime, 'notification_process_handle_observations', None)
    if observer is None:
        raise PrimarySemanticUnavailable('process handle API observations are missing')
    result = observer.api(runtime, HandleAPIRequest(name, arguments))
    if (type(result) is not HandleAPIResult or type(result.value) is not int or
            type(result.output) is not bytes or not 0 <= result.value <= (1 << 64) - 1 or result.output):
        raise InputError('invalid process handle API reply')
    return result


def _query_process(runtime, process, buffer, size, returned):
    observer = getattr(runtime, 'notification_process_handle_observations', None)
    if observer is None:
        raise PrimarySemanticUnavailable('process handle query observations are missing')
    request = ProcessQueryRequest(runtime.memory.load(runtime.image_base + 0x6D891D0, 8),
                                  process, 0x33, buffer, size, runtime.memory.read(buffer, size), returned)
    result = observer.query_process(runtime, request)
    if (type(result) is not ProcessQueryResult or type(result.status) is not int or
            not 0 <= result.status <= 0xFFFFFFFF or type(result.returned_length) is not int or
            not 0 <= result.returned_length <= 0xFFFFFFFF or
            type(result.afterbytes) is not bytes or len(result.afterbytes) != size):
        raise InputError('invalid raw process handle query reply')
    runtime.memory.write(buffer, result.afterbytes, source='NtQueryInformationProcess.raw_afterbytes')
    return result.status, result.returned_length



def _collect(runtime, out):
    """35D1140 reference algorithm; physical worker authority is bound separately."""
    from .primary_logger import _String
    from .primary_notification_collectors import wide_to_utf8
    from .primary_notification_vectors import lower_byte
    memory = runtime.memory
    module = _handle_api(runtime, 'GetModuleHandleW', 'ntdll.dll').value
    if module:
        process_target = _handle_api(runtime, 'GetProcAddress', module, 'NtQueryInformationProcess').value
        memory.store(runtime.image_base + 0x6D891D0, process_target, 8, source='35D1140.process_query_target')
        object_target = _handle_api(runtime, 'GetProcAddress', module, 'NtQueryObject').value
        memory.store(runtime.image_base + 0x6D891D8, object_target, 8, source='35D1140.object_query_target')
    else:
        process_target = object_target = 0
    if not process_target or not object_target:
        _handle_log(runtime, 0x175, 'init')
        _String.construct(runtime, b'init error').write_to(out)
        return out
    frame, _ = _frame(runtime, 168, '35D1140.process_handles_frame')
    with _cleanup_scope() as cleanup:
        cleanup.callback(memory.unmap, frame)
        descriptor, tree_address = frame, frame + 24
        type_out, name_out, narrow_out = frame + 48, frame + 72, frame + 96
        first_clone, lowered_clone = frame + 120, frame + 144
        memory.write(tree_address, bytes(24), source='35D1140.empty_tree')
        memory.store(tree_address, tree_address + 8, 8, source='35D1140.tree_begin')
        tree = _WideTree(runtime, tree_address)
        cleanup.callback(tree.destroy_nodes)
        buffer = _invoke(runtime, 0xB75000, 0x4000)
        memory.store(descriptor, buffer, 8, source='35D1140.owned_begin')
        cleanup.callback(lambda: _invoke(runtime, 0xB75029, memory.load(descriptor, 8)))
        memory.write(buffer, bytes(0x4000), source='35D1140.query_zero')
        for offset, value in ((0, buffer), (8, buffer + 0x4000), (16, buffer + 0x4000)):
            memory.store(descriptor + offset, value, 8, source='35D1140.query_vector')
        process = _handle_api(runtime, 'GetCurrentProcess').value
        returned = 0
        query_size = 0x4000
        for attempt in (1, 2):
            _handle_log(runtime, 0x188, 'times', attempt, query_size)
            status, returned = _query_process(runtime, process, buffer, query_size, returned)
            if status != 0xC0000004:
                break
            query_size = (returned + 0x1000) & 0xFFFFFFFF
            _resize(runtime, descriptor, query_size)
            buffer = memory.load(descriptor, 8)
        if status >= 0x80000000:
            _handle_log(runtime, 0x193, 'error', status)
            result = b'error status: ' + str(status - (1 << 32)).encode('ascii')
        else:
            size = memory.load(descriptor + 8, 8) - buffer
            if size < 16:
                raise InputError('process handle header exceeds returned query backing')
            count = memory.load(buffer, 8)
            if count > max(0, size - 16) // 40:
                raise InputError('process handle count exceeds returned query backing')
            for index in range(count):
                handle = memory.load(buffer + 16 + index * 40, 8)
                with _cleanup_scope() as type_cleanup:
                    _object_type(runtime, type_out, handle)
                    type_cleanup.callback(_destroy_wide, runtime, type_out)
                    kind = _wide_units(runtime, type_out)
                if kind not in (tuple(map(ord, 'File')), tuple(map(ord, 'Directory'))):
                    continue
                with _cleanup_scope() as name_cleanup:
                    _object_name(runtime, name_out, handle)
                    name_cleanup.callback(_destroy_wide, runtime, name_out)
                    units = _wide_units(runtime, name_out)
                    payload = b''.join(unit.to_bytes(2, 'little') for unit in units)
                    _write_wide(runtime, first_clone, payload, len(payload))
                    name_cleanup.callback(_destroy_wide, runtime, first_clone)
                    _write_wide(runtime, lowered_clone, payload, len(payload))
                    name_cleanup.callback(_destroy_wide, runtime, lowered_clone)
                    lowered = tuple(lower_byte(runtime, unit) for unit in units)
                    pointer = memory.load(lowered_clone + 16, 8) if memory.load(lowered_clone, 1) & 1 else lowered_clone + 2
                    for position, unit in enumerate(lowered):
                        memory.store(pointer + position * 2, unit, 2, source='35D1140.lower_name_unit')
                    hit = any(any(lowered[i:i + len(needle)] == needle for i in range(len(lowered) - len(needle) + 1))
                              for needle in (tuple(map(ord, word)) for word in ('liteloader', 'llone', 'lltwo', 'napcat', 'llrobot', 'qqbot', 'llbot')))
                    if hit:
                        claim = runtime.__dict__.get('_notification_process_claim')
                        if claim is None:
                            _invoke(runtime, 0x1BF75A0, 1, 21, 1, 0)
                            _invoke(runtime, 0x1BF8090, 1, 21, 1, 0)
                        else:
                            with claim.hit((name_out, units)):
                                for setting_rva in (0x1BF75A0, 0x1BF8090):
                                    with claim.step(setting_rva):
                                        _invoke(runtime, setting_rva, 1, 21, 1, 0)
                    if hit or (len(units) >= 21 and _path_predicate(runtime, name_out)):
                        tree.insert_wide(name_out)
            items = []
            for node in tree.nodes():
                wide_to_utf8(runtime, narrow_out, node + 32)
                value = _String.read(runtime, narrow_out)
                items.append(b'"' + value.value() + b'"')
                value.destroy()
            result = b','.join(items).replace(b'|', b'-')
        _String.construct(runtime, result).write_to(out)
        return out



def _handle_log(runtime, line, kind, *arguments):
    from .primary_logger import log
    templates = {'times': b'times %d: %d', 'init': b'init error', 'error': b'error status: %x'}
    log(runtime, b'R:\\devops\\workspace\\p-824b74756ad64e12838601ccde6ecefb\\platforms\\Windows\\libsecxx\\envinfo\\detecthandle.cpp',
        line, templates[kind], b'[FGESDK]', 1, *arguments)


from contextlib import contextmanager
from threading import get_ident
import sys
from .primary_request_audit_scope import _RequestAuditClaim
from .primary_notification_handoff_audit import _NotificationHandoffAuditClaim


class _ProcessSourceClaim(_RequestAuditClaim):
    _arguments = (1, 21, 1, 0)
    _seed_flag = 0
    setting = _NotificationHandoffAuditClaim.setting
    program = _NotificationHandoffAuditClaim.program

    def __init__(self, runtime, scope, source):
        self.runtime, self.scope, self.source = runtime, scope, source
        self.owner = scope.notification_owner
        self.thread, self.serial, self.lease = get_ident(), self.owner.serial, self.owner.lease
        self.active = True
        self.stage = 'created'
        self.status_completed = self.material_used = False
        self.status_wrapper_seen = self.material_wrapper_completed = False
        self.material_wrapper = None
        self.write_start = None
        self.current_name = None
        self.observer = None
        self.parent = None

    def valid(self):
        from .primary_notification_paired_collect import collect as paired
        frame = sys._getframe(1)
        while frame is not None and frame is not self.source:
            frame = frame.f_back
        return (self.active and frame is self.source and self.source.f_code in
                (collect.__code__, paired.__code__) and self.source.f_locals.get('runtime') is self.runtime and
                get_ident() == self.thread and self.scope._valid_notification() and
                self.owner is self.scope.notification_owner and self.owner.serial == self.serial and
                self.owner.lease is self.lease and self.owner.valid() and
                self.runtime.__dict__.get('_primary_direct_scope') is self.scope and
                self.runtime.__dict__.get('_notification_process_claim') is self and
                self.scope._request_audit is self)

    @contextmanager
    def hit(self, name):
        self.require()
        if self.current_name is not None or self.stage not in ('created', 'complete'):
            raise PrimarySemanticUnavailable('process name setting pair is already active')
        frame = sys._getframe(2)
        if (frame.f_code is not _collect.__code__ or frame.f_locals.get('runtime') is not self.runtime or
                frame.f_locals.get('name_out') != name[0] or frame.f_locals.get('units') != name[1] or
                not frame.f_locals.get('hit') or _wide_units(self.runtime, name[0]) != name[1]):
            raise PrimarySemanticUnavailable('process setting lacks its consumed original name')
        self.current_name = name
        self.stage = 'created'
        self.status_completed = self.material_used = False
        self.status_wrapper_seen = self.material_wrapper_completed = False
        self.material_wrapper = None
        try:
            yield self
            self.require()
            if self.stage != 'complete' or not self.material_wrapper_completed:
                raise PrimarySemanticUnavailable('process name setting pair is incomplete')
        finally:
            self.current_name = None


@contextmanager
def _process_window(runtime):
    if runtime.primary_backend != 'direct':
        yield None
        return
    prior = runtime.__dict__.get('_notification_process_claim')
    if prior is not None:
        if type(prior) is not _ProcessSourceClaim or not prior.valid():
            raise PrimarySemanticUnavailable('process source claim is stale')
        yield prior
        return
    scope = runtime.__dict__.get('_primary_direct_scope')
    source = sys._getframe(2)
    if (scope is None or not scope._valid_notification() or scope._request_audit is not None or
            scope._caller is not None or scope._status_host is not None or scope._audit is not None or runtime._program_calls):
        raise PrimarySemanticUnavailable('process collection requires its genuine notification scope')
    from .primary_notification_paired_collect import collect as paired
    if source.f_code is paired.__code__:
        from .primary_device_notification_worker import _first_prefix
        caller = source.f_back
        while caller is not None and caller.f_code is not _first_prefix.__code__:
            caller = caller.f_back
        if caller is None or caller.f_locals.get('runtime') is not runtime:
            raise PrimarySemanticUnavailable('paired process collection lacks original first-prefix source')
    claim = _ProcessSourceClaim(runtime, scope, source)
    runtime._notification_process_claim = claim
    scope._request_audit = claim
    try:
        claim.require()
        parent = runtime.notification_environment_observations
        claim.parent = parent
        claim.parent_session, claim.parent_binding = parent._session, parent._binding
        if runtime.__dict__.get('notification_process_handle_observations') is not None:
            raise PrimarySemanticUnavailable('process observations slot is already occupied')
        observer = parent.process_handles_environment(runtime, claim)
        claim.observer = observer
        runtime.notification_process_handle_observations = observer
        yield claim
    finally:
        primary = sys.exception()
        try:
            if claim.observer is not None:
                claim.parent.release_process_handles_environment(claim.observer)
                if runtime.__dict__.get('notification_process_handle_observations') is claim.observer:
                    del runtime.notification_process_handle_observations
                else:
                    raise PrimarySemanticUnavailable('process observations ownership changed')
        except BaseException as cleanup:
            if primary is None:
                raise
            primary.add_note('process delegate cleanup failed: ' + repr(cleanup))
        finally:
            claim.active = False
            if scope._request_audit is claim:
                scope._request_audit = None
            if runtime.__dict__.get('_notification_process_claim') is claim:
                del runtime._notification_process_claim


def collect(runtime, out):
    with _process_window(runtime):
        return _collect(runtime, out)


@contextmanager
def _cleanup_scope():
    from contextlib import ExitStack
    stack = ExitStack()
    try:
        yield stack
    except BaseException as primary:
        try:
            stack.close()
        except BaseException as cleanup:
            raise primary from cleanup
        raise
    else:
        stack.close()
