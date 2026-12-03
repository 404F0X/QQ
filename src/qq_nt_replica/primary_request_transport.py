from dataclasses import dataclass
import hashlib

from .errors import InputError
from .primary_logger import _String, _Tree, feature
from .primary_vm import PrimaryProgramLimit, PrimarySemanticUnavailable
from .primary_worker_consumer import _invoke, _logger, _zero_string
from .primary_worker_response import _assign, _frame


_U64 = (1 << 64) - 1
_COMMANDS = (b'trpc.o3.ecdh_access.EcdhAccess.SsoSecureAccess',
             b'trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey',
             b'trpc.o3.ecdh_access.EcdhAccess.SsoSecureA2Access',
             b'trpc.o3.ecdh_access.EcdhAccess.SsoSecureA2Establish')


@dataclass(frozen=True, repr=False, eq=False)
class PendingRequestSnapshot:
    command: bytes
    body: bytes
    sdk_sequence: int
    tag: bytes
    request_selector: bytes
    _owner: object
    _runtime: object
    _epoch: object
    _binding: object
    _receiver: int
    _control: int
    _node: int
    _record: int
    _callback: int
    _regions: tuple
    _domain: str
    _producer: object
    _service: object
    _registrar: object
    _callback_value: tuple
    _device_backing: tuple
    _device_trace: tuple

    def __post_init__(self):
        import sys
        if sys._getframe(2).f_code is not capture_pending_request.__code__:
            raise InputError('normal request snapshot requires its actual pending Source sender')

    def __reduce_ex__(self, protocol):
        raise TypeError('normal pending request snapshots are RAM-only')

    def validate(self, owner):
        """Recheck live ownership; the sender's outgoing buffer may be gone."""
        from .primary_feature4_worker import HeartbeatScheduler
        runtime = self._runtime
        scheduler = getattr(runtime, '_feature4_scheduler', None)
        if (owner is not self._owner or
                owner._signer.runtime is not runtime or runtime._shared_locale_source_epoch is not self._epoch or
                runtime.request_transport is not self._binding):
            raise InputError('normal pending request original owner/runtime/epoch changed')
        owner._check_owner()
        if self._domain == 'heartbeat':
            if type(scheduler) is not HeartbeatScheduler or scheduler.owner is not owner:
                raise InputError('normal pending request heartbeat owner changed')
            scheduler.validate()
        elif self._domain == 'online':
            from .primary_caller_queue import _online_idle
            _online_idle(self._producer, owner)
        elif self._domain == 'device':
            from .primary_device_request import _completed_sender
            row, state, grant, node = self._device_trace
            if (owner._threads is not self._service or owner._registrar is not self._registrar or
                    self._producer.row is not row or self._producer.state is not state or
                    self._producer.grant is not grant or self._producer.node != node):
                raise InputError('normal pending request device service changed')
            _completed_sender(self._producer, owner)
        else:
            raise InputError('normal pending request unknown producer domain')
        memory, base = runtime.memory, runtime.image_base
        if (memory.load(base + 0x6751AB8 + 8, 8) != self._receiver or
                memory.load(base + 0x6751AB8 + 16, 8) != self._control or self._receiver != self._control + 24):
            raise InputError('normal pending request Source receiver changed')
        signed = self.sdk_sequence - (1 << 64) if self.sdk_sequence >> 63 else self.sdk_sequence
        node = _Map(runtime, base + 0x6751AB8 + 24).find(signed)
        if node != self._node or not node:
            raise InputError('normal pending request is no longer outstanding')
        for address, region, size, backing in self._regions:
            actual, offset = memory._span(address, size)
            if (actual is not region or offset or region.address != address or
                    region.data is not backing or len(region.data) != size):
                raise InputError('normal pending request original allocation backing changed')
        if (memory.load(node + 40, 8) != self._record + 24 or memory.load(node + 48, 8) != self._record or
                memory.load(self._record + 128, 8) != self.sdk_sequence or
                memory.load(self._record + 168, 8) != self._callback or
                _String.read(runtime, self._record + 24).value() != self.tag or
                _String.read(runtime, self._record + 48).value() != self.command or
                _String.read(runtime, self._record + 72).value() != self.request_selector):
            raise InputError('normal pending request record/callback/selector changed')
        if self._domain == 'heartbeat':
            if (memory.load(self._callback, 8) != base + 0x414A078 or
                    memory.load(base + 0x414A078 + 40, 8) != base + 0x1C40940 or
                    self._callback not in scheduler.callbacks):
                raise InputError('normal pending request heartbeat callback changed')
        elif self._domain == 'online':
            value, ignored = _online_callback_state(runtime, self._callback)
            if value != self._callback_value:
                raise InputError('normal pending online callback or captured records changed')
        else:
            device, value, stamp = self._callback_value
            original, original_offset, span, backing = self._device_backing
            region, offset = memory._span(device, span)
            if (memory.load(self._callback, 8) != base + 0x3FD7188 or
                    memory.load(base + 0x3FD7188 + 16, 8) != base + 0xBDC970 or
                    memory.load(base + 0x3FD7188 + 40, 8) != base + 0xBDCA30 or
                    memory.load(self._callback + 8, 8) != device or
                    device != base + 0x6751840 or
                    _String.read(runtime, self._callback + 16).value() != value or
                    memory.load(self._callback + 40, 8) != stamp or
                    region is not original or offset != original_offset or region.data is not backing):
                raise InputError('normal pending request device callback/backing changed')
        return self



def _online_callback_state(runtime, callback):
    from .primary_caller_queue import _nodes, _columns
    m, base = runtime.memory, runtime.image_base
    if (m.load(callback,8)!=base+0x414B5E8 or
            m.load(base+0x414B5E8+40,8)!=base+0x1D029C0):
        raise InputError('normal online callback has a foreign target')
    regions = []
    def retain(address,size):
        region, offset = m._span(address,size)
        if offset or region.address!=address or len(region.data)!=size:
            raise InputError('normal online callback requires its original allocation')
        regions.append((address,region,size,region.data))
    retain(callback,48)
    manager=m.load(callback+8,8)
    manager_region,manager_offset=m._span(manager,1)
    regions.append((manager_region.address,manager_region,len(manager_region.data),manager_region.data))
    values=[]
    for node in _nodes(runtime,callback+16):
        retain(node,56)
        begin,end,capacity=(m.load(node+offset,8) for offset in (24,32,40))
        if begin:
            retain(begin,capacity-begin)
            for address in range(begin,end,24):
                value=_String.read(runtime,address)
                if value.get(0,1)&1:retain(value.get(16,8),value.get(0,8)&~1)
        values.append((m.load(node+16,4),tuple(_String.read(runtime,a).value() for a in range(begin,end,24)),m.load(node+48,4)))
    return (m.load(callback+8,8),tuple(values)),tuple(regions)

def capture_pending_request(runtime, receiver, command, body, sdk_sequence, *, owner=None):
    """Snapshot a heartbeat/device Source pending request inside its send call."""
    from .primary_client_configuration_scope import _frame
    from .primary_feature4_worker import current_owner, HeartbeatScheduler, submit_task
    from .primary_worker_handoff import _configured
    if (type(command) is not bytes or type(body) is not bytes or type(sdk_sequence) is not int or
            not 0 <= sdk_sequence <= _U64):
        raise InputError('normal pending request requires actual bytes and SDK sequence')
    scheduler = getattr(runtime, '_feature4_scheduler', None)
    if runtime.__dict__.get('_primary_online_producer') is not None:
        from .primary_caller_queue import _online_producer
        from .primary_windows_signer import WindowsSigner
        producer = _online_producer(runtime)
        service = producer['owner'].service
        if (type(owner) is not WindowsSigner or owner._signer.runtime is not runtime or
                owner._threads is not service or owner._registrar is not service._registrar or
                getattr(service._observer_factory,'__self__',None) is not owner):
            raise InputError('normal online request requires its original Windows owner/service')
        domain, host = 'online', owner
    elif runtime.__dict__.get('_primary_device_request_owner') is not None:
        from .primary_device_request import _sending_owner
        from .primary_windows_signer import WindowsSigner
        if (type(owner) is not WindowsSigner or owner._signer.runtime is not runtime or
                owner._threads is None or owner._registrar is not owner._threads._registrar):
            raise InputError('normal device request requires its original Windows owner/service')
        producer = _sending_owner(owner._threads)
        if (producer.service is not owner._threads or producer.runtime is not runtime or
                getattr(owner._threads._observer_factory, '__self__', None) is not owner):
            raise InputError('normal device request original service factory changed')
        domain, host, service = 'device', owner, producer.service
    else:
        producer = current_owner(runtime)
        if (type(scheduler) is not HeartbeatScheduler or scheduler.service is not producer.service or
                owner is not None and scheduler.owner is not owner):
            raise InputError('normal heartbeat request requires its original scheduler/owner')
        scheduler.validate()
        domain, host, service = 'heartbeat', scheduler.owner, producer.service
    sending, dispatching = _frame(RequestTransportBinding.send.__code__, runtime), _frame(dispatch.__code__, runtime)
    configured = _frame(_configured.__code__, runtime)
    if (sending is None or dispatching is None or configured is None or
            sending.f_locals.get('self') is not runtime.request_transport or
            dispatching.f_locals.get('binding') is not runtime.request_transport or
            sending.f_locals.get('receiver') != receiver or sending.f_locals.get('sequence') != sdk_sequence or
            sending.f_locals['value'].value() != command):
        raise InputError('normal request snapshot lacks its actual W producer/pending/send chain')
    if domain == 'heartbeat' and (producer.producer is None or not producer.producer.get('audit_completed') or
            _frame(submit_task.__code__, runtime) is not producer.producer['source']):
        raise InputError('normal request snapshot lacks its actual W producer/pending/send chain')
    memory, base = runtime.memory, runtime.image_base
    if memory.read(sending.f_locals['pointer'], sending.f_locals['count']) != body:
        raise InputError('normal request snapshot body differs from the actual send bytes')
    if memory.load(base + 0x6751AB8 + 8, 8) != receiver:
        raise InputError('normal request snapshot differs from its Source receiver')
    signed = sdk_sequence - (1 << 64) if sdk_sequence >> 63 else sdk_sequence
    node = _Map(runtime, base + 0x6751AB8 + 24).find(signed)
    record = configured.f_locals.get('record')
    if (not node or dispatching.f_locals.get('node') != node or dispatching.f_locals.get('record') != record or
            dispatching.f_locals.get('sequence') != sdk_sequence or memory.load(node + 48, 8) != record or
            memory.load(node + 40, 8) != record + 24 or memory.load(record + 128, 8) != sdk_sequence):
        raise InputError('normal request snapshot is not its inserted actual pending record')
    if domain == 'device' and (configured.f_locals.get('receiver') != base + 0x6751AB8 or
            dispatching.f_locals.get('receiver') != base + 0x6751AB8 or
            sending.f_locals.get('pointer') != dispatching.f_locals.get('pointer') or
            sending.f_locals.get('count') != dispatching.f_locals.get('count') or
            _String.read(runtime, record + 48).value() != command):
        raise InputError('normal device request differs from its configured dispatch arguments')
    callback = memory.load(record + 168, 8)
    callback_value, device_backing = (), ()
    if domain == 'heartbeat' and (not callback or callback not in scheduler.callbacks or memory.load(callback, 8) != base + 0x414A078 or
            memory.load(base + 0x414A078 + 40, 8) != base + 0x1C40940):
        raise InputError('normal request snapshot callback is not its retained Source box')
    if domain == 'device':
        from .primary_worker_consumer import consume, consume_records
        from .primary_worker_handoff import handoff
        consumer, records, handoff_frame = (_frame(code.__code__, runtime) for code in
                                           (consume, consume_records, handoff))
        function = configured.f_locals.get('function')
        active = memory.load(function + 32, 8) if function else 0
        if (consumer is None or records is None or handoff_frame is None or
                consumer.f_locals.get('capture') != producer.function + 8 or
                records.f_locals.get('pair') != base + 0x6751840 or
                function != records.f_locals.get('rbp', 0) + 0xC0 or
                configured.f_back is not handoff_frame or handoff_frame.f_locals.get('function') != function or
                dispatching.f_locals.get('function') != function or not active or not callback or callback == active or
                memory.load(active, 8) != base + 0x3FD7188 or memory.load(callback, 8) != base + 0x3FD7188 or
                memory.load(base + 0x3FD7188 + 16, 8) != base + 0xBDC970 or
                memory.load(base + 0x3FD7188 + 40, 8) != base + 0xBDCA30 or
                memory.load(active + 8, 8) != base + 0x6751840 or
                memory.load(callback + 8, 8) != memory.load(producer.function + 8, 8)):
            raise InputError('normal request snapshot lacks its original device callback clone')
        callback_value = (memory.load(active + 8, 8), _String.read(runtime, active + 16).value(),
                          memory.load(active + 40, 8))
        if (_String.read(runtime, callback + 16).value() != callback_value[1] or
                memory.load(callback + 40, 8) != callback_value[2]):
            raise InputError('normal request snapshot device clone payload changed')
        region, offset = memory._span(callback_value[0], 1)
        device_backing = region, offset, 1, region.data
    online_regions = ()
    if domain == 'online':
        audit = producer['audit']
        if audit is None or audit.active or audit.stage != 'complete' or not audit.status_completed:
            raise InputError('normal online request lacks its completed original handoff audit')
        function = configured.f_locals.get('function')
        active = memory.load(function + 32,8) if function else 0
        if not callback or not active or callback == active:
            raise InputError('normal online request lacks its retained callback copy')
        original_value, ignored = _online_callback_state(runtime, active)
        callback_value, online_regions = _online_callback_state(runtime, callback)
        if original_value != callback_value or callback_value[0] != producer['manager']:
            raise InputError('normal online callback copy differs from its actual consumer')
    selector = _String.read(runtime, record + 72).value()
    if len(selector) != 32:
        raise PrimarySemanticUnavailable('normal pending request requires its actual 32-byte request selector')
    control = memory.load(base + 0x6751AB8 + 16, 8)
    if not control or receiver != control + 24:
        raise InputError('normal request snapshot Source receiver/control alias changed')
    regions = tuple((address, region, size, region.data) for address, size in
                    ((control, 0x28), (node, 0x38), (record, 0xB8), (callback, 0x50 if domain == 'heartbeat' else 48))
                    for region, _ in (memory._span(address, size),))
    regions += online_regions
    if domain in ('device','online'):
        if runtime._shared_locale_source_epoch is None:
            raise InputError('normal device request requires its stable Source image epoch')
        for address in ((record + 24, record + 48, record + 72, callback + 16) if domain == 'device' else (record + 24, record + 48, record + 72)):
            value = _String.read(runtime, address)
            if value.get(0, 1) & 1:
                pointer, size = value.get(16, 8), value.get(0, 8) & ~1
                region, _ = memory._span(pointer, size)
                regions += ((pointer, region, size, region.data),)
    return PendingRequestSnapshot(command, body, sdk_sequence, _String.read(runtime, record + 24).value(), selector,
        host, runtime, runtime._shared_locale_source_epoch, runtime.request_transport, receiver, control,
        node, record, callback, regions, domain, producer, service, service._registrar, callback_value, device_backing,
        (producer.row, producer.state, producer.grant, producer.node) if domain == 'device' else ())


@dataclass(frozen=True)
class RequestTransportBinding:
    type_address: int
    send_address: int
    type_callback: object
    send_callback: object
    alternate_send_address: int | None = None
    alternate_send_callback: object = None

    def __post_init__(self):
        if (any(type(value) is not int or not 0 < value <= _U64 for value in (self.type_address, self.send_address)) or
                not callable(self.type_callback) or not callable(self.send_callback)):
            raise InputError('request transport requires actual virtual targets and explicit callbacks')
        if self.alternate_send_address is not None or self.alternate_send_callback is not None:
            if (type(self.alternate_send_address) is not int or not 0 < self.alternate_send_address <= _U64 or
                    not callable(self.alternate_send_callback)):
                raise InputError('alternate transport send requires its actual virtual target and callback together')

    def type(self, receiver):
        value = self.type_callback(receiver)
        if type(value) is not int or not 0 <= value <= _U64:
            raise InputError('request transport type result must be unsigned64')
        return value & 0xFFFFFFFF

    def send(self, runtime, receiver, command, pointer, count, sequence):
        value = _String.read(runtime, command)
        result = self.send_callback(receiver, value.value(), runtime.memory.read(pointer, count), sequence)
        value.destroy()
        runtime.events.append(('request.transport_send_return', result))

    def send_alternate(self, runtime, receiver, command, pointer, count, sequence):
        if self.alternate_send_callback is None:
            raise PrimarySemanticUnavailable('alternate transport send callback is not bound')
        value = _String.read(runtime, command)
        result = self.alternate_send_callback(receiver, value.value(), runtime.memory.read(pointer, count), sequence)
        value.destroy()
        runtime.events.append(('request.transport_alternate_send_return', result))


def install_image(memory, base):
    from .primary_request_audit import install_image as install_audit
    install_audit(memory, base)
    from .primary_module_callback import install_image as install_module_callback
    install_module_callback(memory, base)
    memory.map(base + 0x677D160, bytearray(104), name='request transport PE zero fill', initialized=True)
    values = (base + rva for rva in (0x1CF40E0, 0x1CF4110, 0x63EC0, 0x1FE0))
    memory.map(base + 0x414B4C8, bytearray(b''.join(value.to_bytes(8, 'little') for value in values)),
               name='fixed request shared record vtable', initialized=True)


def initialize_commands(runtime):
    for index, command in enumerate(_COMMANDS):
        destination = runtime.image_base + 0x677D160 + 24 * index
        _String.construct(runtime, command).write_to(destination)
    runtime.events.append(('request.command_initialization',))


def _critical(runtime, pointer, enter):
    if pointer not in runtime.locks:
        raise PrimarySemanticUnavailable('request transport requires its initialized critical section')
    if not enter and runtime.locks[pointer] == 0:
        raise PrimaryProgramLimit('request transport cannot release an unowned critical section')
    runtime.locks[pointer] += 1 if enter else -1
    runtime.events.append(('EnterCriticalSection' if enter else 'LeaveCriticalSection', pointer))
    return 0


class _Map(_Tree):
    def __init__(self, runtime, address, strings=False):
        super().__init__(runtime, address)
        self.strings = strings

    def key(self, node):
        if self.strings:
            return _String.read(self.runtime, node + 32).value()
        value = self.load(node, 32)
        return value - (1 << 64) if value >> 63 else value

    def find(self, key):
        node = self.load(self.address, 8)
        for _ in range(4096):
            if not node or self.key(node) == key:
                return node
            node = self.load(node, 8 if self.key(node) < key else 0)
        raise PrimaryProgramLimit('request pending tree traversal exceeds its bound')

    def insert_node(self, key, node):
        parent = slot = self.address + 8
        current = self.load(slot)
        for _ in range(4096):
            if not current:
                self.memory.write(node, bytes(16), source='request.tree_children')
                self.store(node, 16, parent)
                self.store(slot, 0, node)
                begin = self.load(self.address)
                if self.load(begin):
                    self.store(self.address, 0, self.load(begin))
                self.balance(self.load(self.address, 8), node)
                self.store(self.address, 16, self.load(self.address, 16) + 1)
                return node
            if self.key(current) == key:
                return current
            parent, slot = current, current + (8 if self.key(current) < key else 0)
            current = self.load(slot)
        raise PrimaryProgramLimit('request pending insertion exceeds its bound')

    def black(self, node):
        return not node or bool(self.load(node, 24, 1))

    def transplant(self, old, new):
        parent = self.load(old, 16)
        self.store(parent, 0 if self.load(parent) == old else 8, new)
        if new:
            self.store(new, 16, parent)

    def erase(self, node):
        removed, black = node, self.black(node)
        left, right = self.load(node), self.load(node, 8)
        if not left:
            child, parent = right, self.load(node, 16)
            self.transplant(node, right)
        elif not right:
            child, parent = left, self.load(node, 16)
            self.transplant(node, left)
        else:
            removed = right
            for _ in range(4096):
                if not self.load(removed):
                    break
                removed = self.load(removed)
            else:
                raise PrimaryProgramLimit('request successor traversal exceeds its bound')
            black, child = self.black(removed), self.load(removed, 8)
            parent = self.load(removed, 16)
            if parent == node:
                parent = removed
            else:
                self.transplant(removed, child)
                self.store(removed, 8, right)
                self.store(right, 16, removed)
            self.transplant(node, removed)
            self.store(removed, 0, left)
            self.store(left, 16, removed)
            self.store(removed, 24, int(self.black(node)), 1)
        if black:
            for _ in range(4096):
                if child == self.load(self.address, 8) or not self.black(child):
                    break
                side = 0 if child == self.load(parent) else 8
                other = 8 - side
                sibling = self.load(parent, other)
                if not sibling:
                    raise InputError('request pending tree has an invalid black height')
                if not self.black(sibling):
                    self.store(sibling, 24, 1, 1)
                    self.store(parent, 24, 0, 1)
                    self.rotate(parent, side == 0)
                    sibling = self.load(parent, other)
                if self.black(self.load(sibling)) and self.black(self.load(sibling, 8)):
                    self.store(sibling, 24, 0, 1)
                    child, parent = parent, self.load(parent, 16)
                else:
                    if self.black(self.load(sibling, other)):
                        self.store(self.load(sibling, side), 24, 1, 1)
                        self.store(sibling, 24, 0, 1)
                        self.rotate(sibling, side != 0)
                        sibling = self.load(parent, other)
                    self.store(sibling, 24, int(self.black(parent)), 1)
                    self.store(parent, 24, 1, 1)
                    self.store(self.load(sibling, other), 24, 1, 1)
                    self.rotate(parent, side == 0)
                    child = self.load(self.address, 8)
                    break
            else:
                raise PrimaryProgramLimit('request pending deletion exceeds its bound')
            if child:
                self.store(child, 24, 1, 1)
        first = self.load(self.address, 8)
        if first:
            for _ in range(4096):
                if not self.load(first):
                    break
                first = self.load(first)
            else:
                raise PrimaryProgramLimit('request minimum traversal exceeds its bound')
        self.store(self.address, 0, first or self.address + 8)
        self.store(self.address, 16, self.load(self.address, 16) - 1)


def _destroy_function(runtime, function):
    memory, base = runtime.memory, runtime.image_base
    active = memory.load(function + 24, 8)
    if not active:
        return
    inline = active == function
    target = memory.load(memory.load(active, 8) + (24 if inline else 32), 8)
    if memory.load(active, 8) == base + 0x414A078 and target == base + (0x1C408A0 if inline else 0x1C408F0):
        _invoke(runtime, target - base, active)
        return
    if memory.load(active, 8) in (base + 0x436EC18, base + 0x414ABD8, base + 0x414BB08) and target == base + (0x28F0 if inline else 0x1FE0):
        _invoke(runtime, target - base, active)
        return
    if memory.load(active, 8) == base + 0x433C478 and target == base + (0xB95880 if inline else 0xBED000):
        _invoke(runtime, target - base, active)
        return
    if target in (base + 0x1BF4450, base + 0x1BF4490, base + 0x1D02990, base + 0x1D029A0):
        _invoke(runtime, target - base, active)
        return
    if target != base + (0xBDC9F0 if inline else 0xBDCA00):
        raise PrimarySemanticUnavailable('request completion callback destructor is not bound')
    _String.read(runtime, active + 16).destroy()
    if not inline:
        runtime._free_allocation(active)


def release_record(runtime, record):
    memory, base = runtime.memory, runtime.image_base
    previous = memory.load(record + 8, 4)
    memory.store(record + 8, (previous - 1) & 0xFFFFFFFF, 4, source='request.record_owner_release')
    if previous:
        return
    if memory.load(record, 8) != base + 0x414B4C8:
        raise PrimarySemanticUnavailable('request shared record destructor vtable is not bound')
    _destroy_function(runtime, record + 144)
    for offset in (96, 72, 48, 24):
        _String.read(runtime, record + offset).destroy()
    _invoke(runtime, 0x75AD90, record)


def _clone_function(runtime, source, destination, *, temporary=None):
    active = runtime.memory.load(source + 32, 8)
    if not active:
        return
    if runtime.memory.load(active, 8) == runtime.image_base + 0x414A078:
        if active == source + 8:
            raise InputError('heartbeat 0x50 callback box cannot occupy the small inline callable buffer')
        target = runtime.memory.load(runtime.memory.load(active, 8) + 16, 8)
        if target != runtime.image_base + 0x1C40790:
            raise InputError('heartbeat callback heap clone target differs from Source')
        copied = _invoke(runtime, 0x1C40790, active)
        runtime.memory.store(destination + 24, copied, 8, source='request.heartbeat_callback_owner')
        return
    if runtime.memory.load(active, 8) in (runtime.image_base + 0x436EC18, runtime.image_base + 0x414ABD8, runtime.image_base + 0x414BB08) and active == source + 8:
        memory, base = runtime.memory, runtime.image_base
        if memory.load(destination + 24, 8):
            raise PrimarySemanticUnavailable('High inline handoff requires its newly constructed empty record')
        clone = memory.load(memory.load(active, 8) + 8, 8)
        expected = {base + 0x436EC18: 0x2DF1450, base + 0x414ABD8: 0x1C513C0, base + 0x414BB08: 0x1D27500}
        if clone != base + expected[memory.load(active, 8)]:
            raise PrimarySemanticUnavailable('High inline handoff clone target differs from source')
        owned_temporary = temporary is None
        if owned_temporary:
            temporary, _ = _frame(runtime, 32, '1CE7B91.High_inline_function_temporary')
        memory.store(temporary + 24, temporary, 8, source='1CE7B91.inline_temporary_owner')
        _invoke(runtime, clone - base, active, temporary)
        _invoke(runtime, memory.load(memory.load(temporary, 8) + 8, 8) - base, temporary, destination)
        _invoke(runtime, memory.load(memory.load(temporary, 8) + 24, 8) - base, temporary)
        memory.store(temporary + 24, memory.load(destination + 24, 8), 8, source='BED8CF.inline_temporary_previous_owner')
        memory.store(destination + 24, destination, 8, source='BED952.inline_record_owner')
        if owned_temporary:
            memory.unmap(temporary)
        return
    target = runtime.memory.load(runtime.memory.load(active, 8) + 16, 8)
    if runtime.memory.load(active, 8) == runtime.image_base + 0x414BB08 and target == runtime.image_base + 0x1D27510:
        copied = _invoke(runtime, 0x1D27510, active)
        runtime.memory.store(destination + 24, copied, 8, source='request.callback_owner')
        return
    if runtime.memory.load(active, 8) == runtime.image_base + 0x436EC18 and target == runtime.image_base + 0x2DF1470:
        copied = _invoke(runtime, 0x2DF1470, active)
        runtime.memory.store(destination + 24, copied, 8, source='request.callback_owner')
        return
    if runtime.memory.load(active, 8) == runtime.image_base + 0x414ABD8 and target == runtime.image_base + 0x1C513E0:
        copied = _invoke(runtime, 0x1C513E0, active)
        runtime.memory.store(destination + 24, copied, 8, source='request.callback_owner')
        return
    if runtime.memory.load(active, 8) == runtime.image_base + 0x433C478 and target == runtime.image_base + 0x2DE0BA0:
        copied = _invoke(runtime, 0x2DE0BA0, active)
        runtime.memory.store(destination + 24, copied, 8, source='request.callback_owner')
        return
    if target in (runtime.image_base + 0x1BF4390, runtime.image_base + 0x1D028D0):
        copied = _invoke(runtime, target - runtime.image_base, active)
        runtime.memory.store(destination + 24, copied, 8, source='request.callback_owner')
        return
    if target != runtime.image_base + 0xBDC970:
        raise PrimarySemanticUnavailable('configured request requires the actual callback clone target')
    copied = runtime._operator_new(48)
    runtime.memory.store(copied, runtime.memory.load(active, 8), 8, source='request.callback_vtable')
    runtime.memory.store(copied + 8, runtime.memory.load(active + 8, 8), 8, source='request.callback_device')
    _String.read(runtime, active + 16).clone().write_to(copied + 16)
    runtime.memory.store(copied + 40, runtime.memory.load(active + 40, 8), 8, source='request.callback_time')
    runtime.memory.store(destination + 24, copied, 8, source='request.callback_owner')


def duplicate(runtime, context, command, tag):
    saved_command, saved_tag = (_String.read(runtime, context + offset).value() for offset in (0, 24))
    if tag and saved_tag:
        return int(tag == saved_tag)
    return int(saved_command == command and saved_tag == tag)


def _cache_manager(runtime):
    memory, base = runtime.memory, runtime.image_base
    pointer = memory.load(base + 0x677D1C0, 8)
    if not pointer:
        pointer = runtime._operator_new(64)
        _invoke(runtime, 0x1CF35E0, pointer)
        memory.store(base + 0x677D1C0, pointer, 8, source='request.cache_manager_publish')
        runtime._request_cache_manager = pointer
    if pointer not in getattr(runtime, '_constructed_request_managers', ()) and pointer != getattr(runtime, '_request_cache_manager', None):
        raise PrimarySemanticUnavailable('request cache manager requires its actual constructed container state')
    return _Map(runtime, pointer + 40, True)


def _remember_digest(runtime, table, tag, digest):
    if not tag:
        return
    if table.load(table.address, 16) >= 101:
        node = table.load(table.address)
        table.erase(node)
        for offset in (32, 56):
            _String.read(runtime, node + offset).destroy()
        runtime._free_allocation(node)
    node = table.find(digest)
    if not node:
        node = runtime._operator_new(80)
        _String.construct(runtime, digest).write_to(node + 32)
        _zero_string(runtime).write_to(node + 56)
        table.insert_node(digest, node)
    value = _String.construct(runtime, tag)
    _assign(runtime, node + 56, value)
    value.destroy()



def _pending_emplace(runtime, table, output, temporary):
    """Actual 1CF41A0 candidate/MOVE/search, with only cold-root balancing."""
    memory=runtime.memory
    node=_invoke(runtime,0xB75000,56)
    key=memory.load(temporary,8)
    memory.store(node+32,key,8,source='1CF41A0.candidate_key')
    memory.copy_disjoint(node+40,temporary+8,16,label='1CF41A0.candidate_pair_MOVE')
    memory.write(temporary+8,bytes(16),source='1CF41DB.temporary_pair_clear')
    signed=lambda n:n-(1<<64) if n>>63 else n
    parent=slot=table+8;current=memory.load(slot,8)
    for _ in range(4096):
        if not current:break
        observed=memory.load(current+32,8)
        if observed==key:
            memory.store(output,current,8,source='1CF41A0.out_existing')
            memory.store(output+8,0,1,source='1CF41A0.out_not_inserted')
            control=memory.load(node+48,8)
            if control:release_record(runtime,control)
            _invoke(runtime,0xB75029,node)
            return output
        parent=current;slot=current+(8 if signed(observed)<signed(key) else 0)
        current=memory.load(slot,8)
    else:raise PrimaryProgramLimit('source pending tree traversal exceeds its bound')
    memory.write(node,bytes(16),source='1CF41A0.node_children')
    memory.store(node+16,parent,8,source='1CF41A0.node_parent')
    memory.store(slot,node,8,source='1CF41A0.link_publish')
    actual_begin=memory.load(table,8)
    left=memory.load(actual_begin,8)
    if left:memory.store(table,left,8,source='1CF41A0.begin_publish')
    actual_root=memory.load(table+8,8)
    runtime.events.append(('source.1CF4288.4341',actual_root,node))
    if actual_root!=node:
        # This invokes the actual unknown body rather than engineering balance.
        return _invoke(runtime,0x4341,actual_root,node)
    memory.store(node+24,1,1,source='434C.pending_root_black')
    memory.store(table+16,(memory.load(table+16,8)+1)&_U64,8,source='1CF41A0.count_publish')
    memory.store(output,node,8,source='1CF41A0.out_node')
    memory.store(output+8,1,1,source='1CF41A0.out_inserted')
    return output



def _scratch_initialize(runtime, address):
    memory=runtime.memory
    memory.store(address+16,0,8,source='1D04800.scratch_tail_zero')
    initial=memory.read(runtime.image_base+0x3FEED30,16)
    memory.write(address,initial,source='1D0480F.scratch_initial_words')
    return None



def _records_reset(runtime,guard):
    memory=runtime.memory;old=memory.load(guard,8)
    memory.store(guard,0,8,source='43DD8.guard_reset')
    if old:_invoke(runtime,0x43DEA,guard+8,old)


def _records_emplace(runtime,table,output,key,static,key_tuple,unused_tuple):
    memory=runtime.memory
    frame,rbp=_frame(runtime,128,'1BF8AC.records_material_locals')
    guard,parent=frame+32,frame+64
    runtime.events.append(('source.1BF8AC.arguments',table,output,key,static,key_tuple,unused_tuple,guard))
    root=memory.load(table+8,8)
    if root:
        # Actual first comparison from41FC; do not borrow signed32/25B trees.
        return _invoke(runtime,0x4075,key,root+32)
    memory.store(parent,table+8,8,source='41FC.records_parent')
    node=_invoke(runtime,0xB75000,80)
    memory.store(guard,node,8,source='1BF98F.guard_node')
    memory.store(guard+8,table+16,8,source='1BF992.guard_allocator')
    memory.store(guard+16,0,1,source='1BF99A.guard_unconstructed')
    #90841/9084A pass the actual pointer slot and low address BYTE. No read of
    #the unused tuple pointee is implied by that address projection.
    local,unused=_frame(runtime,16,'9084A.key_pointer_locals')
    unwrapped=memory.load(key_tuple,8)
    memory.store(local,unwrapped,8,source='90866.local_key_pointer')
    memory.store(local+8,unused_tuple&255,1,source='9086E.local_low_BYTE')
    _invoke(runtime,0x75B810,node+32,memory.load(local,8))
    _invoke(runtime,0x6270,node+56)
    memory.unmap(local)
    memory.store(guard+16,1,1,source='1BF9B5.guard_constructed')
    memory.write(node,bytes(16),source='4307.records_children')
    memory.store(node+16,memory.load(parent,8),8,source='430B.records_parent')
    memory.store(table+8,node,8,source='430F.records_link')
    begin=memory.load(table,8);left=memory.load(begin,8)
    if left:memory.store(table,left,8,source='431D.records_begin')
    root=memory.load(table+8,8)
    if root!=node:return _invoke(runtime,0x4341,root,node)
    memory.store(node+24,1,1,source='434C.records_root_black')
    memory.store(table+16,(memory.load(table+16,8)+1)&_U64,8,source='432F.records_count')
    memory.store(guard,0,8,source='1BF928.guard_clear')
    _records_reset(runtime,guard)
    memory.store(output,node,8,source='1BF936.records_out')
    memory.store(output+8,1,1,source='1BF939.records_inserted')
    runtime.events.append(('source.records_node',table,node,guard))
    memory.unmap(frame)
    return output


def _presend(runtime, manager, selected, original, pointer, count):
    memory=runtime.memory
    frame,rbp=_frame(runtime,0x148,'1CE8160.presend_frame')
    memory.store(rbp+0x60,_U64-1,8,source='1CE8177.presend_unwind_state')
    from .primary_client_configuration_scope import current_request
    client=current_request(runtime)
    receipt=None if client is None else client.producer.get('normal_transport')
    if receipt is not None:receipt.validate(runtime);receipt.presend=(frame,rbp,manager,selected,original,pointer,count)
    runtime.events.append(('source.1CE8160.arguments',manager,selected,original,pointer,count,frame,rbp))
    value=_String.read(runtime,original)
    length=memory.load(original+8,8) if value.get(0,1)&1 else value.get(0,1)>>1
    if not length:
        memory.unmap(frame)
        return None
    # The fifth machine argument is a DWORD count, not a guest pointer.
    memory.store(rbp+0xC0,count&0xFFFFFFFF,4,source='1CE8160.stack_encoded_count')
    if memory.load(manager+0x38,8)>=101:
        runtime.events.append(('source.1CE81C3.C92EC4',manager+0x28,rbp-0x48,memory.load(manager+0x28,8)))
        _invoke(runtime,0xC92EC4,manager+0x28,rbp-0x48,memory.load(manager+0x28,8))
    memory.write(rbp+0x20,bytes(16),source='1CE81CB.presend_zero16')
    runtime.events.append(('source.1CE81D6.1D04800',rbp-0x48))
    _invoke(runtime,0x1D04800,rbp-0x48)
    _invoke(runtime,0x1D05120,rbp-0x48,pointer,count&0xFFFFFFFF)
    _invoke(runtime,0x1D05590,rbp+0x20,rbp-0x48)
    memory.store(rbp+0x40,0x20,1,source='1CE81F5.digest_String_tag')
    digest=memory.read(rbp+0x20,16)
    memory.write(rbp+0x41,digest,source='1CE81FD.digest_String_data')
    memory.store(rbp+0x51,0,1,source='1CE8201.digest_String_NUL')
    memory.store(rbp+0x38,rbp+0x40,8,source='1CE8209.digest_key_pointer')
    _invoke(runtime,0x1BF8AC,manager+40,rbp+16,rbp+64,runtime.image_base+0x414AFA0,rbp+56,rbp+88)
    node=memory.load(rbp+16,8)
    _invoke(runtime,0x75CEC0,node+56,original)
    if memory.load(rbp+64,1)&1:_invoke(runtime,0xB75029,memory.load(rbp+80,8))
    if receipt is not None:receipt.records=(node,digest)
    memory.unmap(frame)
    return None


def _normal_registration(runtime, receiver, record, function, rbp, journal=None):
    memory=runtime.memory
    gate=_invoke(runtime,0xBA21A0)
    if journal is not None:journal.gate=gate;journal.phase='lock_enter'
    _invoke(runtime,0x75B070,gate+56)
    if journal is not None:journal.lock_held=True;journal.phase='locked'
    if memory.load(function+32,8):
        _clone_function(runtime,function,record+144,temporary=rbp+0x88)
        old=memory.load(receiver+48,8)
        memory.store(receiver+48,(old+1)&_U64,8,source='1CE7BE3.original_receiver_sequence_advance')
        memory.store(record+128,old,8,source='1CE7BE8.record_old_sequence')
        memory.store(record+176,_invoke(runtime,0x3E8ED3C,0),8,source='1CE7BFD.record_created_at')
        memory.store(rbp+0x80,memory.load(record+128,8),8,source='1CE7C0A.T_key')
        memory.store(rbp+0x88,memory.load(rbp+8,8),8,source='1CE7C18.T_value')
        memory.store(rbp+0x90,record,8,source='1CE7C23.T_control')
        memory.store(record+8,(memory.load(record+8,4)+1)&0xFFFFFFFF,4,source='1CE7C2A.unchecked_owner_add')
        pending=_invoke(runtime,0xBA21A0)+24
        if journal is not None:journal.phase='registering'
        _invoke(runtime,0x1CF41A0,pending,rbp+0x58,rbp+0x80)
        node=memory.load(rbp+0x58,8)
        if journal is not None:journal.node=node
        remaining=memory.load(rbp+0x90,8)
        if remaining:release_record(runtime,remaining)
    return gate


def _normal_dispatch(runtime, receipt, status, packet):
    receipt.validate(runtime)
    memory,base=runtime.memory,runtime.image_base
    receiver,record,function,metadata,unused,frame,rbp,original=receipt.values
    def transport_type():
        from .primary_client_configuration_scope import transport_type as actual_type
        gate=_invoke(runtime,0xBA21A0);transport=memory.load(gate+8,8)
        if not transport:return None
        target=memory.load(memory.load(transport,8)+16,8)
        return actual_type(runtime,transport,target)
    first=transport_type()
    if first in (None,0):a2=bool(memory.load(receiver,1)&1)
    else:
        second=transport_type()
        if second is None:raise PrimarySemanticUnavailable('request transport disappeared before its second type call')
        a2=second==1
    command=base+0x677D160+24*(int(a2)*2+int(status==0))
    _String.read(runtime,command).clone().write_to(record+48)
    if _invoke(runtime,0x1CF2D00,metadata,record+48,original):
        receipt.phase='duplicate_suppressed'
        raise PrimarySemanticUnavailable('1CE7D19 duplicate normal cleanup is outside the supported prefix')
    receipt.validate(runtime)
    _normal_registration(runtime,receiver,record,function,rbp,receipt)
    receipt.phase='manager'
    manager=memory.load(base+0x677D1C0,8)
    if not manager:
        manager=_invoke(runtime,0xB75000,64);receipt.manager=manager
        memory.write(manager,bytes(64),source='1CE7C8E.manager_zero64')
        _invoke(runtime,0x1CF35E0,manager)
        memory.store(base+0x677D1C0,manager,8,source='1CE7CAD.manager_publish')
    receipt.manager=manager;receipt.phase='presend'
    _invoke(runtime,0x1CE8160,manager,record+48,original,memory.load(record+120,8),(packet.get(8,8) if packet.get(0,1)&1 else packet.get(0,1)>>1)&0xFFFFFFFF)
    gate=_invoke(runtime,0xBA21A0)
    transport=memory.load(gate+8,8)
    from .primary_client_configuration_scope import sender_entry
    target=memory.load(memory.load(transport,8)+8,8)
    _invoke(runtime,0x75B810,rbp-64,record+48)
    args=(transport,rbp-64,memory.load(record+120,8),(packet.get(8,8) if packet.get(0,1)&1 else packet.get(0,1)>>1)&0xFFFFFFFF,memory.load(record+128,8))
    borrow=sender_entry(runtime,receipt,target,args)
    receipt.sender_borrow=borrow
    receipt.phase='sender';receipt.sender=(target,args)
    runtime.events.append(('source.1CE7D0A.arguments',target,*args))
    _invoke(runtime,target-base,*args)
    _invoke(runtime,0x75B0A0,receipt.gate+56);receipt.lock_held=False
    packet.destroy();release_record(runtime,record);receipt.phase='returned'
    return None


def dispatch(runtime, receiver, record, function, metadata, status, packet, frame, rbp, *, original_command=None):
    from .primary_client_configuration_scope import current_request, _frame as source_frame
    client=current_request(runtime)
    if client is not None:
        from .primary_client_configuration import produce
        from .primary_worker_handoff import _configured
        import sys
        source=sys._getframe(1);producer=client.producer
        if (source.f_code is not _configured.__code__ or source.f_locals.get('runtime') is not runtime or
                source.f_locals.get('record')!=record or source.f_locals.get('packet') is not packet or
                producer is None or producer['owner'] is not client or
                source_frame(produce.__code__,runtime) is not producer['source'] or
                not any(kind=='producer' and issued is producer for kind,issued in client.image.debts)):
            raise InputError('Client configured transport lacks its original source producer')
        region,offset=runtime.memory._span(producer['frame'],0x110)
        if region is not producer['region'] or offset or len(region.data)!=0x110:
            raise InputError('Client configured transport original producer backing changed')
        from .primary_client_configuration_scope import admit_normal
        receipt = admit_normal(runtime, receiver, record, function, metadata, packet, frame, rbp, original_command)
        return _normal_dispatch(runtime, receipt, status, packet)
    memory, base = runtime.memory, runtime.image_base
    binding = runtime.request_transport

    def transport_type():
        gate = _invoke(runtime, 0xBA21A0)
        transport = memory.load(gate + 8, 8)
        if not transport:
            return None
        target = memory.load(memory.load(transport, 8) + 16, 8)
        from .primary_client_configuration_scope import current_request, transport_type as client_type
        if current_request(runtime) is not None:
            return client_type(runtime, transport, target)
        if binding is None or target != binding.type_address:
            raise PrimarySemanticUnavailable(f'encoded request requires current transport type callback {target:#x}')
        return binding.type(transport)

    first = transport_type()
    if first in (None, 0):
        a2 = bool(memory.load(receiver, 1) & 1)
    else:
        second = transport_type()
        if second is None:
            raise PrimarySemanticUnavailable('request transport disappeared before its second type call')
        a2 = second == 1
    command_address = base + 0x677D160 + 24 * (int(a2) * 2 + int(status == 0))
    command = _String.read(runtime, command_address).value()
    if not command:
        raise PrimarySemanticUnavailable('configured request requires initialized source service commands')
    _String.read(runtime, command_address).clone().write_to(record + 48)
    tag = _String.read(runtime, record + 24).value()
    cache = _cache_manager(runtime)
    if duplicate(runtime, metadata, command, tag):
        runtime.events.append(('request.duplicate_suppressed', command, tag))
        packet.destroy()
        release_record(runtime, record)
        return
    gate = _invoke(runtime, 0xBA21A0)
    _invoke(runtime, 0x75B070, gate + 56)
    _clone_function(runtime, function, record + 144)
    sequence = memory.load(receiver + 48, 8)
    memory.store(receiver + 48, (sequence + 1) & _U64, 8, source='request.sequence_advance')
    memory.store(record + 128, sequence, 8, source='request.sequence')
    memory.store(record + 176, _invoke(runtime, 0x3E8ED3C, 0), 8, source='request.created_at')
    node = runtime._operator_new(56)
    memory.store(node + 32, sequence, 8, source='request.pending_key')
    memory.store(node + 40, record + 24, 8, source='request.pending_value')
    memory.store(node + 48, record, 8, source='request.pending_control')
    memory.store(record + 8, memory.load(record + 8, 4) + 1, 4, source='request.pending_owner_add')
    signed = sequence - (1 << 64) if sequence >> 63 else sequence
    inserted = _Map(runtime, gate + 24).insert_node(signed, node)
    if inserted != node:
        release_record(runtime, record)
        runtime._free_allocation(node)
    elif (runtime.__dict__.get('_primary_device_request_owner') is not None or
          runtime.__dict__.get('_primary_online_producer') is not None):
        runtime._custom_allocator_backend.publish_pending_payloads(node, record)
    pointer, count = memory.load(record + 120, 8), len(packet.value()) & 0xFFFFFFFF
    digest = hashlib.md5(memory.read(pointer, count)).digest()
    _remember_digest(runtime, cache, tag, digest)
    transport = memory.load(_invoke(runtime, 0xBA21A0) + 8, 8)
    target = memory.load(memory.load(transport, 8) + 8, 8)
    from .primary_client_configuration_scope import current_request, stop_sender
    client = current_request(runtime)
    if client is None and (binding is None or target != binding.send_address):
        raise PrimarySemanticUnavailable(f'configured request requires actual send callback {target:#x}')
    outgoing = _String.read(runtime, record + 48).clone()
    outgoing.write_to(rbp - 64)
    runtime.events.append(('request.pending_dispatch', sequence, record, command, digest))
    if client is not None:
        stop_sender(runtime, transport, rbp - 64, pointer, count, memory.load(record + 128, 8), target)
    binding.send(runtime, transport, rbp - 64, pointer, count, sequence)
    _invoke(runtime, 0x75B0A0, gate + 56)
    packet.destroy()
    release_record(runtime, record)


def complete(runtime, receiver, command, pointer, count, success, sequence, error):
    _complete(runtime, receiver, command, pointer, count, success, sequence, error, consume_command=True)


def _complete(runtime, receiver, command, pointer, count, success, sequence, error, *, consume_command):
    from . import primary_request_audit as audit
    memory, base = runtime.memory, runtime.image_base
    frame, rbp = _frame(runtime, 0x348, '1CE9930.request_completion_frame')
    audit.begin(runtime)
    if feature(runtime, _logger(runtime), 43) == 1:
        memory.unmap(frame)
        return _complete_enhanced(runtime, receiver, command, pointer, count, success, sequence, error,
                                  consume_command=consume_command)
    event, columns = rbp - 32, rbp + 592
    audit.construct(runtime, event)
    gate = _invoke(runtime, 0xBA21A0)
    _invoke(runtime, 0x75B070, gate + 56)
    signed = sequence - (1 << 64) if sequence >> 63 else sequence
    table = _Map(runtime, gate + 24)
    node = table.find(signed)
    if not node or not memory.load(node + 40, 8):
        _invoke(runtime, 0x75B0A0, gate + 56)
        audit.destroy(runtime, event)
        if consume_command:
            _String.read(runtime, command).destroy()
        memory.unmap(frame)
        runtime.events.append(('request.completion_without_pending', sequence))
        return 'no_pending'
    record = memory.load(node + 48, 8)
    if memory.load(node + 40, 8) != record + 24:
        raise PrimarySemanticUnavailable('request completion requires the actual shared-record alias')
    memory.store(record + 8, memory.load(record + 8, 4) + 1, 4, source='request.completion_owner_add')
    selected = _String.read(runtime, record + 48).value()
    audit.annotate(runtime, event, _COMMANDS.index(selected) if selected in _COMMANDS else None,
                   _String.read(runtime, record + 24).value())
    wire, result = None, None
    empty_response = bool(success & 255) and not count & 0xFFFFFFFF
    if empty_response:
        result_pointer, result_count, business_success, business_error = pointer, 0, 1, 0
    elif success & 255:
        mode = int(selected in (_COMMANDS[0], _COMMANDS[2]))
        wire = _String.construct(runtime, memory.read(pointer, count & 0xFFFFFFFF))
        wire.write_to(rbp + 496)
        _zero_string(runtime).write_to(rbp + 392)
        try:
            _invoke(runtime, 0x1CD3CB0, rbp + 392, rbp + 496, mode, record + 72, rbp + 444)
        except BaseException as failure:
            for name, cleanup in (
                    ('wire', wire.destroy),
                    ('temporary record reference', lambda: release_record(runtime, record)),
                    ('receiver lock', lambda: _invoke(runtime, 0x75B0A0, gate + 56)),
                    ('local audit event', lambda: audit.destroy(runtime, event)),
                    ('frame', lambda: memory.unmap(frame))):
                try:
                    cleanup()
                except BaseException as cleanup_error:
                    failure.add_note('request pre-callback ' + name + ' cleanup failed: ' + repr(cleanup_error))
            raise
        result = _String.read(runtime, rbp + 392)
        status = memory.load(rbp + 444, 4)
        result_pointer = result.get(16, 8) if result.get(0, 1) & 1 else rbp + 393
        result_count, business_success, business_error = len(result.value()), int(status == 0), status
        audit.submit(runtime, event, columns, status)
    else:
        result_pointer, result_count, business_success = pointer, count & 0xFFFFFFFF, 0
        transport_error = error & 0xFFFFFFFF
        business_error = (transport_error + 899) & 0xFFFFFFFF if transport_error else 999
    active = memory.load(record + 168, 8)
    target = memory.load(memory.load(active, 8) + 40, 8) if active else 0
    if target not in (base + 0xBDCA30, base + 0x1BF44D0, base + 0x2DF14A0, base + 0x2DE0C10, base + 0x1C51410) and not (
                memory.load(active, 8) == base + 0x414BB08 and target == base + 0x1D27530) and not (
                memory.load(active, 8) == base + 0x414A078 and target == base + 0x1C40940) and not (
                memory.load(active, 8) == base + 0x414B5E8 and target == base + 0x1D029C0):
        raise PrimarySemanticUnavailable('request completion business callback is not bound')
    memory.store(rbp + 592, result_pointer, 8, source='request.business_pointer')
    memory.store(rbp + 416, result_count & 0xFFFFFFFF, 4, source='request.business_count')
    memory.store(rbp + 495, business_success, 1, source='request.business_success')
    memory.store(rbp + 520, business_error, 4, source='request.business_error')
    _invoke(runtime, target - base, active, rbp + 592, rbp + 416, rbp + 495, rbp + 520)
    table.erase(node)
    release_record(runtime, record)
    runtime._free_allocation(node)
    if empty_response:
        topic = _String.construct(runtime, b'-3001')
        _assign(runtime, event + 224, topic)
        topic.destroy()
        audit._owner(runtime, audit._response_image())
        for offset in (0, 24):
            _zero_string(runtime).write_to(columns + offset)
        runtime.events.append(('request.audit_submit', -3001, None, 0, 100))
        audit.consume(runtime, base + 0x67519B8, event, columns, 0, 100, 0)
        for offset in (0, 24):
            _String.read(runtime, columns + offset).destroy()
    if not success & 255:
        audit.submit(runtime, event, columns, -3000, error)
        audit.finish_failure(runtime)
    if result is not None:
        result.destroy()
        wire.destroy()
    release_record(runtime, record)
    _invoke(runtime, 0x75B0A0, gate + 56)
    audit.destroy(runtime, event)
    if consume_command:
        _String.read(runtime, command).destroy()
    memory.unmap(frame)
    runtime.events.append(('request.completion_consumed', sequence, record))
    return 'dispatched'


def _signed64(value):
    value &= _U64
    return value - (1 << 64) if value >> 63 else value


def _timed_admitted(runtime, receiver, command):
    memory = runtime.memory
    _invoke(runtime, 0x75B070, receiver + 56)
    try:
        table = _Map(runtime, receiver + 96, True)
        node = table.find(_String.read(runtime, command).value())
        if not node:
            return 1
        frame, _ = _frame(runtime, 8, '1CE6355.timed_clock')
        try:
            _invoke(runtime, 0x759B30, frame)
            elapsed = _signed64(memory.load(frame, 8) - memory.load(node + 56, 8))
            duration = _signed64(memory.load(node + 64, 8) * 1000000000)
        finally:
            memory.unmap(frame)
        if elapsed < duration:
            return 0
        table.erase(node)
        _String.read(runtime, node + 32).destroy()
        runtime._free_allocation(node)
        return 1
    finally:
        _invoke(runtime, 0x75B0A0, receiver + 56)


def _store_timed(runtime, receiver, command, seconds):
    memory = runtime.memory
    _invoke(runtime, 0x75B070, receiver + 56)
    try:
        key = _String.read(runtime, command).value()
        table = _Map(runtime, receiver + 96, True)
        node = table.find(key)
        if not node:
            node = runtime._operator_new(72)
            _String.construct(runtime, key).write_to(node + 32)
            table.insert_node(key, node)
        frame, _ = _frame(runtime, 8, '1CF0858.timed_clock')
        try:
            _invoke(runtime, 0x759B30, frame)
            memory.store(node + 56, memory.load(frame, 8), 8, source='1CF0865.timed_created_at')
            memory.store(node + 64, seconds & _U64, 8, source='1CF086C.timed_seconds')
        finally:
            memory.unmap(frame)
    finally:
        _invoke(runtime, 0x75B0A0, receiver + 56)


def _enhanced_duplicate(runtime, metadata, command, tag):
    if _String.read(runtime, metadata).value() == b'trpc.o3.report.Report.SsoReport':
        return 1
    return duplicate(runtime, metadata, _String.read(runtime, command).value(), _String.read(runtime, tag).value())


def _enhanced_record(runtime, receiver, command, body, mode):
    from .primary_client_configuration_scope import current_request
    if current_request(runtime) is not None:
        return _client_enhanced_record(runtime, receiver, command, body, mode)
    memory, base = runtime.memory, runtime.image_base
    record = runtime._operator_new(0xB8)
    memory.store(record, base + 0x414B4C8, 8, source='1CE4F3F.request_record_vtable')
    memory.store(record + 8, 0, 4, source='1CE4F2A.request_owner_count')
    memory.store(record + 16, 0, 4, source='1CE4F31.request_weak_count')
    memory.write(record + 24, bytes(160), source='1CE4F49.request_record_fields')
    _String.read(runtime, command).clone().write_to(record + 24)
    if not mode & 255:
        _String.read(runtime, command).clone().write_to(record + 48)
        _String.read(runtime, body).clone().write_to(record + 96)
        return record
    frame, rbp = _frame(runtime, 0x130, '1CE4EF0.request_producer_frame')
    packet = None
    try:
        _invoke(runtime, 0x1CC6E10, rbp - 56, body, command, rbp - 64, record + 72, rbp - 60)
        packet = _String.read(runtime, rbp - 56)
        status, error = memory.load(rbp - 64, 4), memory.load(rbp - 60, 4)
        if error or status not in (0, 1):
            release_record(runtime, record)
            return 0

        def transport_type():
            gate = _invoke(runtime, 0xBA21A0)
            transport = memory.load(gate + 8, 8)
            if not transport:
                return None
            target = memory.load(memory.load(transport, 8) + 16, 8)
            binding = runtime.request_transport
            from .primary_client_configuration_scope import current_request, transport_type as client_type
            if current_request(runtime) is not None:
                return client_type(runtime, transport, target)
            if binding is None or target != binding.type_address:
                raise PrimarySemanticUnavailable('enhanced request requires its bound transport type callback')
            return binding.type(transport)

        first = transport_type()
        if first in (None, 0):
            a2 = bool(memory.load(receiver, 1) & 1)
        else:
            second = transport_type()
            if second is None:
                raise PrimarySemanticUnavailable('enhanced transport disappeared before its second type call')
            a2 = second == 1
        selected = base + 0x677D160 + 24 * (int(a2) * 2 + int(status == 0))
        _String.read(runtime, selected).clone().write_to(record + 48)
        packet.clone().write_to(record + 96)
        return record
    finally:
        from .primary_client_configuration_scope import normal_cleanup
        if normal_cleanup(runtime):
            if packet is not None:
                packet.destroy()
            memory.unmap(frame)


def _client_enhanced_record(runtime, receiver, command, body, mode):
    """Literal 1CE4EF0 normal producer, retaining its frame on unsupported paths."""
    from .primary_logger import log
    from .primary_client_configuration_scope import current_request, transport_type
    owner = current_request(runtime)
    if owner is None:
        raise InputError('literal enhanced producer requires its current source client request')
    memory, base = runtime.memory, runtime.image_base
    frame, rbp = _frame(runtime, 0x130, '1CE4EF0 source producer locals')
    debt = dict(frame=frame, record=None, published=False)
    owner.image.debts.append(('enhanced_producer', debt))
    record = _invoke(runtime, 0xB75000, 0xB8)
    debt['record'] = record
    memory.store(record+8, 0, 4, source='1CE4F2A.request_owner_count')
    memory.store(record+16, 0, 4, source='1CE4F31.request_weak_count')
    memory.store(record, base+0x414B4C8, 8, source='1CE4F3F.request_record_vtable')
    for site, offset in ((0x1CE4F49,0x18),(0x1CE4F4D,0x28),(0x1CE4F51,0x38),
                         (0x1CE4F55,0x48),(0x1CE4F59,0x58),(0x1CE4F5D,0x68),
                         (0x1CE4F61,0x78),(0x1CE4F65,0x88),(0x1CE4F6C,0x98)):
        memory.write(record+offset, bytes(16), source=f'{site:X}.record_zero16')
    memory.store(rbp-0x20, record, 8, source='1CE4F73.local_control_publication')
    memory.write(record+0xA8, bytes(16), source='1CE4F77.record_zero16')
    _invoke(runtime, 0x75CEC0, record+0x18, command)
    memory.store(record+0x80, 0, 8, source='1CE4F93.source_sequence_zero')
    if not mode & 255:
        _invoke(runtime, 0x75B810, record+0x30, command)
        _invoke(runtime, 0x75B810, record+0x60, body)
    else:
        _invoke(runtime, 0x1CC6E10, rbp-0x38, body, command, rbp-0x40, record+0x48, rbp-0x3C)
        status, error = memory.load(rbp-0x40,4), memory.load(rbp-0x3C,4)
        if error or status not in (0,1):
            raise PrimarySemanticUnavailable('1CE4EF0 encoder non-normal producer branch requires its source cleanup path')
        gate = _invoke(runtime, 0xBA21A0)
        pointer = memory.load(gate+8,8)
        if not pointer:
            a2 = bool(memory.load(receiver,1)&1)
        else:
            target = memory.load(memory.load(pointer,8)+16,8)
            first = transport_type(runtime,pointer,target)
            a2 = bool(memory.load(receiver,1)&1) if first==0 else transport_type(runtime,pointer,target)==1
        selected = base+0x677D160+24*(int(a2)*2+int(status==0))
        _invoke(runtime, 0x75B810, record+0x30, selected)
        # Source transfers the complete header, including unknown padding. Its old
        # temporary is neither reset by 6270 nor destroyed on this normal path.
        memory.copy_disjoint(record+0x60, rbp-0x38, 24, label='1CE5858.encoder_header_MOVE24')
    first = memory.load(command+16,8) if memory.load(command,1)&1 else command+1
    second = memory.load(record+0x40,8) if memory.load(record+0x30,1)&1 else record+0x31
    log(runtime, rb'R:\devops\workspace\p-824b74756ad64e12838601ccde6ecefb\channel\src\channel_manager\ChannelManager.cpp',
        0x74, b'o3cm@S: %s, %s', b'[FGESDK]', 2, first, second)
    debt['logger_returned'] = True
    # The actual output pair is published by invoke(), after this normal return.
    return record


def _register_enhanced(runtime, receiver, record, function):
    memory = runtime.memory
    if not memory.load(function + 32, 8):
        return
    _invoke(runtime, 0x75B070, receiver + 56)
    try:
        _clone_function(runtime, function, record + 144)
        sequence = (memory.load(receiver + 48, 8) + 1) & _U64
        memory.store(receiver + 48, sequence, 8, source='1CE610D.enhanced_sequence_advance')
        memory.store(record + 128, sequence, 8, source='1CE6118.enhanced_sequence')
        memory.store(record + 176, _invoke(runtime, 0x3E8ED3C, 0), 8, source='1CE612A.enhanced_created_at')
        node = runtime._operator_new(56)
        memory.store(node + 32, sequence, 8, source='request.pending_key')
        memory.store(node + 40, record + 24, 8, source='request.pending_value')
        memory.store(node + 48, record, 8, source='request.pending_control')
        memory.store(record + 8, memory.load(record + 8, 4) + 1, 4, source='request.pending_owner_add')
        if _Map(runtime, receiver + 24).insert_node(_signed64(sequence), node) != node:
            release_record(runtime, record)
            runtime._free_allocation(node)
    finally:
        from .primary_client_configuration_scope import normal_cleanup
        if normal_cleanup(runtime):
            _invoke(runtime, 0x75B0A0, receiver + 56)


def _business_callback(runtime, active, pointer, count, success, error):
    if not active:
        return
    memory, base = runtime.memory, runtime.image_base
    target = memory.load(memory.load(active, 8) + 40, 8)
    if target not in (base + 0xBDCA30, base + 0x1BF44D0, base + 0x2DF14A0, base + 0x2DE0C10, base + 0x1C51410) and not (
            memory.load(active, 8) == base + 0x414A078 and target == base + 0x1C40940):
        raise PrimarySemanticUnavailable('enhanced request business callback is not bound')
    frame, rbp = _frame(runtime, 64, 'enhanced.request_business_arguments')
    try:
        memory.store(frame, pointer, 8, source='request.business_pointer')
        memory.store(frame + 8, count & 0xFFFFFFFF, 4, source='request.business_count')
        memory.store(frame + 12, success & 255, 1, source='request.business_success')
        memory.store(frame + 16, error & 0xFFFFFFFF, 4, source='request.business_error')
        _invoke(runtime, target - base, active, frame, frame + 8, frame + 12, frame + 16)
    finally:
        from .primary_client_configuration_scope import normal_cleanup
        if normal_cleanup(runtime):
            memory.unmap(frame)


def send_enhanced(runtime, receiver, command, body, function, metadata, mode):
    memory = runtime.memory
    record = 0
    frame, _ = _frame(runtime, 48, '1CE3390.enhanced_send_arguments')
    try:
        error = 907 if not memory.load(receiver + 8, 8) else 0
        if not error and not _timed_admitted(runtime, receiver, command):
            error = 1999
        if not error:
            from .primary_client_configuration_scope import current_request
            if current_request(runtime) is not None:
                _invoke(runtime,0x1CE4EF0,receiver,frame+24,command,body,mode)
                record = memory.load(frame+32,8)
            else:
                record = _enhanced_record(runtime, receiver, command, body, mode)
            if not record:
                error = 4
        if record:
            _cache_manager(runtime)
            if _enhanced_duplicate(runtime, metadata, record + 48, record + 24):
                runtime.events.append(('request.enhanced_duplicate_suppressed',))
                return
        if error:
            _zero_string(runtime).write_to(frame)
            _business_callback(runtime, memory.load(function + 32, 8), frame + 1, 0, 0, error)
            return
        registration, _ = _frame(runtime, 40, '1CE4CDC.registration_callback_copy')
        memory.write(registration, bytes(40), source='1CE4CDC.registration_callback_empty')
        try:
            _clone_function(runtime, function, registration + 8)
            from .primary_client_configuration_scope import current_request
            client = current_request(runtime)
            if client is not None:
                runtime.events.append(('configuration.enhanced_registration_unavailable',
                    runtime.image_base + 0x1CE5D00, receiver, record + 24, record, registration))
                raise PrimarySemanticUnavailable('1CE4D13 -> 1CE5D00 enhanced source registration helper is unavailable')
            _register_enhanced(runtime, receiver, record, registration)
        finally:
            from .primary_client_configuration_scope import normal_cleanup
            if normal_cleanup(runtime):
                _destroy_function(runtime, registration + 8)
                memory.unmap(registration)
        transport = memory.load(receiver + 8, 8)
        target = memory.load(memory.load(transport, 8) + 8, 8)
        binding = runtime.request_transport
        if binding is None or target != binding.send_address:
            raise PrimarySemanticUnavailable('enhanced request requires its actual bound transport send callback')
        packet = _String.read(runtime, record + 96)
        pointer = packet.get(16, 8) if packet.get(0, 1) & 1 else record + 97
        _String.read(runtime, record + 48).clone().write_to(frame)
        sequence = memory.load(record + 128, 8)
        runtime.events.append(('request.enhanced_pending_dispatch', sequence, record))
        binding.send(runtime, transport, frame, pointer, len(packet.value()) & 0xFFFFFFFF, sequence)
    finally:
        from .primary_client_configuration_scope import normal_cleanup
        if normal_cleanup(runtime):
            if record:
                release_record(runtime, record)
            _destroy_function(runtime, function + 8)
            memory.unmap(frame)


def _erase_enhanced(runtime, receiver, sequence):
    memory = runtime.memory
    _invoke(runtime, 0x75B070, receiver + 56)
    try:
        table = _Map(runtime, receiver + 24)
        node = table.find(_signed64(sequence))
        if node:
            record = memory.load(node + 48, 8)
            table.erase(node)
            release_record(runtime, record)
            runtime._free_allocation(node)
    finally:
        _invoke(runtime, 0x75B0A0, receiver + 56)


def _enhanced_audit_state(runtime, failed):
    from . import primary_request_audit as audit
    from contextlib import nullcontext
    claim = _enhanced_audit_claim(runtime, failed)
    with claim if claim is not None else nullcontext():
        if failed:
            audit.finish_failure(runtime)
        for rva in (0x1BF75A0, 0x1BF8090):
            with claim.step(rva) if claim is not None else nullcontext():
                _invoke(runtime, rva, int(failed), 9, 1, 1)


def _enhanced_audit_claim(runtime, failed):
    if getattr(runtime, 'primary_backend', 'reference') != 'direct':
        return None
    import sys
    from .primary_request_audit_scope import _FACTORY, _RequestAuditClaim
    from .primary_signer import PrimarySigner

    class Claim(_RequestAuditClaim):
        _arguments = (int(failed), 9, 1, 1)

        def valid(self):
            from threading import get_ident
            frame = sys._getframe(1)
            while frame is not None and frame is not self.source:
                frame = frame.f_back
            source, completion, public = self.source, self.completion, self.public
            current = public.f_locals if public is not None else {}
            pending = completion.f_locals if completion is not None else {}
            scope, runtime = self.scope, self.runtime
            return (self.active and get_ident() == self.thread and frame is source and
                source.f_code is _enhanced_audit_state.__code__ and source.f_locals.get('runtime') is runtime and
                source.f_locals.get('failed') is failed and source.f_back is completion and
                completion.f_code is _complete_enhanced.__code__ and
                public.f_code is PrimarySigner.complete_request.__code__ and
                current.get('self') is self.owner.signer and current.get('runtime') is runtime and
                current.get('command_address') == pending.get('command') and
                current.get('pointer') == pending.get('pointer') and
                len(current.get('response', b'')) == pending.get('count') and
                all(current.get(key) == pending.get(key) for key in ('success', 'sequence', 'error')) and
                pending.get('runtime') is runtime and pending.get('consume_command') is False and
                pending.get('receiver') == runtime.image_base + 0x6751AB8 and
                runtime.memory.load(runtime.image_base + 0x6751B30, 4) & 1 and
                bool(pending.get('success', 0) & 255) is not failed and
                self._arguments == (int(failed), 9, 1, 1) and scope.public_owner is self.owner and
                scope._request_audit is self and scope._valid_public() and self.owner.serial == self.serial and
                runtime.__dict__.get('_primary_direct_scope') is scope and runtime._active_main is None and
                runtime._main_generation == self.generation and not runtime._active_failed)

        def __enter__(self):
            self.scope._request_audit = self
            try:
                self.require()
            except BaseException:
                self.scope._request_audit = None
                self.active = False
                self.source = self.completion = self.public = None
                raise
            return self

        def __exit__(self, kind, value, traceback):
            try:
                if kind is None:
                    self.require()
                    if self.stage != 'complete' or not self.status_completed:
                        raise PrimarySemanticUnavailable('enhanced audit pair did not complete its ordered source update')
                    self.scope.report['enhancedRequestAudit'] = dict(completed=True, failed=failed,
                        publicSerial=self.serial, materialInitialized=self.material_used)
            finally:
                self.active = False
                self.source = self.completion = self.public = None
                if self.scope._request_audit is self:
                    self.scope._request_audit = None
                elif kind is None:
                    raise PrimarySemanticUnavailable('enhanced audit claim ownership changed before exit')

    scope = runtime.__dict__.get('_primary_direct_scope')
    source = sys._getframe(1)
    frame, public = source, None
    while frame is not None:
        if frame.f_code is PrimarySigner.complete_request.__code__:
            public = frame
            break
        frame = frame.f_back
    if (scope is None or not scope._valid_public() or source.f_code is not _enhanced_audit_state.__code__ or
            source.f_back.f_code is not _complete_enhanced.__code__ or public is None or
            scope._request_audit is not None or scope._caller is not None or scope._status_host is not None or
            scope._audit is not None or runtime._program_calls):
        raise PrimarySemanticUnavailable('enhanced audit requires its actual public completion source')
    return Claim(scope, source, source.f_back, public, _FACTORY)


def _complete_enhanced(runtime, receiver, command, pointer, count, success, sequence, error, *, consume_command):
    from . import primary_request_audit as audit
    memory, base = runtime.memory, runtime.image_base
    if receiver != _invoke(runtime, 0xBA21A0):
        raise PrimarySemanticUnavailable('enhanced completion requires the constructed SDK receiver gate')
    frame, rbp = _frame(runtime, 0x348, '1CE82B0.enhanced_completion_frame')
    event, columns = rbp - 32, rbp + 592
    record, wire, result = 0, None, None
    audit.construct(runtime, event)
    try:
        _invoke(runtime, 0x75B070, receiver + 56)
        try:
            node = _Map(runtime, receiver + 24).find(_signed64(sequence))
            if node:
                alias, record = memory.load(node + 40, 8), memory.load(node + 48, 8)
                if record:
                    if alias and alias != record + 24:
                        raise PrimarySemanticUnavailable('enhanced completion requires its shared-record alias')
                    memory.store(record + 8, memory.load(record + 8, 4) + 1, 4, source='request.completion_owner_add')
                if not alias:
                    return 'no_pending'
        finally:
            _invoke(runtime, 0x75B0A0, receiver + 56)
        if not record or not memory.load(record + 168, 8):
            runtime.events.append(('request.completion_without_pending', sequence))
            return 'no_pending'
        selected = _String.read(runtime, record + 48).value()
        audit.annotate(runtime, event, _COMMANDS.index(selected) if selected in _COMMANDS else None,
                       _String.read(runtime, record + 24).value())
        empty_response = bool(success & 255) and not count & 0xFFFFFFFF
        if success & 255:
            _enhanced_audit_state(runtime, False)
        if empty_response:
            result_pointer, result_count, business_success, business_error = pointer, 0, 1, 0
        elif success & 255:
            wire = _String.construct(runtime, memory.read(pointer, count & 0xFFFFFFFF))
            wire.write_to(rbp + 496)
            memory.store(rbp + 448, 0, 8, source='enhanced.response_extra_initial')
            _invoke(runtime, 0x1CD3CB0, rbp + 392, rbp + 496,
                    int(selected in (_COMMANDS[0], _COMMANDS[2])), record + 72, rbp + 444, rbp + 448)
            result = _String.read(runtime, rbp + 392)
            status, seconds = memory.load(rbp + 444, 4), memory.load(rbp + 448, 8)
            business_success, business_error = int(status == 0), status
            if seconds:
                business_success, business_error = 0, 1999
                _store_timed(runtime, receiver, record + 24, seconds)
            result_pointer = result.get(16, 8) if result.get(0, 1) & 1 else rbp + 393
            result_count = len(result.value())
        else:
            result_pointer, result_count, business_success = pointer, count & 0xFFFFFFFF, 0
            transport_error = error & 0xFFFFFFFF
            business_error = (transport_error + 899) & 0xFFFFFFFF if transport_error else 999
        _business_callback(runtime, memory.load(record + 168, 8), result_pointer, result_count,
                           business_success, business_error)
        _erase_enhanced(runtime, receiver, sequence)
        if not success & 255:
            audit.submit(runtime, event, columns, -3000, error)
            _enhanced_audit_state(runtime, True)
        elif not empty_response:
            audit.submit(runtime, event, columns, status)
        runtime.events.append(('request.completion_consumed', sequence, record))
        return 'dispatched'
    finally:
        if result is not None:
            result.destroy()
        if wire is not None:
            wire.destroy()
        if record:
            release_record(runtime, record)
        audit.destroy(runtime, event)
        if consume_command:
            _String.read(runtime, command).destroy()
        memory.unmap(frame)


def invoke(runtime, rva, values):
    if rva == 0x1BF8AC and len(values) == 6:
        return _records_emplace(runtime,*values)
    if rva == 0x1D04800 and len(values) == 1:
        return _scratch_initialize(runtime,*values)
    if rva == 0x1CF41A0 and len(values) == 3:
        return _pending_emplace(runtime,*values)
    if rva == 0x1CE8160 and len(values) == 5:
        return _presend(runtime,*values)
    if rva == 0x1CE3390 and len(values) == 6:
        return send_enhanced(runtime, *values)
    if rva == 0x1CE82B0 and len(values) == 7:
        return _complete_enhanced(runtime, *values, consume_command=True)
    if rva == 0x1CE4EF0 and len(values) == 5:
        receiver, output, command, body, mode = values
        record = _enhanced_record(runtime, receiver, command, body, mode)
        runtime.memory.store(output, record + 24 if record else 0, 8, source='1CE574A.request_value')
        runtime.memory.store(output + 8, record, 8, source='1CE5751.request_control')
        return output
    if rva == 0x1CE6300 and len(values) == 2:
        return _timed_admitted(runtime, *values)
    if rva == 0x1CE6850 and len(values) == 4:
        return _enhanced_duplicate(runtime, *values[1:])
    if rva in (0x75B070, 0x75B0A0) and len(values) == 1:
        return _critical(runtime, values[0], rva == 0x75B070)
    if rva == 0x1CE9930 and len(values) == 7:
        return complete(runtime, *values)
    if rva == 0x1CF2D00 and len(values) == 3:
        context, command, tag = values
        return duplicate(runtime, context, _String.read(runtime, command).value(), _String.read(runtime, tag).value())
    if rva == 0x1CF4110 and len(values) == 1:
        record = values[0]
        _destroy_function(runtime, record + 144)
        for offset in (96, 72, 48, 24):
            _String.read(runtime, record + offset).destroy()
        return None
    raise InputError('unsupported request transport entry or argument count')
