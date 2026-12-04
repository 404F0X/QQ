"""QQ52230 heartbeat scheduler tasks and their Source ownership.

The six unsupported typed executes remain explicit failures. These tasks are
independent of the device-record collector and its execution capability.
"""
from dataclasses import dataclass
from contextlib import contextmanager
import sys

from .errors import InputError
from .primary_logger import _String, _Tree
from .primary_worker_consumer import _invoke
from .primary_vm import PrimaryProgramLimit, PrimarySemanticUnavailable


@dataclass(frozen=True)
class TaskKind:
    identifier: int
    name: str
    factory: int
    table: int
    execute: int
    size: int


TASK_KINDS = (
    TaskKind(2, 'EstTask', 0x1C41E70, 0x414A368, 0xBCD9A0, 0x148),
    TaskKind(5, 'KeyExchangeTask', 0x1C42270, 0x414A448, 0x1C42620, 0x130),
    TaskKind(3, 'AntiIsolateTask', 0x1C42C30, 0x414A528, 0x1C43000, 0x148),
    TaskKind(7, 'DeviceTokenTask', 0x1C47080, 0x414A7C8, 0x1C47430, 0x130),
    TaskKind(8, 'DeviceCheckTask', 0x1C4C920, 0x414A8A8, 0x1C4CCF0, 0x148),
    TaskKind(10, 'LightSignTailTask', 0x1C4F240, 0x414A988, 0x1C4F5F0, 0x130),
    TaskKind(12, 'DeviceModuleCheckTask', 0x1C4F740, 0x414AA68, 0x1C4FB10, 0x148),
)
_BY_TABLE = {kind.table: kind for kind in TASK_KINDS}
_BY_FACTORY = {kind.factory: kind for kind in TASK_KINDS}
_AGGREGATE_STRINGS = (0x10, 0x28, 0x40, 0x58, 0x70, 0x90)
_BASE_TABLES = (0x414A238, 0x4149EE8)
_QUEUE_LIMIT = 1 << 20
_BOX_TABLE = 0x414A078
_CAPTURE_TABLE = 0x4149D88
_BOX_METHODS = (0x1C40650, 0x1C406C0, 0x1C40790, 0x1C408A0,
                0x1C408F0, 0x1C40940, 0x1C40970, 0x1C409D0)
_CAPTURE_METHODS = (0x142A0, 0x1C39A50, 0x1C39A70, 0x28F0,
                    0x1FE0, 0x1C39AA0, 0x1C39AD0, 0x1C39B30)
_CARRIER_CLONES = ((0x1C41E40, 0x1C41E50), (0x1C42240, 0x1C42250),
                   (0x1C42C00, 0x1C42C10), (0x1C47050, 0x1C47060),
                   (0x1C4C8F0, 0x1C4C900), (0x1C4F210, 0x1C4F220),
                   (0x1C4F710, 0x1C4F720))
_WRAPPER_TABLE = 0x4149968


class HeartbeatScheduler:
    """One Source M/W pair tied to the original Windows owner and allocator."""
    def __init__(self, runtime, owner, outer):
        from .primary_client_configuration_scope import _OWNERS, image_for
        original = _OWNERS.get(owner)
        if original is None or original[2] is not runtime or getattr(runtime, '_feature4_scheduler', None) is not None:
            raise InputError('heartbeat scheduler requires its original fresh Windows owner')
        self.runtime, self.owner, self.original = runtime, owner, original
        self.image, self.service = image_for(runtime), original[1]
        self.outer = outer
        self.manager = runtime.memory.load(outer, 8)
        self.worker = runtime.memory.load(self.manager + 0x68, 8)
        self.allocations = tuple((pointer, runtime._custom_allocator_backend.records.get(pointer),
                                  runtime.memory._span(pointer, size)[0], size)
                                 for pointer, size in ((outer, 8), (self.manager, 0x70), (self.worker, 0xA8)))
        if any(record is None for pointer, record, region, size in self.allocations):
            raise InputError('heartbeat scheduler lacks its Source singleton allocations')
        self.callbacks, self.batches, self.failures = set(), [], []
        self.closing = self.closed = False
        runtime._feature4_scheduler = self

    def validate(self):
        from .primary_client_configuration_scope import _OWNERS
        runtime, owner, service = self.runtime, self.owner, self.service
        if (getattr(runtime, '_feature4_scheduler', None) is not self or _OWNERS.get(owner) is not self.original or
                owner._threads is not service or owner._signer is not self.image.signer or
                owner._registrar is not self.original[3] or service._runtime is not runtime or
                runtime.memory.load(runtime.image_base + 0x677CEE8, 8) != self.outer or
                runtime.memory.load(self.outer, 8) != self.manager or
                runtime.memory.load(self.manager + 0x68, 8) != self.worker or self.closed):
            raise InputError('heartbeat scheduler original owner/singleton changed')
        self.image.validate(runtime)
        backend = runtime._custom_allocator_backend
        for pointer, record, region, size in self.allocations:
            actual, offset = runtime.memory._span(pointer, size)
            if backend.records.get(pointer) is not record or actual is not region or offset or len(region.data) != size:
                raise InputError('heartbeat scheduler Source allocation backing changed')
        return self

    def lock(self, address):
        self.validate()
        return self.service.heartbeat_lock(self.runtime, address)

    def configuration(self):
        runtime, memory, base = self.runtime, self.runtime.memory, self.runtime.image_base
        with self.lock(base + 0x677CEE0):
            pointer = memory.load(base + 0x677CED8, 8)
            if not pointer:
                pointer = runtime._operator_new(0xA8)
                memory.store(pointer, 3600, 4, source='1C35AD0.configuration_default_period')
                for offset in (8, 0x20, 0x38, 0x50, 0x68, 0x88):
                    memory.store(pointer + offset, 0, 2, source='1C35AD0.configuration_empty_String')
                memory.store(pointer + 0x80, 0, 4, source='1C35AD0.configuration_DWORD')
                memory.store(pointer + 0xA0, 0, 8, source='1C35AD0.configuration_lock')
                memory.store(base + 0x677CED8, pointer, 8, source='1C35AD0.configuration_singleton_publish')
        return pointer

    @contextmanager
    def configuration_snapshot(self):
        from .primary_worker_response import _frame
        runtime = self.runtime
        configuration = self.configuration()
        snapshot, unused = _frame(runtime, 0x98, '1C32E50.heartbeat_configuration_snapshot')
        try:
            with self.lock(configuration + 0xA0):
                for offset in (0, 0x18, 0x30, 0x48, 0x60, 0x80):
                    _String.read(runtime, configuration + 8 + offset).clone().write_to(snapshot + offset)
                runtime.memory.copy_disjoint(snapshot + 0x78, configuration + 0x80, 4,
                                             label='1C32E50.configuration_snapshot_DWORD')
            yield snapshot
            for offset in (0x80, 0x60, 0x48, 0x30, 0x18, 0):
                _String.read(runtime, snapshot + offset).destroy()
            runtime.memory.unmap(snapshot)
        except BaseException as error:
            self.failures.append(error)
            error.add_note(f'heartbeat configuration snapshot retained at {snapshot:X}')
            raise

    def manager_step(self):
        self.validate()
        runtime, memory = self.runtime, self.runtime.memory
        if not memory.load(self.manager + 8, 1):
            return
        configuration = self.configuration()
        period = memory.load(configuration, 4)
        if period >= 61 and period != memory.load(self.manager + 0x18, 4):
            memory.store(self.manager + 0x18, period, 4, source='1C35AD0.manager_period_update')
        self.service.heartbeat_start(runtime, self.worker)
        with self.lock(self.worker + 0x78):
            counter = memory.load(self.manager + 0x60, 4)
            memory.store(self.manager + 0x60, (counter + 1) & 0xFFFFFFFF, 4,
                         source='1C35AD0.manager_counter_advance')
            with self.configuration_snapshot() as snapshot:
                task = construct_base_task(runtime, snapshot, counter)
            enqueue_locked(runtime, self.worker, task)

    def receive(self, pointer, count, counter, error):
        self.validate()
        runtime = self.runtime
        if error or not pointer or not count:
            runtime.events.append(('heartbeat.response_rejected', error, bool(pointer), count))
            return None
        status, parsed = parse_reply(runtime, runtime.memory.read(pointer, count))
        if status != 0x100:
            runtime.events.append(('heartbeat.response_parse_failed', status))
            return None
        try:
            with self.lock(self.worker + 0x78):
                if parsed.count:
                    with self.configuration_snapshot() as snapshot:
                        ack = construct_base_task(runtime, snapshot, counter, parsed.frame)
                    enqueue_locked(runtime, self.worker, ack)
                    for descriptor in parsed.descriptors():
                        with self.configuration_snapshot() as snapshot:
                            with self.lock(self.worker + 0xA0):
                                task = _descriptor_task_locked(runtime, self.worker, snapshot, counter, parsed, descriptor)
                        if task:
                            enqueue_locked(runtime, self.worker, task)
            parsed.destroy()
        except BaseException as failure:
            self.failures.append(failure)
            # Parsed ownership and any already-published task prefix remain
            # owned on failure; the Source callback has no rollback contract.
            failure.add_note(f'heartbeat callback parsed ownership retained at {parsed.frame:X}')
            raise
        runtime.events.append(('heartbeat.response_applied', self.worker, counter, parsed.count))
        return None

    def worker_step(self):
        self.validate()
        runtime, memory = self.runtime, self.runtime.memory
        with self.lock(self.worker + 0x78):
            batch = take_queue_locked(runtime, self.worker)
        self.batches.append(batch)
        try:
            for item, generation, task in batch.items():
                if not memory.load(self.worker + 8, 1):
                    break
                configuration = self.configuration()
                with self.lock(configuration + 0xA0):
                    eligible = task_is_current(runtime, self.worker, generation, task, configuration + 8)
                if not eligible:
                    continue
                execute_task(runtime, task)
                # Source mode1 f3 reads the singleton header, independently of
                # the M and W timer fields (formal 1C36C05/1C36C69).
                submit_task(runtime, task, memory.load(configuration, 4))
            for item, generation, task in batch.items():
                batch.release_current(item, task)
            batch.finish()
        except BaseException as failure:
            self.failures.append(failure)
            failure.add_note(f'heartbeat taken batch retained at {batch.begin:X}, cursor {batch.cursor:X}')
            raise
        self.batches.remove(batch)


def secondary_creation(service, context, start, control, task):
    runtime = service._runtime
    scheduler = getattr(runtime, '_feature4_scheduler', None)
    if type(scheduler) is not HeartbeatScheduler or scheduler.service is not service:
        raise PrimarySemanticUnavailable('heartbeat thread creation has no original scheduler service')
    scheduler.validate()
    memory, base = runtime.memory, runtime.image_base
    if (memory.load(control + 8, 8) != base + 0x36E0 or memory.load(control + 16, 8) != task or
            memory.load(task, 8) != base + 0x414A1B8):
        raise InputError('heartbeat thread differs from its actual Source shared-state chain')
    obj = memory.load(task + 0x38, 8)
    if obj not in (scheduler.manager, scheduler.worker) or not memory.load(obj + 8, 1):
        raise InputError('heartbeat thread Source object is not running or not owned')
    record = runtime._custom_allocator_backend.records.get(task)
    region, offset = memory._span(task, 0x40)
    if record is None or record[0] is not region or record[1] != 0x40 or offset or len(region.data) != 0x40:
        raise InputError('heartbeat shared state has no actual 0x40 Source allocation')
    return obj


def thread_entry(runtime, sharedstate):
    owner = current_owner(runtime)
    scheduler = runtime._feature4_scheduler.validate()
    obj = runtime.memory.load(sharedstate + 0x38, 8)
    if owner.row.get('task') != sharedstate or owner.row.get('_heartbeat_object') != obj:
        raise InputError('heartbeat entry differs from its captured shared state')
    with scheduler.lock(obj + 0x50):
        hook = runtime.memory.load(obj + 0x58, 8)
        if hook:
            _virtual(runtime, hook, 0)
    def step():
        if obj == scheduler.manager:
            scheduler.manager_step()
        elif obj == scheduler.worker:
            scheduler.worker_step()
        else:
            raise InputError('heartbeat entry object is not M or W')
    step()
    while runtime.memory.load(obj + 8, 1):
        timeout = (runtime.memory.load(obj + 0x18, 4) * 1000) & 0xFFFFFFFF
        with scheduler.service.heartbeat_lock(runtime, obj + 0x30) as wait_lock:
            scheduler.service.heartbeat_wait(runtime, obj, timeout, lock=wait_lock)
            if runtime.memory.load(obj + 8, 1):
                step()
    with scheduler.lock(obj + 0x50):
        hook = runtime.memory.load(obj + 0x58, 8)
        if hook:
            _virtual(runtime, hook, 8)
    scheduler.service.heartbeat_complete(runtime, sharedstate)
    return None


def stop_for_close(service):
    scheduler = getattr(service._runtime, '_feature4_scheduler', None)
    if scheduler is None:
        return
    if type(scheduler) is not HeartbeatScheduler or scheduler.service is not service:
        raise InputError('heartbeat close scheduler service changed')
    scheduler.validate()
    scheduler.closing = True
    stop_object(scheduler.runtime, scheduler.manager)


def stop_object(runtime, obj):
    scheduler = getattr(runtime, '_feature4_scheduler', None)
    if type(scheduler) is not HeartbeatScheduler or obj not in (scheduler.manager, scheduler.worker):
        raise InputError('heartbeat stop requires its actual M or W Source object')
    scheduler.validate()
    with scheduler.lock(obj + 0x10):
        if runtime.memory.load(obj + 8, 1):
            scheduler.service.heartbeat_wake(runtime, obj)
            runtime.memory.store(obj + 8, 0, 1, source='D45A00.heartbeat_stop_flag')
    if obj == scheduler.manager:
        stop_object(runtime, scheduler.worker)


def finish_for_close(service):
    scheduler = getattr(service._runtime, '_feature4_scheduler', None)
    if scheduler is None:
        return
    scheduler.validate()
    if (scheduler.service is not service or not scheduler.closing or scheduler.callbacks or scheduler.batches or scheduler.failures or
            any(row.get('_kind') == 'heartbeat' and (not row['joined'] or not row['handle_closed']) for row in service._threads)):
        raise PrimarySemanticUnavailable('heartbeat close retains callback/task/thread ownership dependencies')
    # A late callback may publish tasks after Source stop. They are still owned
    # and receive the same common cleanup before any singleton can retire.
    with scheduler.lock(scheduler.worker + 0x78):
        batch = take_queue_locked(scheduler.runtime, scheduler.worker)
    scheduler.batches.append(batch)
    for item, generation, task in batch.items():
        batch.release_current(item, task)
    batch.finish()
    scheduler.batches.remove(batch)
    with scheduler.lock(scheduler.worker + 0xA0):
        tree = RegistrationTree(scheduler.runtime, scheduler.worker + 0x88)
        for node in list(tree.nodes()):
            active = scheduler.runtime.memory.load(node + 0x48, 8)
            _destroy_callable(scheduler.runtime, active, node + 0x28)
            scheduler.runtime._free_allocation(node)
        scheduler.runtime.memory.store(scheduler.worker + 0x88, scheduler.worker + 0x90, 8, source='heartbeat.retired_factory_begin')
        scheduler.runtime.memory.write(scheduler.worker + 0x90, bytes(16), source='heartbeat.retired_factory_root_count')


def registration_image(base):
    tables = [(_WRAPPER_TABLE, (0x1C333F0, 0x1C33440, 0x1C334A0,
                                0x1C33540, 0x1C33570, 0x1C335B0))]
    for kind, clones in zip(TASK_KINDS, _CARRIER_CLONES):
        tables.append((kind.table - 0x50, (0x142A0, *clones, 0x28F0, 0x1FE0, kind.factory)))
    return tuple((table, b''.join((base + rva).to_bytes(8, 'little') for rva in methods), True)
                 for table, methods in tables)


def source_image(signer):
    from .primary_memory import PrimaryMemoryLimit
    base = signer.image_base
    tables = [(0x41497F0, (0x1C2F470,)), (0x4149868, (0x1C31810,)),
              (0x4149F78, (0x1C3E950,)), (0x414A1B8, (0xD46CC0, 0x1BF5070, 0x1C413E0)),
              (0x414A238, (0x1C2F2D0, 0xB8E60, 0x5C7470, 0x28F0)),
              (0x4149EE8, (0x1C2F2D0, 0xB8E60, 0x1728660, 0x28F0))]
    for kind in TASK_KINDS:
        methods = (0x1C2E3C0, 0xB8E60, 0x375AE0, 0x1C2E5B0, kind.execute) if kind.size == 0x148 else (
            0x1C2F2D0, 0xB8E60, 0x375AE0, kind.execute)
        tables.append((kind.table, methods))
    spans = callback_image(base) + registration_image(base) + tuple(
        (table, b''.join((base + rva).to_bytes(8, 'little') for rva in methods), True)
        for table, methods in tables)
    spans += ((0x677CEB0, bytes(1), False), (0x677CED8, bytes(16), False))
    missing = []
    for rva, raw, readonly in spans:
        try:
            actual = signer.memory.read(base + rva, len(raw))
        except PrimaryMemoryLimit:
            missing.append((rva, raw, readonly))
        else:
            if actual != raw:
                raise InputError('heartbeat fixed Source image disagrees with installed backing')
    return tuple(missing)


def feature_action(runtime):
    from .primary_client_configuration import _cold_get
    from .primary_client_configuration_startup import _public_cold_owner
    from .primary_worker_response import _frame
    memory, base = runtime.memory, runtime.image_base
    if memory.load(base + 0x677CEB0, 1):
        return 0xBDC3A537
    owner, original, lease, operation = _public_cold_owner(runtime)
    for kind in TASK_KINDS:
        outer = _cold_get(runtime)
        manager = memory.load(outer, 8)
        frame, unused = _frame(runtime, 0x28, '1C41C20.heartbeat_factory_carrier')
        memory.store(frame + 8, base + kind.table - 0x50, 8, source='1C41C20.factory_carrier_vtable')
        memory.store(frame + 0x20, frame + 8, 8, source='1C41C20.factory_carrier_active')
        if manager and memory.load(manager + 0x68, 8):
            scheduler = getattr(runtime, '_feature4_scheduler', None)
            if scheduler is None:
                scheduler = HeartbeatScheduler(runtime, owner, outer)
            scheduler.validate()
            try:
                wrapped = wrap_factory(runtime, frame)
                with scheduler.lock(scheduler.worker + 0xA0):
                    register_locked(runtime, scheduler.worker, kind.identifier, wrapped)
            except BaseException as failure:
                scheduler.failures.append(failure)
                failure.add_note(f'heartbeat registration ID {kind.identifier} did not complete; previous prefix preserved')
                raise
        _destroy_callable(runtime, memory.load(frame + 0x20, 8), frame + 8)
        memory.unmap(frame)
    outer = _cold_get(runtime)
    manager = memory.load(outer, 8)
    if manager:
        runtime._feature4_scheduler.service.heartbeat_start(runtime, manager)
    memory.store(base + 0x677CEB0, 1, 1, source='1C41E0F.heartbeat_once_normal_tail')
    return 0xBDC3A537


class RegistrationTree(_Tree):
    """W's unsigned-DWORD tree, with the shared Source rotations only."""
    def find(self, identifier):
        node = self.load(self.address, 8)
        for _ in range(4096):
            if not node:
                return 0
            present = self.load(node, 0x20, 4)
            if present == identifier:
                return node
            node = self.load(node, 8 if present < identifier else 0)
        raise PrimaryProgramLimit('heartbeat factory lookup exceeds its bounded tree')

    def emplace(self, identifier):
        if type(identifier) is not int or not 0 <= identifier <= 0xFFFFFFFF:
            raise InputError('heartbeat registration requires an unsigned DWORD ID')
        parent = slot = self.address + 8
        node = self.load(slot)
        for _ in range(4096):
            if not node:
                node = self.runtime._operator_new(0x50)
                self.memory.write(node, bytes(16), source='heartbeat.registration_children')
                self.store(node, 16, parent)
                self.store(node, 0x20, identifier, 4)
                self.store(node, 0x48, 0)
                self.store(slot, 0, node)
                begin = self.load(self.address)
                left = self.load(begin)
                if left:
                    self.store(self.address, 0, left)
                self.balance(self.load(self.address, 8), node)
                self.store(self.address, 16, self.load(self.address, 16) + 1)
                return node
            present = self.load(node, 0x20, 4)
            if identifier == present:
                return node
            parent, slot = node, node + (8 if present < identifier else 0)
            node = self.load(slot)
        raise PrimaryProgramLimit('heartbeat registration exceeds its bounded tree')


def wrap_factory(runtime, carrier):
    wrapper = runtime._operator_new(0x30)
    try:
        runtime.memory.store(wrapper, runtime.image_base + _WRAPPER_TABLE, 8,
                             source='1C33260.factory_wrapper_vtable')
        _clone_callable(runtime, runtime.memory.load(carrier + 0x20, 8), carrier + 8,
                        wrapper + 0x10, wrapper + 0x28)
    except BaseException as error:
        runtime.events.append(('heartbeat.factory_clone_failed', wrapper, carrier, type(error).__name__))
        error.add_note(f'heartbeat partial factory wrapper retained at {wrapper:X}')
        raise
    return wrapper


def destroy_factory_wrapper(runtime, wrapper, *, free):
    _destroy_callable(runtime, runtime.memory.load(wrapper + 0x28, 8), wrapper + 0x10)
    if free:
        runtime._free_allocation(wrapper)


def register_locked(runtime, worker, identifier, wrapper):
    """Install a cloned wrapper under W+A0, destroying the replaced value."""
    tree = RegistrationTree(runtime, worker + 0x88)
    node = tree.emplace(identifier)
    previous = runtime.memory.load(node + 0x48, 8)
    # Both values are heap wrappers; BED870's heap/heap arm swaps pointers.
    runtime.memory.store(node + 0x48, wrapper, 8, source='BED8A5.registration_new_owner')
    if previous:
        try:
            _destroy_callable(runtime, previous, node + 0x28)
        except BaseException as error:
            runtime.events.append(('heartbeat.replaced_factory_cleanup_failed', node, previous, wrapper, type(error).__name__))
            error.add_note(f'heartbeat replaced factory retained at {previous:X}; new owner {wrapper:X} already published')
            raise
    return node


def callback_image(base):
    return tuple((table, b''.join((base + rva).to_bytes(8, 'little') for rva in methods), True)
                 for table, methods in ((_BOX_TABLE, _BOX_METHODS), (_CAPTURE_TABLE, _CAPTURE_METHODS)))


def _virtual(runtime, active, slot, *arguments):
    return _invoke(runtime, runtime.memory.load(runtime.memory.load(active, 8) + slot, 8) - runtime.image_base,
                   active, *arguments)


def _clone_callable(runtime, active, inline, destination, slot):
    if not active:
        runtime.memory.store(slot, 0, 8, source='heartbeat.empty_callback_clone')
    elif active == inline:
        runtime.memory.store(slot, destination, 8, source='heartbeat.inline_callback_clone_owner')
        _virtual(runtime, active, 8, destination)
    else:
        runtime.memory.store(slot, _virtual(runtime, active, 16), 8, source='heartbeat.heap_callback_clone_owner')


def _destroy_callable(runtime, active, inline):
    if active:
        _virtual(runtime, active, 24 if active == inline else 32)


def construct_callback(runtime, source):
    """1C3E7E0 moves {String, DWORD, callable} into the owned 0x50 box."""
    memory = runtime.memory
    box = runtime._operator_new(0x50)
    memory.store(box, runtime.image_base + _BOX_TABLE, 8, source='1C3E7E0.callback_box_vtable')
    memory.copy_disjoint(box + 8, source, 24, label='1C3E7E0.callback_tag_move')
    memory.write(source, bytes(24), source='1C3E7E0.moved_tag_clear')
    memory.copy_disjoint(box + 0x20, source + 0x18, 4, label='1C3E7E0.callback_counter')
    active = memory.load(source + 0x40, 8)
    if active and active != source + 0x28:
        memory.store(box + 0x48, active, 8, source='1C3E7E0.callback_heap_move')
        memory.store(source + 0x40, 0, 8, source='1C3E7E0.moved_callable_clear')
    else:
        _clone_callable(runtime, active, source + 0x28, box + 0x30, box + 0x48)
        _destroy_callable(runtime, active, source + 0x28)
    _retain_box(runtime, box)
    return box


def clone_callback(runtime, source, destination=None):
    memory = runtime.memory
    table = memory.load(source, 8) - runtime.image_base
    if table not in (_BOX_TABLE, _CAPTURE_TABLE):
        raise InputError('heartbeat callback clone requires its actual Source vtable')
    if destination is None:
        destination = runtime._operator_new(0x50 if table == _BOX_TABLE else 0x10)
    memory.store(destination, runtime.image_base + table, 8, source='heartbeat.callback_clone_vtable')
    if table == _CAPTURE_TABLE:
        memory.copy_disjoint(destination + 8, source + 8, 8, label='1C39A50.callback_raw_W_copy')
    else:
        _String.read(runtime, source + 8).clone().write_to(destination + 8)
        memory.copy_disjoint(destination + 0x20, source + 0x20, 4, label='1C406C0.callback_counter_copy')
        _clone_callable(runtime, memory.load(source + 0x48, 8), source + 0x30,
                        destination + 0x30, destination + 0x48)
        _retain_box(runtime, destination)
    return destination


def destroy_callback(runtime, box, *, free):
    if runtime.memory.load(box, 8) != runtime.image_base + _BOX_TABLE:
        raise InputError('heartbeat callback destruction requires its actual box')
    runtime.memory.store(box, runtime.image_base + _BOX_TABLE, 8, source='1C40650.callback_box_retype')
    _destroy_callable(runtime, runtime.memory.load(box + 0x48, 8), box + 0x30)
    _String.read(runtime, box + 8).destroy()
    scheduler = getattr(runtime, '_feature4_scheduler', None)
    if scheduler is not None:
        if type(scheduler) is not HeartbeatScheduler:
            raise InputError('heartbeat callback scheduler identity changed')
        scheduler.validate()
        if box not in scheduler.callbacks:
            raise InputError('heartbeat callback ownership was not retained')
        scheduler.callbacks.remove(box)
    if free:
        runtime._free_allocation(box)


def _retain_box(runtime, box):
    scheduler = getattr(runtime, '_feature4_scheduler', None)
    if scheduler is not None:
        if type(scheduler) is not HeartbeatScheduler:
            raise InputError('heartbeat callback scheduler identity changed')
        scheduler.validate()
        if box in scheduler.callbacks:
            raise InputError('heartbeat callback already retained')
        scheduler.callbacks.add(box)


def forward_callback(runtime, box, body, count, success, error):
    """1C40940 preserves reference ABI; heartbeat replaces error with AL^1."""
    if _String.read(runtime, box + 8).value() != b'heartbeat':
        return None
    active = runtime.memory.load(box + 0x48, 8)
    if not active:
        runtime.events.append(('heartbeat.reply_without_callback', box))
        return None
    from .primary_worker_response import _frame
    temporary, unused = _frame(runtime, 8, '1C409E0.heartbeat_callback_arguments')
    runtime.memory.copy_disjoint(temporary, box + 0x20, 4, label='1C40AAA.callback_counter')
    runtime.memory.store(temporary + 4, runtime.memory.load(success, 1) ^ 1, 4,
                         source='1C40AA2.callback_error_from_success')
    result = _virtual(runtime, active, 40, body, count, temporary, temporary + 4)
    runtime.memory.unmap(temporary)
    return result


def receive_callback(runtime, capture, body, count, counter, error):
    scheduler = getattr(runtime, '_feature4_scheduler', None)
    worker = runtime.memory.load(capture + 8, 8)
    if type(scheduler) is not HeartbeatScheduler or scheduler.worker != worker:
        raise PrimarySemanticUnavailable('heartbeat callback raw W has no live scheduler owner')
    scheduler.validate()
    return scheduler.receive(runtime.memory.load(body, 8), runtime.memory.load(count, 4),
                             runtime.memory.load(counter, 4), runtime.memory.load(error, 4))


def current_owner(runtime):
    from .primary_sign_lifecycle import _HeartbeatWorkerOwner
    owner = runtime.__dict__.get('_primary_heartbeat_worker_owner')
    if type(owner) is not _HeartbeatWorkerOwner or not owner.valid():
        raise PrimarySemanticUnavailable('heartbeat operation requires its actual running worker owner')
    return owner


def submit_task(runtime, task, period):
    """The real W consumer owns the arguments submitted to 1CE6920."""
    from .primary_worker_response import _frame
    owner = current_owner(runtime)
    scheduler = runtime._feature4_scheduler.validate()
    if owner.service is not scheduler.service or owner.row.get('_heartbeat_object') != scheduler.worker or owner.producer is not None:
        raise InputError('heartbeat request requires its W worker and one actual producer')
    tag, raw = task_payload(runtime, task, period)
    if not raw:
        runtime.events.append(('heartbeat.empty_payload', task, tag))
        return None
    frame, unused = _frame(runtime, 0x100, '1C36210.heartbeat_request_projection')
    memory = runtime.memory
    region, offset = memory._span(frame, 0x100)
    producer = dict(owner=owner, source=sys._getframe(), frame=frame, region=region, size=0x100,
                    task=task, tag=tag, payload=raw, claimed=False)
    owner.producer = producer
    try:
        _String.construct(runtime, tag).write_to(frame)
        _String.construct(runtime, raw).write_to(frame + 0x18)
        _String.construct(runtime, tag).write_to(frame + 0x90)
        memory.copy_disjoint(frame + 0xA8, task + 0xE0, 4, label='heartbeat.request_task_counter')
        active = memory.load(task + 0x28, 8)
        if active:
            _clone_callable(runtime, active, task + 0x10, frame + 0xB8, frame + 0xD0)
        else:
            memory.store(frame + 0xB8, runtime.image_base + _CAPTURE_TABLE, 8, source='heartbeat.default_W_callback_vtable')
            memory.store(frame + 0xC0, scheduler.worker, 8, source='heartbeat.default_raw_W_callback')
            memory.store(frame + 0xD0, frame + 0xB8, 8, source='heartbeat.default_inline_W_callback')
        box = construct_callback(runtime, frame + 0x90)
        memory.store(frame + 0x50, box, 8, source='heartbeat.request_callback_box_owner')
        for address in (frame + 0x60, frame + 0x78):
            memory.store(address, 0, 2, source='heartbeat.empty_request_metadata')
        payload = _String.read(runtime, frame + 0x18)
        pointer = payload.get(16, 8) if payload.get(0, 1) & 1 else frame + 0x19
        arguments = (_invoke(runtime, 0xBA21A0), frame, pointer, len(raw), frame + 0x30, frame + 0x60, 1)
        producer['arguments'] = arguments
        _invoke(runtime, 0x1CE6920, *arguments)
        payload.destroy()
        for address in (frame + 0x78, frame + 0x60):
            _String.read(runtime, address).destroy()
        memory.unmap(frame)
        owner.producer = None
    except BaseException as error:
        scheduler.failures.append(error)
        error.add_note(f'heartbeat request producer ownership retained at {frame:X}')
        raise
    return None


class UnsupportedTaskExecute(PrimarySemanticUnavailable):
    def __init__(self, kind):
        self.identifier, self.rva = kind.identifier, kind.execute
        super().__init__(f'heartbeat {kind.name} ID {kind.identifier} execute RVA {kind.execute:X} is not implemented')


def _kind(runtime, task):
    table = runtime.memory.load(task, 8) - runtime.image_base
    kind = _BY_TABLE.get(table)
    if kind is None and table not in _BASE_TABLES:
        raise PrimarySemanticUnavailable('heartbeat task has an unsupported actual vtable')
    return kind


def aggregate_value(runtime, address):
    from .primary_heartbeat_codec import HeartbeatAggregate
    memory = runtime.memory
    return HeartbeatAggregate(
        memory.load(address + 8, 4),
        *(_String.read(runtime, address + offset).value() for offset in _AGGREGATE_STRINGS[:5]),
        memory.load(address + 0x88, 4),
        _String.read(runtime, address + 0x90).value(),
    )


def heartbeat_payload(runtime, task, period):
    from .primary_heartbeat_codec import encode_heartbeat
    if runtime.memory.load(task, 8) != runtime.image_base + 0x414A238:
        raise InputError('heartbeat payload requires the actual mode1 task')
    return encode_heartbeat(aggregate_value(runtime, task + 0x38),
                            runtime.memory.load(task + 0xE0, 4), period)


def task_payload(runtime, task, period):
    from .primary_heartbeat_codec import HeartbeatTaskRecord, encode_task_report, encode_task_ack
    memory = runtime.memory
    kind = _kind(runtime, task)
    table = memory.load(task, 8) - runtime.image_base
    if table == 0x414A238:
        return b'heartbeat', heartbeat_payload(runtime, task, period)
    aggregate = aggregate_value(runtime, task + 0x38)
    response_value = _String.read(runtime, task + 0x118).value()
    if table == 0x4149EE8:
        return b'taskAck', encode_task_ack(aggregate, response_value)
    if kind.identifier != 2:
        raise UnsupportedTaskExecute(kind)
    with est_records(runtime, task) as records:
        record = HeartbeatTaskRecord(_String.read(runtime, records + 8).value(),
                                     _String.read(runtime, records + 0x20).value())
        return b'taskReport', encode_task_report(aggregate, response_value, (record,))


@contextmanager
def est_records(runtime, task):
    """1C2E3C0/1C31530/1C31620 own copies and MOVE a real 0x38 record."""
    from .primary_worker_response import _frame
    if _kind(runtime, task) is not TASK_KINDS[0]:
        raise InputError('Est record production requires its actual typed task')
    memory = runtime.memory
    frame, unused = _frame(runtime, 0x80, '1C2E3C0.Est_record_projection')
    try:
        memory.write(frame, bytes(24), source='heartbeat.empty_record_vector')
        _String.read(runtime, task + 0xE8).clone().write_to(frame + 0x18)
        _String.read(runtime, task + 0x130).clone().write_to(frame + 0x30)
        memory.store(frame + 0x48, runtime.image_base + 0x4149868, 8, source='1C31530.record_vtable')
        _String.read(runtime, frame + 0x18).clone().write_to(frame + 0x50)
        _String.read(runtime, frame + 0x30).clone().write_to(frame + 0x68)
        records = runtime._operator_new(0x38)
        memory.store(records, runtime.image_base + 0x4149868, 8, source='1C31620.record_move_vtable')
        for source, destination in ((frame + 0x50, records + 8), (frame + 0x68, records + 0x20)):
            memory.copy_disjoint(destination, source, 24, label='1C31620.record_String_move')
            memory.write(source, bytes(24), source='1C31620.moved_record_String_clear')
        for offset, value in ((0, records), (8, records + 0x38), (16, records + 0x38)):
            memory.store(frame + offset, value, 8, source='heartbeat.record_vector_publish')
        _String.read(runtime, frame + 0x30).destroy()
        _String.read(runtime, frame + 0x18).destroy()
        runtime.events.append(('heartbeat.Est_record_produced', task, records))
        yield records
        for offset in (0x20, 8):
            _String.read(runtime, records + offset).destroy()
        runtime._free_allocation(records)
        memory.unmap(frame)
    except BaseException as error:
        runtime.events.append(('heartbeat.Est_record_ownership_retained', task, frame, type(error).__name__))
        error.add_note(f'heartbeat Est record projection retained at {frame:X}')
        raise


def _queue_bounds(runtime, worker):
    begin, end, capacity = (runtime.memory.load(worker + offset, 8) for offset in (0x60, 0x68, 0x70))
    if (not begin <= end <= capacity or (end - begin) % 16 or (capacity - begin) % 16 or
            capacity - begin > 16 * _QUEUE_LIMIT):
        raise PrimaryProgramLimit('heartbeat work queue is outside its stride16 bounded layout')
    return begin, end, capacity


def enqueue_locked(runtime, worker, task):
    """Append one owned task under the caller's W+78 Source lock; no CV wake."""
    memory = runtime.memory
    begin, end, capacity = _queue_bounds(runtime, worker)
    if end == capacity:
        count, available = (end - begin) // 16, (capacity - begin) // 16
        size = max(count + 1, available * 2)
        if size > _QUEUE_LIMIT:
            raise PrimaryProgramLimit('heartbeat work queue growth exceeds its bounded domain')
        replacement = runtime._operator_new(size * 16)
        # The Source pair has DWORD generation, unknown padding, and owned ptr.
        memory.store(replacement + count * 16, memory.load(worker + 0x80, 4), 4,
                     source='heartbeat.queue_generation')
        memory.store(replacement + count * 16 + 8, task, 8, source='heartbeat.queue_owned_task')
        if count:
            memory.copy_disjoint(replacement, begin, count * 16, label='heartbeat.queue_pair_move')
        for offset, value in ((0x60, replacement), (0x68, replacement + (count + 1) * 16),
                              (0x70, replacement + size * 16)):
            memory.store(worker + offset, value, 8, source='heartbeat.queue_growth_publish')
        if begin:
            runtime._free_allocation(begin)
    else:
        memory.store(end, memory.load(worker + 0x80, 4), 4, source='heartbeat.queue_generation')
        memory.store(end + 8, task, 8, source='heartbeat.queue_owned_task')
        memory.store(worker + 0x68, end + 16, 8, source='heartbeat.queue_append_publish')
    runtime.events.append(('heartbeat.task_enqueued', worker, task))


@dataclass
class TaskBatch:
    """The consumer's taken vector, retained if execute or cleanup fails."""
    runtime: object
    begin: int
    end: int
    cursor: int
    released: bool = False

    def items(self):
        for item in range(self.cursor, self.end, 16):
            yield item, self.runtime.memory.load(item, 4), self.runtime.memory.load(item + 8, 8)

    def release_current(self, item, task):
        if self.released or item != self.cursor:
            raise InputError('heartbeat batch cleanup lost its current owned task')
        if task:
            release_task(self.runtime, task)
        self.cursor += 16

    def finish(self):
        if self.released or self.cursor != self.end:
            raise InputError('heartbeat batch still owns unreleased tasks')
        if self.begin:
            self.runtime._free_allocation(self.begin)
        self.released = True


def take_queue_locked(runtime, worker):
    """Swap W's whole queue into its Source local vector without deduplication."""
    begin, end, capacity = _queue_bounds(runtime, worker)
    batch = TaskBatch(runtime, begin, end, begin)
    for offset in (0x60, 0x68, 0x70):
        runtime.memory.store(worker + offset, 0, 8, source='heartbeat.queue_take_clear')
    return batch


def task_is_current(runtime, worker, generation, task, configuration):
    memory = runtime.memory
    return bool(task and generation == memory.load(worker + 0x80, 4) and
                _String.read(runtime, task + 0x48).value() == _String.read(runtime, configuration).value())


@dataclass
class ParsedReply:
    runtime: object
    frame: int
    count: int
    released: bool = False

    def descriptors(self):
        return range(self.frame + 0x20, self.frame + 0x20 + self.count * 0x40, 0x40)

    def destroy(self):
        if self.released:
            raise InputError('heartbeat parsed reply already released')
        for descriptor in self.descriptors():
            for offset in (0x28, 0x10):
                _String.read(self.runtime, descriptor + offset).destroy()
        _String.read(self.runtime, self.frame).destroy()
        self.runtime.memory.unmap(self.frame)
        self.released = True


def parse_reply(runtime, payload):
    """Finish parse and owning memory projection before publishing any task."""
    from .primary_heartbeat_codec import parse_heartbeat_reply
    from .primary_worker_response import _frame
    result = parse_heartbeat_reply(payload)
    if result.status != 0x100:
        return result.status, None
    reply = result.reply
    if len(reply.descriptors) > _QUEUE_LIMIT:
        raise PrimaryProgramLimit('heartbeat descriptor vector exceeds its bounded domain')
    frame, unused = _frame(runtime, 0x20 + len(reply.descriptors) * 0x40, '1C39B40.heartbeat_parsed_reply')
    parsed = ParsedReply(runtime, frame, len(reply.descriptors))
    try:
        _String.construct(runtime, reply.response_string).write_to(frame)
        for address, descriptor in zip(parsed.descriptors(), reply.descriptors):
            runtime.memory.store(address, runtime.image_base + 0x41495D8, 8, source='heartbeat.descriptor_vtable')
            runtime.memory.store(address + 8, descriptor.f1, 4, source='heartbeat.parsed_descriptor_ID')
            _String.construct(runtime, descriptor.f2).write_to(address + 0x10)
            _String.construct(runtime, descriptor.f3).write_to(address + 0x28)
    except BaseException as error:
        runtime.events.append(('heartbeat.reply_projection_failed', frame, len(reply.descriptors), type(error).__name__))
        error.add_note(f'heartbeat partially projected reply retained at {frame:X}')
        raise
    return 0x100, parsed


def enqueue_reply_locked(runtime, worker, configuration, counter, parsed):
    """Source W+78 publication: acknowledgement first, then factory order."""
    if parsed.runtime is not runtime or parsed.released:
        raise InputError('heartbeat reply publication requires its live parsed ownership')
    if not parsed.count:
        return
    ack = construct_base_task(runtime, configuration, counter, parsed.frame)
    enqueue_locked(runtime, worker, ack)
    for descriptor in parsed.descriptors():
        task = _descriptor_task_locked(runtime, worker, configuration, counter, parsed, descriptor)
        if task:
            enqueue_locked(runtime, worker, task)


def _descriptor_task_locked(runtime, worker, configuration, counter, parsed, descriptor):
    identifier = runtime.memory.load(descriptor + 8, 4)
    # The callback uses map::operator[]: an unknown ID creates an empty entry,
    # then the absent callable yields no task (parser-top.c 1C3C2E6..3B0).
    node = RegistrationTree(runtime, worker + 0x88).emplace(identifier)
    active = runtime.memory.load(node + 0x48, 8)
    if not active:
        return 0
    from .primary_worker_response import _frame
    temporary, unused = _frame(runtime, 4, 'heartbeat.callback_counter_argument')
    runtime.memory.store(temporary, counter, 4, source='heartbeat.callback_counter_argument')
    task = _virtual(runtime, active, 40, descriptor, configuration, temporary, parsed.frame)
    runtime.memory.unmap(temporary)
    return task


def copy_configuration(runtime, destination, source):
    """Project the factory's configuration into its aggregate subobject."""
    memory = runtime.memory
    memory.store(destination, runtime.image_base + 0x41497F0, 8,
                 source='heartbeat.aggregate_vtable')
    memory.store(destination + 8, 1, 4, source='heartbeat.task_aggregate_one')
    memory.copy_disjoint(destination + 0x88, source + 0x78, 4,
                         label='heartbeat.aggregate_DWORD_copy')
    for target, offset in zip(_AGGREGATE_STRINGS, (0, 0x18, 0x30, 0x48, 0x60, 0x80)):
        _String.read(runtime, source + offset).clone().write_to(destination + target)


def construct_task(runtime, kind, descriptor, aggregate, counter, response_value):
    """The seven factory ABIs share copies, but retain distinct typed executes.

    counter is the Source DWORD pointer; response_value and descriptor are String/object
    addresses, not Python defaults. Unknown fields remain unknown padding.
    """
    if kind not in TASK_KINDS:
        raise InputError('heartbeat factory requires its Source task kind')
    memory = runtime.memory
    task = runtime._operator_new(kind.size)
    try:
        memory.store(task, runtime.image_base + kind.table, 8, source='heartbeat.typed_task_vtable')
        memory.store(task + 0x28, 0, 8, source='heartbeat.empty_task_callback')
        memory.copy_disjoint(task + 0x30, descriptor + 8, 4, label='heartbeat.descriptor_ID_copy')
        copy_configuration(runtime, task + 0x38, aggregate)
        memory.copy_disjoint(task + 0xE0, counter, 4, label='heartbeat.task_counter_copy')
        for destination, source in ((0xE8, descriptor + 0x10), (0x100, descriptor + 0x28), (0x118, response_value)):
            _String.read(runtime, source).clone().write_to(task + destination)
        if kind.size == 0x148:
            memory.store(task + 0x130, 0, 2, source='heartbeat.empty_extra_result')
    except BaseException as error:
        runtime.events.append(('heartbeat.task_construction_failed', task, kind.identifier, type(error).__name__))
        error.add_note(f'heartbeat partially constructed task retained at {task:X}')
        raise
    runtime.events.append(('heartbeat.task_created', task, kind.identifier, kind.factory))
    return task


def construct_base_task(runtime, configuration, counter, response_value=None):
    """M's heartbeat, or the reply's acknowledgement when a String is given."""
    if type(counter) is not int or not 0 <= counter <= 0xFFFFFFFF:
        raise InputError('heartbeat base task requires the actual DWORD counter')
    memory = runtime.memory
    table = 0x414A238 if response_value is None else 0x4149EE8
    task = runtime._operator_new(0x138)
    try:
        memory.store(task, runtime.image_base + table, 8, source='heartbeat.base_task_vtable')
        memory.store(task + 0x28, 0, 8, source='heartbeat.empty_task_callback')
        memory.store(task + 0x30, 0, 4, source='heartbeat.base_task_ID')
        copy_configuration(runtime, task + 0x38, configuration)
        memory.store(task + 0xE0, counter, 4, source='heartbeat.base_task_counter')
        for offset in (0xE8, 0x100, 0x118):
            memory.store(task + offset, 0, 2, source='heartbeat.base_task_empty_String')
        if response_value is not None:
            _String.read(runtime, response_value).clone().write_to(task + 0x118)
    except BaseException as error:
        runtime.events.append(('heartbeat.task_construction_failed', task, 0, type(error).__name__))
        error.add_note(f'heartbeat partially constructed task retained at {task:X}')
        raise
    runtime.events.append(('heartbeat.base_task_created', task, table, counter))
    return task


def execute_task(runtime, task):
    kind = _kind(runtime, task)
    if kind is None:
        return None  # The two Source base task VT18 entries are RET.
    if kind.identifier != 2:
        raise UnsupportedTaskExecute(kind)
    # BCD9A0 is the entire nine-byte leaf: mov rax,rdx; mov word[rdx],0; ret.
    # The outer 1C2E5B0 wrapper installs its returned String at +130.
    runtime.memory.store(task + 0x130, 0, 2, source='BCD9A0.Est_empty_result')
    runtime.events.append(('heartbeat.task_executed', task, 2, kind.execute))
    return None


def release_task(runtime, task):
    """Common batch cleanup, with no invented destructor for the extra String."""
    kind = _kind(runtime, task)
    if kind is not None and kind.size == 0x148 and _String.read(runtime, task + 0x130).value():
        raise PrimarySemanticUnavailable('heartbeat task extra result ownership is not empty; backing retained')
    # Read the extra result before modifying any common ownership. Source's
    # batch cleanup never visits it; unknown/nonempty must retain the object.
    runtime.memory.store(task, runtime.image_base + 0x41497A8, 8,
                         source='1C38E59.task_common_cleanup_vtable')
    for offset in (0x118, 0x100, 0xE8):
        _String.read(runtime, task + offset).destroy()
    for offset in reversed(_AGGREGATE_STRINGS):
        _String.read(runtime, task + 0x38 + offset).destroy()
    active = runtime.memory.load(task + 0x28, 8)
    if active:
        from .primary_worker_consumer import _invoke
        inline = active == task + 0x10
        target = runtime.memory.load(runtime.memory.load(active, 8) + (24 if inline else 32), 8)
        _invoke(runtime, target - runtime.image_base, active)
    runtime._free_allocation(task)
    runtime.events.append(('heartbeat.task_released', task))


def factory(runtime, rva, capture, descriptor, aggregate, counter, response_value):
    try:
        kind = _BY_FACTORY[rva]
    except KeyError:
        raise InputError('unknown heartbeat factory RVA') from None
    return construct_task(runtime, kind, descriptor, aggregate, counter, response_value)


def invoke(runtime, rva, values):
    for kind, clones in zip(TASK_KINDS, _CARRIER_CLONES):
        if rva in clones and len(values) == (2 if rva == clones[0] else 1):
            source = values[0]
            if runtime.memory.load(source, 8) != runtime.image_base + kind.table - 0x50:
                raise InputError('heartbeat carrier clone source type differs')
            if rva == clones[1]:
                raise PrimarySemanticUnavailable('heartbeat factory carrier heap-clone allocation extent is not Source-bound')
            target = values[1]
            runtime.memory.store(target, runtime.image_base + kind.table - 0x50, 8,
                                 source='heartbeat.factory_carrier_clone')
            return target
    if rva in (0x1C33440, 0x1C334A0) and len(values) == (2 if rva == 0x1C33440 else 1):
        source = values[0]
        target = values[1] if rva == 0x1C33440 else runtime._operator_new(0x30)
        runtime.memory.store(target, runtime.image_base + _WRAPPER_TABLE, 8,
                             source='heartbeat.factory_wrapper_clone')
        _clone_callable(runtime, runtime.memory.load(source + 0x28, 8), source + 0x10,
                        target + 0x10, target + 0x28)
        return target
    if rva in (0x1C33540, 0x1C33570) and len(values) == 1:
        return destroy_factory_wrapper(runtime, values[0], free=rva == 0x1C33570)
    if rva == 0x1C333F0 and len(values) == 2:
        return destroy_factory_wrapper(runtime, values[0], free=bool(values[1] & 0xFFFFFFFF))
    if rva == 0x1C335B0 and len(values) == 5:
        active = runtime.memory.load(values[0] + 0x28, 8)
        if not active:
            raise PrimarySemanticUnavailable('heartbeat registered factory has no callable')
        return _virtual(runtime, active, 40, *values[1:])
    if rva in _BY_FACTORY and len(values) == 5:
        return factory(runtime, rva, *values)
    if rva in (0x1C406C0, 0x1C39A50) and len(values) == 2:
        return clone_callback(runtime, *values)
    if rva in (0x1C40790, 0x1C39A70) and len(values) == 1:
        return clone_callback(runtime, values[0])
    if rva in (0x1C408A0, 0x1C408F0) and len(values) == 1:
        return destroy_callback(runtime, values[0], free=rva == 0x1C408F0)
    if rva == 0x1C40650 and len(values) == 2:
        return destroy_callback(runtime, values[0], free=bool(values[1] & 0xFFFFFFFF))
    if rva == 0x1C40940 and len(values) == 5:
        return forward_callback(runtime, *values)
    if rva == 0x1C39AA0 and len(values) == 5:
        return receive_callback(runtime, *values)
    if rva == 0xBCD9A0 and len(values) == 2:
        runtime.memory.store(values[1], 0, 2, source='BCD9A0.Est_empty_result')
        return values[1]
    raise InputError('heartbeat Source interface argument count or RVA mismatch')
