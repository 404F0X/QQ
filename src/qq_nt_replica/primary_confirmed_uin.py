from contextlib import contextmanager
from threading import get_ident

from .errors import InputError
from .primary_vm import PrimarySemanticUnavailable
from .primary_logger import _String, _cstring
from .primary_worker_consumer import _invoke
from .primary_worker_response import _frame, _assign


def decimal_uin(value):
    if (type(value) is not bytes or not 1 <= len(value) <= 20 or
            any(byte < 48 or byte > 57 for byte in value) or
            (len(value) > 1 and value[0] == 48) or int(value) >= 1 << 64):
        raise InputError('UIN requires canonical decimal ASCII uint64 bytes')
    return value


class _NotifyClaim:
    def __init__(self, runtime, scope, holder, pointer, length):
        self.runtime, self.scope, self.owner = runtime, scope, scope.public_owner
        self.holder, self.pointer, self.length = holder, pointer, length
        self.thread, self.active = get_ident(), True
        self.root = self.root_call = None
        self.holder_region = runtime.memory._span(holder, 0x28)[0]
        self.input_region = runtime.memory._span(pointer, length + 1)[0]

    def valid(self):
        from .primary_uin_family_direct import _source_frame
        return (self.active and self.thread == get_ident() and self.scope._valid_public() and
                self.scope.public_owner is self.owner and self.runtime.__dict__.get('_primary_direct_scope') is self.scope and
                self.runtime.__dict__.get('_primary_uin_notify_claim') is self and
                any(region is self.holder_region for region in self.runtime.memory._region_snapshot()) and
                any(region is self.input_region for region in self.runtime.memory._region_snapshot()) and
                self.runtime.memory.load(self.holder + 0x18, 8) == self.pointer and
                _source_frame(_update_holder.__code__, runtime=self.runtime, holder=self.holder,
                              pointer=self.pointer, length=self.length) is not None)


@contextmanager
def _notify(runtime, holder, pointer, length):
    from .primary_direct_scopes import PrimaryDirectScope
    scope = runtime.__dict__.get('_primary_direct_scope')
    if (type(scope) is not PrimaryDirectScope or not scope._valid_public() or runtime._program_calls or
            runtime._active_main is not None or runtime.__dict__.get('_primary_uin_notify_claim') is not None):
        raise PrimarySemanticUnavailable('UIN notification requires its original public holder operation')
    claim = _NotifyClaim(runtime, scope, holder, pointer, length)
    runtime._primary_uin_notify_claim = claim
    try:
        yield
        if claim.root is None or not claim.root.halted or claim.root.pc != 129:
            raise PrimarySemanticUnavailable('UIN notification did not finish its actual root')
    finally:
        claim.active = False
        runtime.__dict__.pop('_primary_uin_notify_claim', None)


def _move_current(runtime, config, source):
    from .primary_provider_init import _mutex
    memory = runtime.memory
    _mutex(runtime, config + 0x120, True)
    try:
        _String.read(runtime, config + 8).destroy()
        memory.copy_disjoint(config + 8, source, 24, label='1BE2646.current_uin_owned_move')
        memory.store(source, 0, 2, source='1BE2650.current_uin_source_clear')
    finally:
        _mutex(runtime, config + 0x120, False)
    _String.read(runtime, source).destroy()


def _update_holder(runtime, holder):
    from .primary_provider_init import configure, _VERSION
    from .primary_notification_thread import copy_context
    memory, base = runtime.memory, runtime.image_base
    pointer = memory.load(holder + 0x18, 8)
    if not pointer:
        return None
    config = base + 0x67516B0
    value = _cstring(runtime, pointer)
    if _String.read(runtime, config + 0x108).value() == value:
        runtime.events.append(('uin.same_context',))
        return None
    length = len(value)
    if length < 3:
        return None
    frame, rbp = _frame(runtime, 0x348, 'BBA000.confirmed_uin_context_frame')
    context = rbp + 0x10
    memory.write(rbp + 0xF0, bytes(16), source='BBA4A8.context_tail')
    memory.store(rbp + 0x100, 0, 8, source='BBA4AF.context_tail')
    for offset in range(0x10, 0xE0, 0x10):
        memory.write(rbp + offset, bytes(16), source='BBA4BA.context_zero')
    memory.write(rbp + 0xDC, bytes(16), source='BBA500.context_zero')
    copied_frame = copied = None
    copied_ready = cpu_ready = False
    try:
        _String.construct(runtime, _cstring(runtime, memory.load(holder + 0x10, 8))).write_to(context + 0x18)
        _String.construct(runtime, _VERSION).write_to(context + 0x78)
        _invoke(runtime, 0x1BED570, rbp - 0x20)
        cpu_ready = True
        _invoke(runtime, 0x1BED930, rbp - 0x48)
        memory.write(rbp + 0x130, bytes(0x104), source='BBA539.version_buffer')
        memory.write(rbp + 0x242, b'%d.%d.%d\0', source='BBA56C.version_template')
        _invoke(runtime, 0xBA1A10, rbp + 0x130, 0x104, rbp + 0x242,
                memory.load(rbp - 0x40, 4), memory.load(rbp - 0x3C, 4), memory.load(rbp - 0x38, 4))
        _assign(runtime, context, _String.read(runtime, rbp - 0x20))
        _String.construct(runtime, _cstring(runtime, rbp + 0x130)).write_to(context + 0x90)
        _String.construct(runtime, _cstring(runtime, memory.load(holder + 0x20, 8))).write_to(context + 0x48)
        _String.construct(runtime, value).write_to(context + 0xE0)
        metadata = memory.load(holder + 8, 8)
        _String.construct(runtime, _cstring(runtime, metadata) if metadata else b'').write_to(context + 0x30)
        copied_frame, _ = _frame(runtime, 0x118, '1BEF6D0.confirmed_uin_copy_frame')
        copied = copied_frame + 0x20
        copy_context(runtime, copied, context)
        copied_ready = True
        configure(runtime, config, copied)
        copied_ready = False
        memory.unmap(copied_frame)
        runtime.events.append(('uin.configuration_applied',))
        previous = _String.read(runtime, base + 0x6751888).value()
        if previous != value and (previous not in (b'', b'0') or value not in (b'', b'0')):
            _assign(runtime, base + 0x6751888, _String.read(runtime, context + 0xE0))
            memory.store(base + 0x67518A0, 0, 1, source='BBACE1.identity_flag_clear')
            memory.store(base + 0x67518A8, 0, 8, source='BBACE7.identity_pointer_clear')
        length = len(_cstring(runtime, pointer)) & 0xFFFFFFFF
        runtime.events.append(('uin.before_source2582',))
        with _notify(runtime, holder, pointer, length):
            _invoke(runtime, 0x1BF7520, pointer, length, 0x2582)
        runtime.events.append(('uin.after_source2582',))
        _String.construct(runtime, _cstring(runtime, pointer)).write_to(rbp - 8)
        _move_current(runtime, config, rbp - 8)
        runtime.events.append(('uin.current_moved',))
    finally:
        from .primary_notification_thread import destroy_context
        if copied_ready:
            destroy_context(runtime, copied)
        if copied_frame is not None:
            from .primary_sign_lifecycle import region_at
            if region_at(memory, copied_frame) is not None:
                memory.unmap(copied_frame)
        if cpu_ready:
            _String.read(runtime, rbp - 0x20).destroy()
        destroy_context(runtime, context)
        memory.unmap(frame)

    return None


def confirm(runtime, value):
    memory, base = runtime.memory, runtime.image_base
    frame, rbp = _frame(runtime, 0x150, 'BBB730.confirmed_uin_holder_frame')
    holder = rbp + 0x38
    gate = _invoke(runtime, 0xBA21A0)
    memory.load(gate, 1)
    memory.store(gate, 1, 1, source='1CE2BC0.receiver_enabled_exchange')
    from .primary_provider_init import _state
    memory.store(_state(runtime), 1, 1, source='BBBB53.sdk_confirmed_state')
    input_frame, _ = _frame(runtime, len(value) + 1, 'caller_decimal_uin_cstring')
    memory.write(input_frame, value + b'\0', source='public_uin.decimal_ascii')
    memory.store(holder + 0x18, input_frame, 8, source='BBBB56.holder_uin')
    copies = []
    try:
        for source, destination, slot in ((0x70, rbp - 0x38, 0x20),
                                          (0x40, rbp - 0x20, 0x10), (0x58, rbp - 8, 8)):
            item = _String.read(runtime, base + 0x67516B0 + source).clone()
            item.write_to(destination)
            copies.append(item)
            pointer = item.get(16, 8) if item.get(0, 1) & 1 else destination + 1
            memory.store(holder + slot, pointer, 8, source='BBBB91.holder_owned_config_pointer')
        runtime.events.append(('uin.holder_ready',))
        return _update_holder(runtime, holder)
    finally:
        for item in reversed(copies):
            item.destroy()
        memory.unmap(input_frame)
        memory.unmap(frame)
        runtime.events.append(('uin.holder_released',))
