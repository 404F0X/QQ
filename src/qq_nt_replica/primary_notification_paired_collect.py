"""2E09FD0 reference paired environment record; physical source window pending."""
from .errors import InputError
from .primary_vm import PrimarySemanticUnavailable
from .primary_logger import _String, _cstring, log
from .primary_worker_consumer import _invoke
from .primary_worker_response import _frame, _owner, _image

_MARKER = 0x6D86862
_INITIAL = bytes.fromhex('01016f677e506a68786661750000')


def _name(runtime):
    memory = runtime.memory
    address = runtime.image_base + _MARKER
    unit = getattr(runtime, '_static_unit_2e0ab10', None)
    if unit is None or unit.phase != 'complete':
        raise PrimarySemanticUnavailable('paired source initializer is missing')
    unit.validate(runtime)
    if memory.load(address, 1) & 1:
        if memory.read(address, 14) != _INITIAL:
            raise PrimarySemanticUnavailable('paired name differs from source initializer')
        for index in range(10):
            memory.store(address + 2 + index, memory.load(address + 2 + index, 1) ^
                         (index + 1) ^ memory.load(address + 1, 1) ^ 10, 1,
                         source='2E09FD0.paired_name_decode')
        memory.write(address + 12, bytes(2), source='2E09FD0.paired_name_terminators')
        memory.store(address, 0, 1, source='2E09FD0.paired_name_decoded')
    return _cstring(runtime, address + 2)


def _collect(runtime):
    memory = runtime.memory
    frame, _ = _frame(runtime, 536, '2E09FD0.paired_frame')
    from .primary_notification_process_handles import _cleanup_scope
    with _cleanup_scope() as cleanup:
        cleanup.callback(memory.unmap, frame)
        first, second, event, pair = frame, frame + 24, frame + 48, frame + 440
        metadata_first, metadata_second = frame + 488, frame + 512
        _invoke(runtime, 0x35D1140, first)
        cleanup.callback(lambda: _String.read(runtime, first).destroy())
        _invoke(runtime, 0x35D4630, second)
        cleanup.callback(lambda: _String.read(runtime, second).destroy())
        first_value, second_value = _String.read(runtime, first), _String.read(runtime, second)
        log(runtime, b'reportenvifo.cpp', 0x22, b'rhd %d, ev %d', b'[FGESDK]', 1,
            len(first_value.value()), len(second_value.value()))
        if not first_value.value() and not second_value.value():
            return
        temporary = _String.construct(runtime, _name(runtime))
        try:
            temporary.clone().write_to(event + 8)
        finally:
            temporary.destroy()
        name_cleanup = cleanup.enter_context(_cleanup_scope())
        name_cleanup.callback(lambda: _String.read(runtime, event + 8).destroy())
        for offset in range(32, 200, 24):
            memory.store(event + offset, 0, 2, source='2E09FD0.empty_base_field')
        memory.write(event + 200, bytes(24), source='2E09FD0.empty_base_vector')
        memory.store(event, runtime.image_base + 0x41498D8, 8, source='2E09FD0.record_vtable')
        memory.write(event + 224, bytes(168), source='2E09FD0.empty_columns')
        cleanup.callback(_invoke, runtime, 0x1C2D0F0, event)
        name_cleanup.pop_all()
        _String.construct(runtime, b'1020').write_to(event + 224)
        for source, destination in ((first, event + 248), (second, event + 272)):
            value = _String.read(runtime, source)
            (value.clone() if value.value() else _String.construct(runtime, b'null')).write_to(destination)
        _owner(runtime, _image())
        for address in (metadata_first, metadata_second):
            _String.construct(runtime, b'').write_to(address)
        cleanup.callback(lambda: _String.read(runtime, metadata_second).destroy())
        cleanup.callback(lambda: _String.read(runtime, metadata_first).destroy())
        _String.read(runtime, metadata_first).clone().write_to(pair)
        cleanup.callback(lambda: _String.read(runtime, pair).destroy())
        _String.read(runtime, metadata_second).clone().write_to(pair + 24)
        cleanup.callback(lambda: _String.read(runtime, pair + 24).destroy())
        _invoke(runtime, 0x1BEFC10, runtime.image_base + 0x67519B8, event, pair, 1, 10, 0)




def invoke(runtime, rva, values):
    if values:
        raise InputError('paired collector and initializer require zero arguments')
    if rva == 0x2E09FD0:
        return collect(runtime)
    raise InputError('unknown paired source entry')


def collect(runtime):
    from .primary_notification_process_handles import _process_window
    with _process_window(runtime):
        return _collect(runtime)
