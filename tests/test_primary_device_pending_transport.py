"""MODEL predicate checks, not Source admission or SDK material-install evidence.

The parked fixture supplies the finished Source trace as input. It exercises the
real checkpoint and lease predicates only; it does not manufacture a snapshot or
replace _DeviceRequestOwner.valid. Full consume -> send admission remains outside
this fixture's coverage.
"""
from contextlib import contextmanager
import os
import threading
from types import SimpleNamespace
import unittest

from test_primary_feature4_worker import MemoryRuntime
from qq_nt_replica.errors import InputError
from qq_nt_replica.primary_device_request import (
    _DeviceRequestOwner, _DeviceDrainGrant, _completed_sender, _sending_owner)
from qq_nt_replica.primary_host_services import GuestExitRegistrar
from qq_nt_replica.primary_request_transport import capture_pending_request, PendingRequestSnapshot
from qq_nt_replica.primary_logger import _String
from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
from qq_nt_replica.primary_windows_signer import WindowsSigner
from qq_nt_replica.primary_windows_threads import WindowsSDKThreadService
from qq_nt_replica.primary_worker_batch import PhysicalWorkerBatch, FunctionListCleanup, FunctionListTransfer
from qq_nt_replica.primary_worker_entry import WorkerEntryState


@contextmanager
def parked_trace():
    runtime = MemoryRuntime()
    runtime._active_main, runtime._active_failed = None, False
    runtime._execute_depth, runtime._program_calls = 0, []
    runtime._main_generation = 10
    service = WindowsSDKThreadService.__new__(WindowsSDKThreadService)
    service._runtime, service._owner = runtime, (os.getpid(), threading.get_native_id())
    service._execution, service._close_token = threading.Lock(), object()
    service._execution_tid, service._failure = None, None
    service._closed = service._closing = service._active_owner = False
    service._registrar = GuestExitRegistrar()
    service._registrar.bind(runtime)
    service._crt_domains = {}
    task = runtime.image_base + 0x6751C58
    runtime.memory.map(task, bytearray(0x104), name='MODEL task', initialized=True)
    runtime.memory.store(task + 0xD8, 2, 4, source='MODEL mode2')
    # Queue node/function are deliberately unmapped: checkpoint must use traces.
    node = 0xF0000000
    entry = WorkerEntryState(task, frame=100, local_list=200, iterations=2, local_initialized=True)
    batch = PhysicalWorkerBatch(task, 200, phase='complete', invoked_nodes=[node],
        cleanup=FunctionListCleanup(200, phase='complete'))
    batch.transfer = FunctionListTransfer(0xBD5330, 200, task + 40, phase='complete',
        cleanup=FunctionListCleanup(task + 40, phase='complete'),
        move=FunctionListTransfer(0xBD54F0, 200, task + 40, phase='complete',
            cleanup=FunctionListCleanup(200, phase='complete')))
    runtime.worker_entry_states, runtime.worker_batch_states = {task: entry}, {task: batch}
    row = dict(task=task, _kind='secondary', state='parked_at_BD4B60', handle=50,
        context=300, _source_chain=(300, task), source_frame=100, resident_rva=0xBD4B60,
        consumed_ticket=7, continuation_kind='drain', _checkpoint=threading.Event(), _resume=threading.Event())
    service._secondary, service._threads = [row], [row]
    producer = _DeviceRequestOwner.__new__(_DeviceRequestOwner)
    producer.service, producer.runtime, producer.row = service, runtime, row
    producer.state, producer.node, producer.active = batch, node, False
    producer.grant = _DeviceDrainGrant((7, 0, 'drain'), entry, (None, 1, None, None, 100, 200),
                                       10, None, batch=batch, active=False)
    owner = WindowsSigner.__new__(WindowsSigner)
    owner._signer = SimpleNamespace(runtime=runtime, failed=False)
    owner._threads, owner._registrar = service, service._registrar
    owner._state, owner._busy = 'open', False
    owner._pid, owner._thread = os.getpid(), threading.get_native_id()
    release, ready = threading.Event(), threading.Event()
    errors = []
    def parked_worker():
        try:
            tid = threading.get_native_id()
            row['thread_id'] = row['callback_thread_id'] = tid
            row['_launch'] = SimpleNamespace(context=300, handle=50, thread_id=tid,
                                             joined=False, handle_closed=False)
            producer.grant.ticket = (7, tid, 'drain')
            service._crt_domains[tid] = {}
            with service._registrar.operation(token=service._close_token) as lease:
                with lease.suspend():
                    row['_park_witness'] = entry, service._park_signature(entry), 7
                    row['_checkpoint'].set()
                    ready.set()
                    if not release.wait(10):
                        raise AssertionError('MODEL checkpoint release timed out')
        except BaseException as error:
            errors.append(error)
            ready.set()
    thread = threading.Thread(target=parked_worker, name='MODEL-device-checkpoint')
    thread.start()
    try:
        if not ready.wait(5) or errors:
            raise AssertionError(errors or 'MODEL checkpoint startup timed out')
        yield owner, producer, row, entry, batch
    finally:
        release.set()
        thread.join(5)
        if thread.is_alive() or errors:
            raise AssertionError(errors or 'MODEL checkpoint worker leaked')


class DeviceCheckpoint(unittest.TestCase):
    def test_completed_trace_uses_no_freed_queue_memory_or_main_generation(self):
        with parked_trace() as (owner, producer, row, entry, batch):
            self.assertIsNone(_completed_sender(producer, owner))
            producer.runtime._main_generation += 3  # A later SIGN may advance it.
            self.assertIsNone(_completed_sender(producer, owner))

    def test_changed_completion_trace_is_rejected(self):
        changes = (
            lambda h, p, r, e, b: setattr(h, '_state', 'closing'),
            lambda h, p, r, e, b: setattr(p, 'active', True),
            lambda h, p, r, e, b: setattr(b, 'phase', 'cleanup'),
            lambda h, p, r, e, b: setattr(b, 'call_pending', True),
            lambda h, p, r, e, b: setattr(b.cleanup, 'failure', RuntimeError('MODEL cleanup failure')),
            lambda h, p, r, e, b: b.invoked_nodes.clear(),
            lambda h, p, r, e, b: r.update(consumed_ticket=8),
            lambda h, p, r, e, b: r.update(_device_drain_grant=p.grant),
            lambda h, p, r, e, b: setattr(p.grant, 'active', True),
            lambda h, p, r, e, b: setattr(p.grant, 'batch', object()),
            lambda h, p, r, e, b: setattr(p.grant, 'entry', object()),
            lambda h, p, r, e, b: r['_resume'].set(),
            lambda h, p, r, e, b: setattr(h, '_threads', object()),
            lambda h, p, r, e, b: setattr(h, '_registrar', object()),
        )
        for change in changes:
            with self.subTest(change=change), parked_trace() as values:
                change(*values)
                with self.assertRaises(PrimarySemanticUnavailable):
                    _completed_sender(values[1], values[0])

    def test_same_device_vtable_and_retired_owner_do_not_admit_a_sender(self):
        with parked_trace() as (owner, producer, row, entry, batch):
            runtime = producer.runtime
            callback = runtime._operator_new(48)
            runtime.memory.store(callback, runtime.image_base + 0x3FD7188, 8, source='MODEL forged table')
            runtime.memory.store(callback + 8, runtime.image_base + 0x6751840, 8, source='MODEL forged device')
            runtime._primary_device_request_owner = producer
            runtime.request_transport = object()
            with self.assertRaisesRegex(PrimarySemanticUnavailable, 'real running callback owner'):
                _sending_owner(producer.service)
            with self.assertRaises(PrimarySemanticUnavailable):
                capture_pending_request(runtime, 0, b'cmd', b'MODEL', 2**64 - 1, owner=owner)
            self.assertNotIn('_outbound_witness', row)

    def test_unissued_snapshot_and_out_of_send_heartbeat_refuse(self):
        with self.assertRaises(InputError):
            PendingRequestSnapshot(*([None] * len(PendingRequestSnapshot.__dataclass_fields__)))
        with self.assertRaisesRegex(PrimarySemanticUnavailable, 'actual running worker owner'):
            capture_pending_request(MemoryRuntime(), 0, b'cmd', b'MODEL', 1)

    def test_fabricated_pending_inputs_are_rejected_after_identity_or_backing_changes(self):
        self.check_pending_changes(('foreign_owner', 'epoch', 'binding', 'removed', 'callback_backing',
                   'device_backing', 'callback_device', 'callback_time', 'selector', 'closing'))

    def test_same_region_equal_bytes_replacement_backing_is_rejected(self):
        self.check_pending_changes(tuple('data_' + field for field in
                                  ('control', 'node', 'record', 'callback', 'selector', 'device')))

    def check_pending_changes(self, changes):
        # Deliberately bypass construction for negative predicate inputs only.
        # No object made here is evidence of Source capture/admission.
        for change in changes:
            with self.subTest(change=change), parked_trace() as (owner, producer, row, entry, batch):
                runtime, memory = producer.runtime, producer.runtime.memory
                base = runtime.image_base
                gate = base + 0x6751AB8
                memory.map(gate, bytearray(80), name='MODEL pending gate', initialized=True)
                control = runtime._operator_new(0x28)
                node, record, callback = (runtime._operator_new(size) for size in (56, 184, 48))
                for address, size in ((control, 40), (node, 56), (record, 184), (callback, 48)):
                    memory.write(address, bytes(size), source='MODEL pending layout')
                for offset, value in ((8, control + 24), (16, control), (24 + 8, node)):
                    memory.store(gate + offset, value, 8, source='MODEL gate alias/root')
                for address, value in ((node + 32, 2**64 - 1), (node + 40, record + 24),
                        (node + 48, record), (record + 128, 2**64 - 1), (record + 168, callback),
                        (callback, base + 0x3FD7188), (callback + 8, base + 0x6751840), (callback + 40, 5)):
                    memory.store(address, value, 8, source='MODEL pending field')
                for address, value in ((record + 24, b'getToken'), (record + 48, b'command'),
                                        (record + 72, bytes(32)), (callback + 16, b'name')):
                    _String.construct(runtime, value).write_to(address)
                table, device = base + 0x3FD7188, base + 0x6751840
                memory.map(table, bytearray(48), name='MODEL callback table', initialized=True)
                memory.store(table + 16, base + 0xBDC970, 8, source='MODEL clone target')
                memory.store(table + 40, base + 0xBDCA30, 8, source='MODEL completion target')
                memory.map(device, bytearray(8), name='MODEL device backing', initialized=True)
                runtime._shared_locale_source_epoch, runtime.request_transport = object(), object()
                snapshot = object.__new__(PendingRequestSnapshot)
                selector = _String.read(runtime, record + 72)
                selector_pointer, selector_size = selector.get(16, 8), selector.get(0, 8) & ~1
                regions = tuple((address, region, size, region.data) for address, size in
                                ((control, 40), (node, 56), (record, 184), (callback, 48),
                                 (selector_pointer, selector_size))
                                for region, _ in (memory._span(address, size),))
                device_region, device_offset = memory._span(device, 1)
                fields = dict(command=b'command', body=b'MODEL', sdk_sequence=2**64 - 1, tag=b'getToken',
                    request_selector=bytes(32), _owner=owner, _runtime=runtime,
                    _epoch=runtime._shared_locale_source_epoch, _binding=runtime.request_transport,
                    _receiver=control + 24, _control=control, _node=node, _record=record, _callback=callback,
                    _regions=regions, _domain='device', _producer=producer, _service=producer.service,
                    _registrar=owner._registrar, _callback_value=(device, b'name', 5),
                    _device_backing=(device_region, device_offset, 1, device_region.data),
                    _device_trace=(row, batch, producer.grant, producer.node))
                for name, value in fields.items():
                    object.__setattr__(snapshot, name, value)
                validating_owner = owner
                if change == 'foreign_owner': validating_owner = object()
                elif change == 'epoch': runtime._shared_locale_source_epoch = object()
                elif change == 'binding': runtime.request_transport = object()
                elif change == 'removed': memory.store(gate + 32, 0, 8, source='MODEL pending removed')
                elif change.startswith('data_'):
                    address = dict(control=control, node=node, record=record, callback=callback,
                                   selector=selector_pointer, device=device)[change[5:]]
                    region, _ = memory._span(address, 1)
                    original = region.data
                    region.data = memoryview(bytearray(original))
                    self.assertIsNot(region.data, original)
                    self.assertEqual(bytes(region.data), bytes(original))
                elif change in ('callback_backing', 'device_backing'):
                    address, size = (callback, 48) if change == 'callback_backing' else (device, 8)
                    raw = bytes(memory._span(address, size)[0].data)
                    memory.unmap(address)
                    memory.map(address, bytearray(raw), name='MODEL replaced backing', initialized=True)
                elif change == 'callback_device': memory.store(callback + 8, device + 8, 8, source='MODEL changed device')
                elif change == 'callback_time': memory.store(callback + 40, 6, 8, source='MODEL changed timestamp')
                elif change == 'selector': _String.construct(runtime, b'changed').write_to(record + 72)
                elif change == 'closing': owner._state = 'closing'
                expected = ('device callback/backing changed' if change == 'data_device' else
                            'original allocation backing changed') if change.startswith('data_') else ''
                with self.assertRaisesRegex((InputError, PrimarySemanticUnavailable), expected):
                    snapshot.validate(validating_owner)

    def test_worker_execution_fence_prevents_adapter_step(self):
        from test_primary_normal_sdk_transport import adapter
        with parked_trace() as (owner, producer, row, entry, batch):
            transport = adapter()
            transport._owner, transport._runtime = owner, producer.runtime
            producer.runtime.request_transport = transport.binding
            try:
                with producer.service._execution:
                    with self.assertRaisesRegex(InputError, 'WORKER_NOT_IDLE'):
                        transport.step_once()
                self.assertEqual(transport._carrier.frames, [])
            finally:
                transport.close()


if __name__ == '__main__':
    unittest.main()
