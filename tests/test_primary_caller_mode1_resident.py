"""MODEL only: no production owner eligibility or native execution proof."""
import sys
from pathlib import Path
from types import SimpleNamespace as NS
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from qq_nt_replica.primary_windows_threads import WindowsSDKThreadService
from qq_nt_replica.primary_caller_online import _VTABLE
from qq_nt_replica.errors import InputError
from qq_nt_replica.primary_vm import PrimarySemanticUnavailable


class CallerPortModelTests(unittest.TestCase):
    def fixture(self):
        service = object.__new__(WindowsSDKThreadService)
        values = {0x10B8: 0x2000, 0x3008: 0xBD4B00, 0x3010: 0x1000,
                  0x10D8: 1, 0x2000: _VTABLE, 0x2008: 0x1D019D0,
                  0x2010: 0x4000, 0x40C0: 0x1000}
        pins = []
        def pin(address, size, owner):
            view = bytearray(size)
            pins.append((address, owner, view))
            return object(), view
        service._runtime = NS(image_base=0, memory=NS(
            load=lambda address, size: values[address], _pin_native_span=pin))
        return service, values, pins

    def test_same_task_retains_both_native_backings(self):
        service, values, pins = self.fixture()
        port = service._caller_mode1_port(0x1000, 0x3000)
        self.assertIs(port, service._caller_mode1_port(0x1000, 0x3000))
        self.assertEqual([item[0] for item in pins], [0x1078, 0x1080])
        self.assertEqual(port.state, 'idle')

    def test_arbitrary_mode1_consumer_rejected(self):
        service, values, pins = self.fixture()
        values[0x2008] += 1
        with self.assertRaises(PrimarySemanticUnavailable):
            service._caller_mode1_port(0x1000, 0x3000)
        self.assertEqual(pins, [])

    def test_reverse_manager_link_required(self):
        service, values, pins = self.fixture()
        values[0x40C0] += 1
        with self.assertRaises(InputError):
            service._caller_mode1_port(0x1000, 0x3000)

    def test_partial_pin_failure_is_retained(self):
        service, values, pins = self.fixture()
        original = service._runtime.memory._pin_native_span
        def pin(address, size, owner):
            if pins:
                raise RuntimeError('pin failure')
            return original(address, size, owner)
        service._runtime.memory._pin_native_span = pin
        with self.assertRaisesRegex(RuntimeError, 'pin failure'):
            service._caller_mode1_port(0x1000, 0x3000)
        port = service._caller_mode1_ports[0x1000]
        self.assertEqual(port.state, 'pin_failed')
        self.assertEqual(len(port.pins), 1)
        self.assertEqual(len(port.failures), 1)

    def test_acquire_drops_execution_and_restores_domain(self):
        from contextlib import contextmanager
        import threading
        service, values, pins = self.fixture()
        port = service._caller_mode1_port(0x1000, 0x3000)
        service._execution = threading.Lock()
        service._execution.acquire()
        tid = threading.get_native_id()
        service._execution_tid, service._active_owner = tid, True
        service._runtime._main_generation = 7
        domain = {'owner_state': {'kind': 'owner'}}
        events = []
        @contextmanager
        def suspend():
            events.append('suspend')
            yield
            events.append('resume')
        lease = NS(suspend=suspend)
        service._caller_mode1_context = lambda runtime, actual: (tid, lease, domain)
        service._save_domain = lambda: {'kind': 'saved'}
        service._restore_domain = lambda state: events.append(('restore', state))
        service._restore_retained_domain = lambda state, actual: events.append(('retained', state))
        service._runtime.memory._record_native_write = lambda *args, **kwargs: None
        def acquire(address):
            self.assertFalse(service._execution.locked())
            self.assertIsNone(service._execution_tid)
            self.assertFalse(service._active_owner)
            events.append('native_acquire')
        service._heartbeat_import = lambda runtime, name: acquire
        service.caller_mode1_srw_acquire(service._runtime, port)
        self.assertTrue(service._execution.locked())
        self.assertEqual(service._execution_tid, tid)
        self.assertTrue(service._active_owner)
        self.assertEqual(port.held, tid)
        self.assertLess(events.index('suspend'), events.index('native_acquire'))
        self.assertLess(events.index('native_acquire'), events.index('resume'))
        def release(address):
            self.assertTrue(service._execution.locked())
        service._heartbeat_import = lambda runtime, name: release
        service.caller_mode1_srw_release(service._runtime, port)
        self.assertIsNone(port.held)
        service._execution.release()

    def wait_fixture(self):
        from contextlib import contextmanager
        import threading
        from qq_nt_replica.primary_sign_lifecycle import _SecondaryPostfetchOwner
        service, values, pins = self.fixture()
        port = service._caller_mode1_port(0x1000, 0x3000)
        tid = threading.get_native_id()
        service._execution = threading.Lock()
        service._execution.acquire()
        service._execution_tid, service._active_owner = tid, False
        service._runtime._main_generation = 3
        service._holder_errors = {}
        row = {'task': 0x1000, 'state': 'running', '_checkpoint': threading.Event()}
        domain = {'owner_state': {}}
        owner = object.__new__(_SecondaryPostfetchOwner)
        owner.runtime, owner.service, owner.row = service._runtime, service, row
        owner.native_thread, owner.generation = tid, 3
        owner._valid = lambda generation: True  # MODEL eligibility; never production proof.
        service._runtime._primary_secondary_postfetch_owner = owner
        service._crt_domains = {tid: domain}
        @contextmanager
        def suspend():
            yield
        lease = NS(suspend=suspend)
        service._caller_mode1_context = lambda runtime, actual: (tid, lease, domain)
        service._save_domain = lambda: {'_primary_secondary_postfetch_owner': owner}
        service._restore_domain = lambda state: None
        service._restore_retained_domain = lambda state, actual: None
        service._runtime.memory._record_native_write = lambda *args, **kwargs: None
        port.held, port.state = tid, 'held'
        service._caller_mode1_wait_source = lambda *args: ()
        return service, port, owner, row

    def test_sleep_real_method_frame_restores_owner_and_error(self):
        import ctypes
        service, port, owner, row = self.wait_fixture()
        def sleep(condition, mutex, milliseconds, flags):
            self.assertFalse(service._execution.locked())
            self.assertEqual(row['state'], 'caller_mode1_waiting')
            self.assertTrue(row['_checkpoint'].is_set())
            self.assertEqual((milliseconds, flags), (37, 0))
            service._runtime._main_generation += 1
            # A producer may have held and released SRW while Sleep released it.
            port.held, port.state = None, 'idle'
            ctypes.set_last_error(1460)
            return 0
        service._heartbeat_import = lambda runtime, name: sleep
        try:
            result = service.caller_mode1_sleep(service._runtime, port, 37)
            self.assertEqual(result, (0, ()))
            self.assertEqual(service._holder_errors[owner.native_thread], 1460)
            self.assertEqual(owner.generation, 4)
            self.assertEqual(port.held, owner.native_thread)
            self.assertEqual(row['state'], 'running')
            self.assertFalse(row['_checkpoint'].is_set())
            self.assertTrue(service._execution.locked())
        finally:
            service._execution.release()

    def test_sleep_failure_retains_pin_and_unknown_ownership(self):
        service, port, owner, row = self.wait_fixture()
        def fail(*args):
            raise RuntimeError('native call failure')
        service._heartbeat_import = lambda runtime, name: fail
        try:
            with self.assertRaisesRegex(RuntimeError, 'native call failure'):
                service.caller_mode1_sleep(service._runtime, port, 2)
            self.assertEqual(port.state, 'wait_unknown')
            self.assertEqual(len(port.pins), 2)
            self.assertEqual(len(port.failures), 1)
            self.assertTrue(service._execution.locked())
        finally:
            service._execution.release()

    def test_lifecycle_resume_rejects_foreign_call_frame(self):
        service, port, owner, row = self.wait_fixture()
        try:
            with self.assertRaises(InputError):
                owner._resume(service, row, service._crt_domains[owner.native_thread], None)
        finally:
            service._execution.release()

    def test_stop_wakes_unlocked_joins_then_retires(self):
        self.stop_exercise(False)

    def test_stop_join_failure_retains_pins_and_launch(self):
        self.stop_exercise(True)

    def stop_exercise(self, fail_join):
        from contextlib import contextmanager
        import threading
        import os
        service, port, owner, row = self.wait_fixture()
        tid = threading.get_native_id()
        service._check_owner = lambda: None
        service._owner = (os.getpid(), tid)
        service._closing, service._active_owner = True, True
        service._secondary = [row]
        row.update(joined=False, _caller_mode1_port=port, thread_id=tid,
                   _reference=None)
        events = []
        @contextmanager
        def suspend():
            events.append('suspend')
            yield
        lease = NS(suspend=suspend)
        service._registrar = NS(current_lease=lambda: lease,
            retire_thread=lambda *args: events.append('retire_thread'))
        service._close_token = object()
        service._runtime.locks = {}
        service._runtime.memory.load = lambda address, size: 0
        service._runtime.memory._unpin_native_span = lambda *args: events.append('unpin')
        service._queues_empty = lambda task: events.append('queue_check')
        service._retire_joined_domains = lambda: events.append('retire_domains')
        service._secondary_quiescent = lambda actual: actual['joined']
        def acquire(runtime, actual):
            events.append('acquire_srw')
            actual.held = tid
        def release(runtime, actual):
            events.append('release_srw')
            actual.held, actual.state = None, 'idle'
        service.caller_mode1_srw_acquire = acquire
        service.caller_mode1_srw_release = release
        service._heartbeat_import = lambda runtime, name: lambda *args: events.append('wake')
        def join(actual, **kwargs):
            self.assertFalse(service._execution.locked())
            self.assertIsNone(port.held)
            events.append('join')
            if fail_join:
                raise RuntimeError('join failure')
            actual['joined'] = True
        service._join_secondary = join
        row['_launch'] = NS(retire_host_resources=lambda: events.append('retire_launch'))
        try:
            if fail_join:
                with self.assertRaisesRegex(RuntimeError, 'join failure'):
                    service.stop_checkpoint(service._runtime, 0x1000)
                self.assertEqual(len(port.pins), 2)
                self.assertNotIn('retire_launch', events)
            else:
                service.stop_checkpoint(service._runtime, 0x1000)
                self.assertLess(events.index('acquire_srw'), events.index('wake'))
                self.assertLess(events.index('wake'), events.index('release_srw'))
                self.assertLess(events.index('release_srw'), events.index('join'))
                self.assertLess(events.index('join'), events.index('retire_launch'))
                self.assertLess(events.index('retire_launch'), events.index('unpin'))
                self.assertEqual(port.pins, [])
            self.assertTrue(service._execution.locked())
        finally:
            service._execution.release()

    def test_producer_contending_with_worker_return_does_not_invert(self):
        from contextlib import contextmanager
        import threading
        service, values, pins = self.fixture()
        port = service._caller_mode1_port(0x1000, 0x3000)
        service._execution = threading.Lock()
        service._execution.acquire()
        tid = threading.get_native_id()
        service._execution_tid, service._active_owner = tid, True
        service._runtime._main_generation = 0
        domain = {'owner_state': {}}
        @contextmanager
        def suspend():
            yield
        lease = NS(suspend=suspend)
        service._caller_mode1_context = lambda runtime, actual: (tid, lease, domain)
        service._save_domain = lambda: {}
        service._restore_domain = lambda state: None
        service._restore_retained_domain = lambda state, actual: None
        service._runtime.memory._record_native_write = lambda *args, **kwargs: None
        native = threading.Lock()
        held, competing = threading.Event(), threading.Event()
        failures = []
        def returned_worker():
            with native:
                held.set()
                if not competing.wait(2):
                    failures.append('producer never attempted native acquire')
                    return
                if not service._execution.acquire(timeout=2):
                    failures.append('execution/SRW inversion')
                    return
                service._execution.release()
        worker = threading.Thread(target=returned_worker)
        worker.start()
        self.assertTrue(held.wait(2))
        def acquire(address):
            competing.set()
            if not native.acquire(timeout=3):
                raise RuntimeError('native acquire timed out')
        service._heartbeat_import = lambda runtime, name: acquire
        try:
            service.caller_mode1_srw_acquire(service._runtime, port)
            self.assertEqual(failures, [])
            self.assertTrue(service._execution.locked())
        finally:
            if native.locked():
                native.release()
            service._execution.release()
            worker.join(4)
        self.assertFalse(worker.is_alive())

    def test_release_failure_keeps_unknown_pin_debt(self):
        service, port, owner, row = self.wait_fixture()
        def fail(*args):
            raise RuntimeError('release failure')
        service._heartbeat_import = lambda runtime, name: fail
        try:
            with self.assertRaisesRegex(RuntimeError, 'release failure'):
                service.caller_mode1_srw_release(service._runtime, port)
            self.assertEqual(port.state, 'release_unknown')
            self.assertEqual(len(port.pins), 2)
            self.assertEqual(len(port.failures), 1)
        finally:
            service._execution.release()

    def test_original_source_timed_wait_chain_and_resume(self):
        self.source_wait_exercise(None)

    def test_original_source_wait_rejects_changed_unique_owner(self):
        self.source_wait_exercise('owner')

    def test_original_source_wait_rejects_changed_mutex(self):
        self.source_wait_exercise('mutex')

    def source_wait_exercise(self, corrupt):
        import ctypes
        import os
        from unittest.mock import patch
        from qq_nt_replica import primary_worker_entry as entry
        from qq_nt_replica import primary_pending_thread as pending
        from qq_nt_replica import primary_notification_thread as notification
        service, port, owner, row = self.wait_fixture()
        del service.__dict__['_caller_mode1_wait_source']
        runtime = service._runtime
        row['_caller_mode1_port'] = port
        service._owner = (os.getpid(), owner.native_thread)
        data = {port.task + 0x70: 0}
        next_frame = [0x8000]
        clock = [0]
        def frame(runtime, size, label):
            address = next_frame[0]
            next_frame[0] += 0x200
            return address, address + size
        def load(address, size, **kwargs):
            return data.get(address, 0)
        def store(address, value, size, **kwargs):
            data[address] = value
        runtime.memory.load, runtime.memory.store = load, store
        runtime.memory.unmap = lambda *args: None
        runtime.worker_imports = {'SleepConditionVariableSRW': 0x111, 'GetLastError': 0x222}
        data.update({0x4910370: 0x111, 0x490FEA8: 0x222})
        def invoke(runtime, rva, address):
            store(address, clock[0], 8)
        def native(*args):
            clock[0] = 10_000_000_000
            ctypes.set_last_error(1460)
            return 0
        service._heartbeat_import = lambda runtime, name: native
        def observe(runtime, name, arguments):
            if name == 'SleepConditionVariableSRW' and corrupt:
                # Corrupt only after Source itself validated the owner byte.
                import sys
                current = sys._getframe()
                while current.f_code is not entry.take_vector_batch.__code__:
                    current = current.f_back
                address = current.f_locals['owner']
                data[address + (8 if corrupt == 'owner' else 0)] = 0
            return service.take(runtime, name, arguments)
        runtime.worker_observations = NS(take=observe)
        try:
            with patch.object(entry, '_frame', frame), patch.object(pending, '_frame', frame),                  patch.object(notification, '_frame', frame), patch.object(entry, '_srw'),                  patch.object(entry, '_invoke', invoke), patch.object(pending, '_invoke', invoke),                  patch.object(notification, '_invoke', invoke):
                if corrupt:
                    with self.assertRaisesRegex(InputError, 'source owner'):
                        entry.take_vector_batch(runtime, port.task + 0x60, 0x6000, 10, 5)
                else:
                    entry.take_vector_batch(runtime, port.task + 0x60, 0x6000, 10, 5)
                    self.assertNotIn(owner.native_thread, service._holder_errors)
                    operation = runtime.worker_list_operations[(0xBD51D0, port.task + 0x60, 0x6000)]
                    self.assertEqual(operation.phase, 'complete')
        finally:
            service._execution.release()

    def test_drain_pending_sleep_times_out_without_wake(self):
        self.drain_exercise(False)

    def test_drain_waits_for_original_timed_consumption(self):
        self.drain_exercise(True)

    def drain_exercise(self, consume_later):
        from contextlib import contextmanager
        import threading
        service, port, owner, row = self.wait_fixture()
        service._execution.release()
        row.update(handle_closed=False, handle=1, _caller_mode1_port=port,
                   state='caller_mode1_waiting', _caller_wait_source=(NS(f_locals={'destination': 0x6000}),))
        row['_checkpoint'].set()
        service._gate = threading.Event()
        service._drain_timeout = lambda value: value
        progress = row['_caller_progress'] = threading.Event()
        pending = [1]
        service._queues_empty = lambda task: pending[0] == 0
        service._runtime.memory.load = lambda address, size: pending[0] if address == 0x1090 else 0
        @contextmanager
        def scope():
            with service._execution:
                yield
        service._execution_scope = scope
        service._registrar = NS(operation=lambda **kwargs: scope_dummy())
        @contextmanager
        def scope_dummy():
            yield
        service._close_token = object()
        proved = []
        service._prove_resident = lambda actual: proved.append(True)
        service._join_secondary = lambda *args, **kwargs: self.fail('must not join live waiting worker')
        worker = None
        if consume_later:
            def consume():
                # Wait until drain has cleared the initially stale progress signal.
                import time
                time.sleep(0.02)
                with service._execution:
                    pending[0] = 0
                    progress.set()
            worker = threading.Thread(target=consume)
            worker.start()
        try:
            if consume_later:
                service._drain_secondary(row, consume=True, timeout_ms=1000)
                self.assertEqual(proved, [True])
            else:
                with self.assertRaisesRegex(PrimarySemanticUnavailable, 'timed out'):
                    service._drain_secondary(row, consume=True, timeout_ms=10)
                self.assertEqual(proved, [])
        finally:
            if worker:
                worker.join(2)
                self.assertFalse(worker.is_alive())

    def test_sleep_rejects_valid_worker_on_foreign_stack(self):
        service, port, owner, row = self.wait_fixture()
        del service.__dict__['_caller_mode1_wait_source']
        try:
            with self.assertRaisesRegex(InputError, 'complete original BD51D0'):
                service.caller_mode1_sleep(service._runtime, port, 20)
        finally:
            service._execution.release()

    def test_token_none_without_notification_owner_is_rejected(self):
        from contextlib import contextmanager
        import threading
        service, values, pins = self.fixture()
        port = service._caller_mode1_port(0x1000, 0x3000)
        tid = threading.get_native_id()
        service._closed, service._closing, service._active_owner = False, False, False
        service._close_token = object()
        service._execution = threading.Lock()
        service._execution.acquire()
        service._execution_tid = tid
        lease = NS(registrar=None, thread_id=tid, active=True, suspended=False, closing=False, token=None)
        service._registrar = NS(current_lease=lambda: lease)
        lease.registrar = service._registrar
        service._crt_domains = {tid: {}}
        try:
            with self.assertRaisesRegex(InputError, 'exact source execution owner'):
                service._caller_mode1_context(service._runtime, port)
            service._runtime._primary_notification_worker_owner = NS(valid=lambda: True)
            with self.assertRaisesRegex(InputError, 'original notification'):
                service._caller_mode1_context(service._runtime, port)
            lease.suspended = True
            with self.assertRaisesRegex(InputError, 'serialized'):
                service._caller_mode1_context(service._runtime, port)
        finally:
            service._execution.release()


class OnlineBatchThunkTests(unittest.TestCase):
    def test_capture_order_indirection_return_and_error(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        from qq_nt_replica.primary_caller_online import invoke
        loads = []
        def load(address, width):
            loads.append((address, width))
            return {108: 0x180000000 + 0x1D019D0, 116: 0x67890}[address]
        runtime = SimpleNamespace(image_base=0x180000000, memory=SimpleNamespace(load=load))
        marker = object()
        def dispatch(actual_runtime, rva, manager, batch):
            # Internal dispatcher takes RVA; the capture stores an absolute VA.
            self.assertIs(actual_runtime, runtime)
            self.assertEqual(rva, 0x1D019D0)
            self.assertLess(rva, runtime.image_base)
            self.assertEqual((manager, batch), (0x67890, 200))
            return marker
        with patch('qq_nt_replica.primary_caller_online._invoke', side_effect=dispatch) as call:
            self.assertIs(invoke(runtime, 0x1D04120, (100, 200)), marker)
            call.assert_called_once_with(runtime, 0x1D019D0, 0x67890, 200)
        self.assertEqual(loads, [(108, 8), (116, 8)])
        failure = RuntimeError('original target failure')
        with patch('qq_nt_replica.primary_caller_online._invoke', side_effect=failure):
            with self.assertRaises(RuntimeError) as caught:
                invoke(runtime, 0x1D04120, (100, 200))
        self.assertIs(caught.exception, failure)
