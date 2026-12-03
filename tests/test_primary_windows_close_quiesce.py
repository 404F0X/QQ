"""MODEL Source queue/close guards; no Windows fixture or production probe."""
import os
import threading
import unittest
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

from test_primary_feature4_worker import MemoryRuntime
from qq_nt_replica.errors import InputError
from qq_nt_replica.primary_host_services import GuestExitRegistrar
from qq_nt_replica.primary_logger import _srw
from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
from qq_nt_replica.primary_windows_threads import WindowsSDKThreadService
from qq_nt_replica.primary_worker_tasks import _Function, _push


def fixture():
    runtime = MemoryRuntime()
    memory, base = runtime.memory, runtime.image_base
    task = runtime._operator_new(0x100)
    memory.write(task, bytes(0x100), source='MODEL initialized Source mode2 task')
    for offset in (0x28, 0x60):
        for field in (0, 8):
            memory.store(task + offset + field, task + offset, 8, source='MODEL Source empty queue sentinel')
    memory.store(task + 0xd8, 2, 4, source='MODEL Source mode2')
    memory.store(task + 0x50, 10, 4, source='MODEL Source function queue capacity')
    memory.store(task + 0x55, 1, 1, source='MODEL Source enabled function queue')
    runtime.worker_imports = {}
    for number, (name, slot) in enumerate((('AcquireSRWLockExclusive', 0x490fbc0),
            ('ReleaseSRWLockExclusive', 0x4910298), ('WakeConditionVariable', 0x4910458)), 100):
        runtime.worker_imports[name] = number
        memory.map(base + slot, bytearray(number.to_bytes(8, 'little')),
                   name='MODEL bound Source import', initialized=True)
    tid = threading.get_native_id()
    service = WindowsSDKThreadService.__new__(WindowsSDKThreadService)
    service._runtime, service._owner = runtime, (os.getpid(), tid)
    service._closed = service._closing = service._draining = service._close_quiescing = False
    service._active_owner = False
    service._failure = service._holder_failure = None
    service._holder_active = set()
    service._execution, service._execution_tid = threading.Lock(), None
    service._close_token = object()
    service._registrar = GuestExitRegistrar()
    service._registrar.bind(runtime)
    service._registrar.authorize_thread(tid, service._close_token)
    current = dict(_diagnostic_role='bootstrap', state='running', thread_id=tid,
                   callback_thread_id=tid, handle=1, host_failure=None)
    target = dict(_kind='secondary', task=task, state='created_pending', thread_id=tid + 1,
                  callback_thread_id=None, handle=2, host_failure=None,
                  _launch=object(), joined=False, handle_closed=False)
    service._threads, service._secondary = [current, target], [target]
    runtime.worker_observations = service
    return runtime, service, task, target


@contextmanager
def execution(service):
    with service._execution:
        service._execution_tid = threading.get_native_id()
        try:
            with service._registrar.operation(token=service._close_token):
                yield
        finally:
            service._execution_tid = None


class CloseQuiescence(unittest.TestCase):
    def crt_fixture(self, runtime, service):
        from qq_nt_replica.primary_windows_crt import WindowsCRTObservations
        from qq_nt_replica.primary_windows_signer import WindowsSigner
        crt = WindowsCRTObservations.__new__(WindowsCRTObservations)
        crt._runtime, crt._owner = runtime, service._owner
        # Use the actual production wrapper, including observer save/restore.
        # This MODEL has no native owner eligibility or product execution.
        owner = WindowsSigner.__new__(WindowsSigner)
        owner._threads, owner._crt, owner._registrar = service, crt, service._registrar
        owner._signer = SimpleNamespace(runtime=runtime)
        crt._callback_context = owner._crt_callback_context
        crt._closed = False
        crt._callbacks_active = crt._source_callbacks_active = 0
        crt._active_callback_threads = {}
        crt._callback_failure = None
        crt._slots, crt._locks, crt._modules = {}, {}, {}
        crt._fls_free_records, crt._cache = [], 0
        tid = threading.get_native_id()
        crt._tokens = {123: (object(), 456, tid, 7)}
        crt._values = {(tid, 7): 123}
        runtime.crt_startup_observations = crt
        return crt

    def test_native_callback_waiting_and_returning_do_not_mean_source_is_executing(self):
        runtime, service, task, target = fixture()
        crt = self.crt_fixture(runtime, service)
        acquiring, returned, checked = (threading.Event() for _ in range(3))
        owner_tid = threading.get_native_id()
        lock = threading.Lock()
        class ExecutionLock:
            def acquire(self):
                if threading.get_native_id() == owner_tid:
                    acquiring.set()
                return lock.acquire()
            def release(self): lock.release()
            def locked(self): return lock.locked()
            def __enter__(self): self.acquire()
            def __exit__(self, *ignored): self.release()
        service._execution = ExecutionLock()
        failures = []
        ready = threading.Event()
        def worker():
            try:
                tid = threading.get_native_id()
                service._registrar.authorize_thread(tid, service._close_token)
                service._threads[0].update(thread_id=tid, callback_thread_id=tid)
                with execution(service):
                    _push(runtime, task + 0x28, _Function(None), False)
                    _srw(runtime, task + 0x40, True)
                    ready.set()
                    self.assertTrue(acquiring.wait(5))
                    self.assertEqual(crt.snapshot()['callbacks_active'], 1)
                    self.assertEqual(crt.snapshot()['source_callbacks_active'], 0)
                    service._wake_condition(runtime, (task + 0x48,))
                    _srw(runtime, task + 0x40, False)
                self.assertTrue(returned.wait(5))
                with execution(service):
                    _srw(runtime, task + 0x40, True)
                    self.assertEqual(crt.snapshot()['callbacks_active'], 1)
                    self.assertEqual(crt.snapshot()['source_callbacks_active'], 0)
                    service._wake_condition(runtime, (task + 0x48,))
                    _srw(runtime, task + 0x40, False)
            except BaseException as error:
                failures.append(error)
            finally:
                checked.set()
                ready.set()
        def journal(observer, token, phase):
            # No creator domain is installed in this host-only MODEL.
            if phase == 'consumed':
                self.assertIn(123, crt._tokens)
                with self.assertRaisesRegex(PrimarySemanticUnavailable, 'retains FLS'):
                    crt.close()
                returned.set()
                self.assertTrue(checked.wait(5))
        def source_callback(actual_runtime, value):
            self.assertIs(actual_runtime, runtime)
            self.assertEqual(value, 456)
            self.assertTrue(service._execution.locked())
            self.assertEqual(crt.snapshot()['source_callbacks_active'], 1)
            service._execution_tid, service._active_owner = owner_tid, True
            try:
                _srw(runtime, task + 0x40, True)
                with self.assertRaisesRegex(PrimarySemanticUnavailable, 'CRT callback quiescence'):
                    service._wake_condition(runtime, (task + 0x48,))
                _srw(runtime, task + 0x40, False)
            finally:
                service._execution_tid, service._active_owner = None, False
        thread = threading.Thread(target=worker)
        thread.start()
        try:
            self.assertTrue(ready.wait(5))
            with patch('qq_nt_replica.primary_creator_domain._callback_ptd', side_effect=journal), \
                 patch('qq_nt_replica.primary_crt_startup.fls_callback', side_effect=source_callback):
                crt._cleanup_token(123)
        finally:
            returned.set()
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(failures, [])
        self.assertIsNone(crt._callback_failure)
        self.assertEqual((crt._callbacks_active, crt._source_callbacks_active), (0, 0))
        self.assertEqual(crt._tokens, {})
        self.assertEqual(len(service._wake_records), 2)

    def test_callback_failure_keeps_token_and_close_debt_after_source_counter_unwinds(self):
        runtime, service, task, target = fixture()
        crt = self.crt_fixture(runtime, service)
        failure = RuntimeError('MODEL Source callback failure')
        with patch('qq_nt_replica.primary_crt_startup.fls_callback', side_effect=failure):
            crt._cleanup_token(123)
        self.assertIs(crt._callback_failure, failure)
        self.assertEqual((crt._callbacks_active, crt._source_callbacks_active), (0, 0))
        self.assertIn(123, crt._tokens)
        with self.assertRaisesRegex(PrimarySemanticUnavailable, 'retains FLS'):
            crt.close()
        with execution(service):
            _push(runtime, task + 0x28, _Function(None), False)
            _srw(runtime, task + 0x40, True)
            with self.assertRaisesRegex(PrimarySemanticUnavailable, 'CRT callback quiescence'):
                service._wake_condition(runtime, (task + 0x48,))

    def test_foreign_owner_callback_binding_is_rejected_with_exact_diagnostics(self):
        runtime, service, task, target = fixture()
        crt = self.crt_fixture(runtime, service)
        crt._callbacks_active = 1
        crt._callback_context.__self__._threads = object()
        with execution(service):
            _push(runtime, task + 0x28, _Function(None), False)
            _srw(runtime, task + 0x40, True)
            with self.assertRaisesRegex(PrimarySemanticUnavailable, 'CRT callback quiescence') as caught:
                service._wake_condition(runtime, (task + 0x48,))
        import ast
        detail = ast.literal_eval(caught.exception.__notes__[0])
        self.assertEqual((detail['observer_bound'], detail['service_callback_bound'],
            detail['owner_callback_bound']), (True, False, False))
        self.assertEqual((detail['callbacks_active'], detail['source_callbacks_active'],
            detail['callback_failure']), (1, 0, None))
        self.assertEqual(detail['current_thread_id'], threading.get_native_id())
        self.assertEqual(detail['target_thread_id'], target['thread_id'])

    def test_unknown_active_callback_observer_is_still_rejected(self):
        runtime, service, task, target = fixture()
        runtime.crt_startup_observations = SimpleNamespace(snapshot=lambda: {
            'callbacks_active': 1, 'source_callbacks_active': 0, 'callback_failure': None})
        with execution(service):
            _push(runtime, task + 0x28, _Function(None), False)
            _srw(runtime, task + 0x40, True)
            with self.assertRaisesRegex(PrimarySemanticUnavailable, 'CRT callback quiescence'):
                service._wake_condition(runtime, (task + 0x48,))

    def test_prepare_close_allows_original_push_to_unlock_then_checkpoint_passes_lock_guard(self):
        runtime, service, task, target = fixture()
        def quiesce(*, consume):
            self.assertFalse(consume)
            self.assertTrue(service._closing)
            self.assertTrue(service._close_quiescing)
            service._draining = True
            with execution(service):
                _push(runtime, task + 0x28, _Function(None), True)
            service._draining = False
        # Only the join/retirement boundary is MODEL; prepare_close, _push,
        # queue consistency, _wake_condition and Source SRW release are real.
        service._quiesce = quiesce
        service._check_teardown_obligations = lambda **kwargs: None
        service.prepare_close()
        self.assertFalse(service._close_quiescing)
        self.assertFalse(runtime._logger_locks[task + 0x40])
        self.assertEqual(runtime.memory.load(task + 0x38, 8), 1)
        self.assertEqual(service._wake_records[0]['reason'], 'serialized_no_source_CV_waiter')
        self.assertIn(('logger.ReleaseSRWLockExclusive', task + 0x40), runtime.events)
        self.assertTrue(any(event[0] == 'worker.task_queued' for event in runtime.events))
        self.assertIsNone(service._failure)

        class ReachedDomainValidation(Exception):
            pass
        # Exercise the unchanged checkpoint lock guard in its secondary role,
        # stopping at the following domain boundary rather than inventing CRT.
        service._owner = (os.getpid(), threading.get_native_id() + 1)
        target['thread_id'] = threading.get_native_id()
        state = SimpleNamespace(task=task, call_pending=False, local_initialized=False)
        def reached(): raise ReachedDomainValidation()
        service._validate_execution_domain = reached
        with execution(service):
            with self.assertRaises(ReachedDomainValidation):
                service.resident_checkpoint(runtime, state)

    def test_failed_quiescence_clears_close_window_even_when_draining_is_stale(self):
        runtime, service, task, target = fixture()
        def failed(*, consume):
            service._draining = True
            raise RuntimeError('MODEL join failure')
        service._quiesce = failed
        with self.assertRaisesRegex(RuntimeError, 'MODEL join failure'):
            service.prepare_close()
        self.assertTrue(service._closing)
        self.assertTrue(service._draining)
        self.assertFalse(service._close_quiescing)
        with execution(service):
            _push(runtime, task + 0x28, _Function(None), False)
            _srw(runtime, task + 0x40, True)
            with self.assertRaisesRegex(PrimarySemanticUnavailable, 'active Source close quiescence'):
                service._wake_condition(runtime, (task + 0x48,))
        self.assertFalse(hasattr(service, '_wake_records'))

    def test_close_window_preserves_failure_owner_and_target_boundaries(self):
        cases = {
            'closed': lambda r, s, t: setattr(s, '_closed', True),
            'service_failure': lambda r, s, t: setattr(s, '_failure', RuntimeError('first failure')),
            'wrong_execution_thread': lambda r, s, t: setattr(s, '_execution_tid', 0),
            'owner_role_with_running_bootstrap': lambda r, s, t: setattr(s, '_active_owner', True),
        }
        for name, change in cases.items():
            with self.subTest(name=name):
                runtime, service, task, target = fixture()
                service._closing = service._draining = service._close_quiescing = True
                with execution(service):
                    _push(runtime, task + 0x28, _Function(None), False)
                    _srw(runtime, task + 0x40, True)
                    change(runtime, service, target)
                    with self.assertRaises((PrimarySemanticUnavailable, InputError)):
                        service._wake_condition(runtime, (task + 0x48,))
                self.assertFalse(hasattr(service, '_wake_records'))


if __name__ == '__main__':
    unittest.main()
