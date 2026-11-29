"""MODEL Source queue/close guards; no Windows fixture or production probe."""
import os
import threading
import unittest
from contextlib import contextmanager
from types import SimpleNamespace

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
