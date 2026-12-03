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
                  context=task + 0x1000, _source_chain=(task + 0x1000, task + 0x2000, task + 0x3000, task),
                  joined=False, handle_closed=False, source_completed=False,
                  _checkpoint=threading.Event(), _resume=threading.Event())
    target['_launch'] = SimpleNamespace(handle=2, thread_id=tid + 1, context=target['context'], failure=None)
    service._threads, service._secondary = [current, target], [target]
    service._ticket_sequence, service._crt_domains = 0, {}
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
    def parked_target(self, runtime, service, target):
        from qq_nt_replica.primary_worker_entry import WorkerEntryState
        state = WorkerEntryState(target['task'], frame=123, phase='loop', mode=2)
        runtime.worker_entry_states = {target['task']: state}
        domain = {}
        service._crt_domains[target['thread_id']] = domain
        target.update(state='parked_at_BD4B60', resident_rva=0xBD4B60, source_frame=state.frame)
        target['_park_witness'] = state, service._park_signature(state), 0, domain
        target['_checkpoint'].set()
        return state

    def test_wake_uses_only_target_wait_state_but_preserves_other_failures(self):
        for kind in ('returned', 'source_terminated', 'caller_mode1_waiting', 'continuation_issued', 'heartbeat_wait'):
            with self.subTest(kind=kind):
                runtime, service, task, target = fixture()
                unrelated = dict(state=kind, _kind='heartbeat' if kind == 'heartbeat_wait' else 'secondary',
                    task=task + 0x10000, thread_id=target['thread_id'] + 1,
                    callback_thread_id=target['thread_id'] + 1, handle=3,
                    source_completed=kind in ('returned', 'source_terminated'), joined=False,
                    handle_closed=False, host_failure=None)
                service._threads.append(unrelated)
                with execution(service):
                    _push(runtime, task + 0x28, _Function(None), True)
                    self.assertIsNone(target.get('_ticket'))
                    self.assertFalse(unrelated['joined'])
                    self.assertFalse(unrelated['handle_closed'])
                    unrelated['host_failure'] = 'MODEL retained failure'
                    _srw(runtime, task + 0x40, True)
                    with self.assertRaisesRegex(PrimarySemanticUnavailable, 'failed native continuation'):
                        service._wake_condition(runtime, (task + 0x48,))

    def test_target_park_and_issued_witnesses_reject_tampering_without_consuming_ticket(self):
        for tamper in ('signature', 'domain', 'thread', 'old_ticket', 'ticket_thread', 'resume_event', 'unknown_state'):
            with self.subTest(tamper=tamper):
                runtime, service, task, target = fixture()
                state = self.parked_target(runtime, service, target)
                service._ticket_sequence = 1
                target.update(state='continuation_issued', _ticket=(1, target['thread_id'], 'drain'))
                target['_checkpoint'].clear(); target['_resume'].set()
                if tamper == 'signature': state.iterations += 1
                elif tamper == 'domain': service._crt_domains[target['thread_id']] = {}
                elif tamper == 'thread': target['_launch'].thread_id += 1
                elif tamper == 'old_ticket': target['_ticket'] = (0, target['thread_id'], 'drain')
                elif tamper == 'ticket_thread': target['_ticket'] = (1, target['thread_id'] + 1, 'drain')
                elif tamper == 'resume_event': target['_resume'].clear()
                else: target['state'] = 'source_terminated'
                ticket = target['_ticket']
                with execution(service):
                    _push(runtime, task + 0x28, _Function(None), False)
                    _srw(runtime, task + 0x40, True)
                    with self.assertRaises(PrimarySemanticUnavailable):
                        service._wake_condition(runtime, (task + 0x48,))
                self.assertIs(target['_ticket'], ticket)
                self.assertNotIn('consumed_ticket', target)

    def test_only_current_running_target_has_no_self_condition_waiter(self):
        runtime, service, task, target = fixture()
        target.update(state='running', thread_id=threading.get_native_id(),
            callback_thread_id=threading.get_native_id())
        target['_launch'].thread_id = target['thread_id']
        service._threads = [target]
        with execution(service):
            _push(runtime, task + 0x28, _Function(None), True)
        self.assertEqual(service._wake_records[0]['continuations'], ('current_running',))
        self.assertNotIn('_ticket', target)
        for state in ('running', 'returned', 'source_terminated', 'caller_mode1_waiting'):
            with self.subTest(state=state):
                runtime, service, task, target = fixture()
                target['state'] = state
                with execution(service):
                    _push(runtime, task + 0x28, _Function(None), False)
                    _srw(runtime, task + 0x40, True)
                    with self.assertRaisesRegex(PrimarySemanticUnavailable, 'unproved source CV waiter state'):
                        service._wake_condition(runtime, (task + 0x48,))

    def test_real_host_park_wake_issue_consume_repark_and_stop(self):
        self.real_host_park_wake_issue_consume_repark_and_stop(unrelated=False)

    def test_real_host_park_wake_ignores_unrelated_source_return_before_native_join(self):
        self.real_host_park_wake_issue_consume_repark_and_stop(unrelated=True)

    def real_host_park_wake_issue_consume_repark_and_stop(self, *, unrelated):
        from qq_nt_replica.primary_worker_entry import WorkerEntryState
        from qq_nt_replica.primary_worker_batch import take_function_batch, FunctionListCleanup, _clear
        runtime, service, task, target = fixture()
        service._threads = [target]
        @contextmanager
        def owner_execution():
            with execution(service):
                service._active_owner = True
                try:
                    yield
                finally:
                    service._active_owner = False
        runtime._execute_depth, runtime._program_calls = 0, []
        runtime._execute_thread = runtime._active_main = None
        runtime._main_generation = 0
        local = runtime._operator_new(24)
        for offset, value in ((0, local), (8, local), (16, 0)):
            runtime.memory.store(local + offset, value, 8, source='MODEL private list')
        state = WorkerEntryState(task, frame=local + 0x1000, local_list=local, phase='loop', mode=2)
        runtime.worker_entry_states = {task: state}
        errors, consumed = [], []
        ready, start = threading.Event(), threading.Event()
        def worker():
            tid = threading.get_native_id()
            target.update(thread_id=tid, callback_thread_id=tid, state='running')
            target['_launch'].thread_id = tid
            service._registrar.authorize_thread(tid, service._close_token)
            ready.set()
            try:
                self.assertTrue(start.wait(5))
                with execution(service):
                    if service._failure is not None:
                        raise service._failure
                    service._crt_domains[tid] = {'owner_state': service._save_domain()}
                    service.resident_checkpoint(runtime, state)
                    self.assertEqual(target['continuation_kind'], 'drain')
                    take_function_batch(runtime, task + 0x28, local)
                    node = runtime.memory.load(local + 8, 8)
                    cleanup = FunctionListCleanup(local)
                    _clear(runtime, cleanup, 'MODEL actual consumer cleanup')
                    consumed.extend(cleanup.freed_nodes)
                    self.assertIn(node, consumed)
                    self.assertTrue(service._queues_empty(task))
                    state.iterations += 1
                    service.resident_checkpoint(runtime, state)
                    self.assertEqual(target['continuation_kind'], 'close')
            except BaseException as error:
                errors.append(error)
                target['_checkpoint'].set()
        thread = threading.Thread(target=worker)
        thread.start()
        try:
            self.assertTrue(ready.wait(5)); start.set()
            self.assertTrue(target['_checkpoint'].wait(5))
            self.assertEqual(target['state'], 'parked_at_BD4B60')
            self.assertEqual(service._registrar._active_operations, 0)
            self.assertFalse(service._execution.locked())
            if unrelated:
                service._threads.append(dict(state='returned', thread_id=target['thread_id'] + 1,
                    callback_thread_id=target['thread_id'] + 1, handle=3,
                    source_completed=True, joined=False, handle_closed=False, host_failure=None))
            with owner_execution():
                _push(runtime, task + 0x28, _Function(None), True)
                self.assertIsNone(target.get('_ticket'))  # Wake does not resume.
                self.assertEqual(runtime.memory.load(task + 0x38, 8), 1)
                service._issue_ticket(target, 'drain')
                ticket = target['_ticket']
                _srw(runtime, task + 0x40, True)
                service._wake_condition(runtime, (task + 0x48,))
                _srw(runtime, task + 0x40, False)
                self.assertIs(target['_ticket'], ticket)
                self.assertNotIn('consumed_ticket', target)  # Worker cannot claim under this lock.
            self.assertTrue(target['_checkpoint'].wait(5))
            self.assertEqual(target['state'], 'parked_at_BD4B60')
            self.assertEqual(target['consumed_ticket'], ticket[0])
            self.assertEqual(len(consumed), 1)
            self.assertTrue(service._queues_empty(task))
            with owner_execution():
                service._closing = True
                service._issue_ticket(target, 'close')
            thread.join(5)
            self.assertFalse(thread.is_alive())  # Real host wait; no fabricated Native close receipt.
            self.assertFalse(target['joined'])
            self.assertFalse(target['handle_closed'])
            self.assertEqual(errors, [])
            self.assertEqual(service._registrar._active_operations, 0)
        finally:
            # Release this test's real parked thread even after an assertion;
            # cancellation uses the original failure/ticket path.
            if thread.is_alive():
                with execution(service):
                    service._remember_failure(RuntimeError('MODEL test cancellation'), target)
                    target['_resume'].set()
                thread.join(5)
            self.assertFalse(thread.is_alive())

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
