"""MODEL M/W ownership and Host synchronization mechanics; no SDK/native target."""
import ctypes
import os
import threading
import unittest
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import patch

from test_primary_feature4_worker import MemoryRuntime
from qq_nt_replica.errors import InputError
from qq_nt_replica.primary_memory import PrimaryMemoryLimit
from qq_nt_replica.primary_host_services import GuestExitRegistrar
from qq_nt_replica.primary_windows_threads import WindowsSDKThreadService, _ABSENT
from qq_nt_replica.primary_feature4_worker import HeartbeatScheduler, secondary_creation
from qq_nt_replica.primary_sign_lifecycle import _HeartbeatWorkerOwner
from qq_nt_replica.primary_direct_scopes import PrimaryDirectScope, MaterialStateScope
from qq_nt_replica.primary_sign import PrimaryRuntime
from qq_nt_replica.primary_vm import PrimarySemanticUnavailable


def model(runtime=None):
    runtime = MemoryRuntime() if runtime is None else runtime
    memory, base = runtime.memory, runtime.image_base
    manager, worker = runtime._operator_new(0x70), runtime._operator_new(0xa8)
    memory.write(manager, bytes(0x70), source='MODEL Source M input')
    memory.write(worker, bytes(0xa8), source='MODEL Source W input')
    for rva in (0x677CED8, 0x677CEE0):
        memory.map(base + rva, bytearray(8), name='MODEL Source singleton cell', initialized=True)
    slots = {'AcquireSRWLockExclusive': 0x490FBC0, 'ReleaseSRWLockExclusive': 0x4910298,
             'SleepConditionVariableSRW': 0x4910370, 'WakeConditionVariable': 0x4910458,
             'WakeAllConditionVariable': 0x4910450}
    runtime.worker_imports = {}
    for index, (name, rva) in enumerate(slots.items()):
        runtime.worker_imports[name] = index + 100
        memory.map(base + rva, bytearray((index + 100).to_bytes(8, 'little')),
                   name='MODEL Source import cell', initialized=True)
    service = WindowsSDKThreadService.__new__(WindowsSDKThreadService)
    service._runtime, service._owner = runtime, (os.getpid(), threading.get_native_id())
    service._execution, service._close_token = threading.Lock(), object()
    service._closed = service._closing = service._active_owner = False
    service._failure = None
    service._execution_tid = None
    service._threads, service._secondary, service._crt_domains = [], [], {}
    registrar = GuestExitRegistrar()
    registrar.bind(runtime)
    registrar.authorize_thread(threading.get_native_id(), service._close_token)
    service._registrar = registrar
    scheduler = HeartbeatScheduler.__new__(HeartbeatScheduler)
    scheduler.runtime, scheduler.service = runtime, service
    scheduler.manager, scheduler.worker = manager, worker
    scheduler.closing, scheduler.closed = False, False
    scheduler.failures, scheduler.callbacks, scheduler.batches = [], set(), []
    scheduler.validate = lambda: scheduler  # Explicit MODEL boundary: no Windows image/SDK birth asserted.
    runtime._feature4_scheduler, runtime._main_generation = scheduler, 1
    service._kernel = SimpleNamespace()
    service._heartbeat_kernel = service._kernel
    calls = []
    for name in slots:
        def call(*arguments, name=name):
            calls.append((name, arguments))
            return 1 if name == 'SleepConditionVariableSRW' else None
        setattr(service._kernel, name, call)
    return runtime, service, scheduler, calls


def material_runtime():
    runtime = PrimaryRuntime.__new__(PrimaryRuntime)
    MemoryRuntime.__init__(runtime)
    for name in ('_operator_new', '_free_allocation', '_next'):
        setattr(runtime, name, getattr(MemoryRuntime, name).__get__(runtime))
    runtime.primary_core = True
    runtime._active_main, runtime._active_failed = None, False
    runtime._execute_thread, runtime._execute_depth, runtime._program_calls = None, 0, []
    runtime.vms = []
    runtime._host129_source_clock_binding = None
    return runtime


class MaterialScopeHandoff(unittest.TestCase):
    def test_real_material_scope_survives_M_wait_W_and_public_Main_scope(self):
        runtime, service, scheduler, calls = model(material_runtime())
        baseline = service._save_domain()
        self.assertIs(baseline['_run_primary_material_state'], _ABSENT)
        ready, launch, sleeping, resume = (threading.Event() for _ in range(4))
        ids, errors, bodies = {}, [], {}
        def sleep(*arguments):
            sleeping.set()
            if not resume.wait(5):
                raise RuntimeError('MODEL material-scope wait was not resumed')
            return 1
        service._kernel.SleepConditionVariableSRW = sleep
        def manager():
            ids['M'] = threading.get_native_id(); ready.set(); launch.wait(5)
            with service._execution:
                service._execution_tid = threading.get_native_id()
                scope = None
                try:
                    with service._registrar.operation(token=service._close_token):
                        service._enter_worker_domain()
                        row = dict(_kind='heartbeat', _heartbeat_object=scheduler.manager, state='running')
                        owner = SimpleNamespace(row=row, valid=lambda: True, generation=1)
                        runtime._primary_heartbeat_worker_owner = owner
                        service._crt_domains[ids['M']] = dict(owner_state=baseline)
                        # Only Source birth/owner validation is MODEL here. The
                        # MaterialStateScope and domain save/restore are real.
                        service._validate_execution_domain = lambda: None
                        scope = MaterialStateScope(runtime).install()
                        bodies['M'] = scope.body
                        self.assertIs(service._save_domain()['_run_primary_material_state'], scope.body)
                        service.heartbeat_wait(runtime, scheduler.manager, 3600000)
                        self.assertIs(runtime._run_primary_material_state, bodies['M'])
                        self.assertEqual(scope.thread, threading.get_ident())
                        scope.close(); scope = None
                        self.assertNotIn('_run_primary_material_state', runtime.__dict__)
                except BaseException as error:
                    errors.append(error)
                finally:
                    if scope is not None and runtime.__dict__.get('_run_primary_material_state') is scope.body:
                        scope.close()
                    service._restore_domain(baseline)
                    service._crt_domains.pop(ids['M'], None)
                    service._execution_tid = None
        manager_thread = threading.Thread(target=manager, name='M-real-material-scope')
        manager_thread.start()
        try:
            self.assertTrue(ready.wait(5))
            service._registrar.authorize_thread(ids['M'], service._close_token)
            launch.set(); self.assertTrue(sleeping.wait(5))
            worker_ready, worker_launch = threading.Event(), threading.Event()
            def worker():
                ids['W'] = threading.get_native_id(); worker_ready.set(); worker_launch.wait(5)
                with service._execution:
                    service._execution_tid = threading.get_native_id()
                    scope = None
                    try:
                        with service._registrar.operation(token=service._close_token):
                            self.assertNotIn('_run_primary_material_state', runtime.__dict__)
                            service._enter_worker_domain()
                            scope = MaterialStateScope(runtime).install()
                            bodies['W'] = scope.body
                            self.assertIsNot(scope.body, bodies['M'])
                            self.assertIs(runtime._run_primary_material_state, scope.body)
                            scope.close(); scope = None
                            self.assertNotIn('_run_primary_material_state', runtime.__dict__)
                    except BaseException as error:
                        errors.append(error)
                    finally:
                        if scope is not None and runtime.__dict__.get('_run_primary_material_state') is scope.body:
                            scope.close()
                        service._restore_domain(baseline)
                        service._execution_tid = None
            worker_thread = threading.Thread(target=worker, name='W-real-material-scope')
            worker_thread.start()
            try:
                self.assertTrue(worker_ready.wait(5))
                service._registrar.authorize_thread(ids['W'], service._close_token)
                worker_launch.set(); worker_thread.join(5)
                self.assertFalse(worker_thread.is_alive())
                self.assertEqual(errors, [])
            finally:
                worker_launch.set(); worker_thread.join(5)
                self.assertFalse(worker_thread.is_alive())
            with service._execution:
                service._execution_tid = threading.get_native_id()
                try:
                    with service._registrar.operation(token=service._close_token):
                        # Real composite Main entry installs its own material
                        # child plus the existing Main/host/crypto body hooks.
                        main = PrimaryDirectScope(runtime).install()
                        try:
                            self.assertNotIn(runtime._run_primary_material_state, (bodies['M'], bodies['W']))
                            self.assertTrue(any(type(child) is MaterialStateScope for child in main.children))
                            with self.assertRaisesRegex(PrimarySemanticUnavailable, 'unobserved current Main owner'):
                                runtime._run_primary_main(SimpleNamespace())
                        finally:
                            main.close()
                        self.assertNotIn('_run_primary_material_state', runtime.__dict__)
                        self.assertIs(runtime._run_primary_material_state.__func__, PrimaryRuntime._run_primary_material_state)
                finally:
                    service._execution_tid = None
            resume.set(); manager_thread.join(5)
            self.assertFalse(manager_thread.is_alive())
            self.assertEqual(errors, [])
            self.assertNotEqual(ids['M'], ids['W'])
            self.assertNotIn('_run_primary_material_state', runtime.__dict__)
            self.assertNotIn('_primary_heartbeat_worker_owner', runtime.__dict__)
        finally:
            launch.set(); resume.set(); manager_thread.join(5)
            self.assertFalse(manager_thread.is_alive(), 'M material-scope test leaked a Host child')

    def test_domain_preserves_explicit_prior_method_and_clears_instance_hook_on_entry(self):
        runtime, service, scheduler, calls = model(material_runtime())
        prior = runtime._run_primary_material_state
        runtime._run_primary_material_state = prior
        saved = service._save_domain()
        scope = MaterialStateScope(runtime).install()
        scoped = service._save_domain()
        service._enter_worker_domain()
        self.assertNotIn('_run_primary_material_state', runtime.__dict__)
        nested = MaterialStateScope(runtime).install()
        nested.close()
        service._restore_domain(scoped)
        self.assertIs(runtime._run_primary_material_state, scope.body)
        scope.close()
        self.assertIs(runtime._run_primary_material_state, prior)
        service._restore_domain(saved)
        self.assertIs(runtime._run_primary_material_state, prior)


class Synchronization(unittest.TestCase):
    def entered(self, service):
        service._execution.acquire()
        service._execution_tid = threading.get_native_id()
        self.addCleanup(service._execution.release)
        return service._registrar.operation(token=service._close_token)

    def test_real_pins_track_srw_and_source_wake_is_not_wakeall(self):
        runtime, service, scheduler, calls = model()
        with self.entered(service):
            with service.heartbeat_lock(runtime, scheduler.manager + 0x10):
                with self.assertRaises(PrimaryMemoryLimit):
                    runtime.memory.unmap(scheduler.manager)
                service.heartbeat_wake(runtime, scheduler.manager)
            self.assertEqual([name for name, args in calls],
                             ['AcquireSRWLockExclusive', 'WakeConditionVariable', 'ReleaseSRWLockExclusive'])
            self.assertEqual(service._heartbeat_locks, {})
        runtime.memory.unmap(scheduler.manager)

    def test_unowned_lock_and_changed_import_refuse_before_native_call(self):
        runtime, service, scheduler, calls = model()
        with self.entered(service):
            with self.assertRaises(InputError):
                with service.heartbeat_lock(runtime, scheduler.worker + 8):
                    pass
            self.assertEqual(calls, [])
            runtime.worker_imports['WakeConditionVariable'] += 1
            with self.assertRaises(InputError):
                service.heartbeat_wake(runtime, scheduler.worker)
            self.assertEqual(calls, [])
            self.assertTrue(scheduler.failures)
            with self.assertRaises(PrimaryMemoryLimit):
                runtime.memory.unmap(scheduler.worker)

    def test_failed_native_acquire_retains_backing_and_debt(self):
        runtime, service, scheduler, calls = model()
        failure = RuntimeError('physical acquire outcome unknown')
        service._kernel.AcquireSRWLockExclusive = lambda *args: (_ for _ in ()).throw(failure)
        with self.entered(service):
            with self.assertRaisesRegex(RuntimeError, 'physical acquire'):
                with service.heartbeat_lock(runtime, scheduler.manager + 0x10):
                    pass
            self.assertEqual(service._heartbeat_locks[scheduler.manager + 0x10].state, 'acquire_unknown')
            self.assertTrue(scheduler.failures)
            with self.assertRaises(PrimaryMemoryLimit):
                runtime.memory.unmap(scheduler.manager)

    def wait_fixture(self, runtime, service, scheduler):
        row = dict(_kind='heartbeat', _heartbeat_object=scheduler.manager, state='running')
        owner = SimpleNamespace(row=row, valid=lambda: True, generation=1)
        runtime._primary_heartbeat_worker_owner = owner
        runtime._execute_thread, runtime._execute_depth, runtime._program_calls = None, 0, []
        owner_state = {key: _ABSENT for key in service._save_domain()}
        domain = dict(owner_state=owner_state)
        service._crt_domains[threading.get_native_id()] = domain
        def restore(state):
            for key, value in state.items():
                if value is _ABSENT:
                    runtime.__dict__.pop(key, None)
                else:
                    setattr(runtime, key, value)
        service._restore_domain = restore
        service._validate_execution_domain = lambda: None
        return owner, row, domain

    def test_wait_releases_execution_and_lease_then_restores_owner_generation(self):
        runtime, service, scheduler, calls = model()
        owner, row, domain = self.wait_fixture(runtime, service, scheduler)
        with self.entered(service) as lease:
            observed = []
            def sleep(condition, mutex, timeout, flags):
                observed.append((service._execution.locked(), lease.suspended, row['state'], timeout, flags))
                self.assertNotIn('_primary_heartbeat_worker_owner', runtime.__dict__)
                runtime._main_generation += 1
                return 0
            service._kernel.SleepConditionVariableSRW = sleep
            with patch.object(ctypes, 'get_last_error', return_value=1460):
                service.heartbeat_wait(runtime, scheduler.manager, 3600000)
            self.assertEqual(observed, [(False, True, 'heartbeat_waiting', 3600000, 0)])
            self.assertTrue(service._execution.locked())
            self.assertFalse(lease.suspended)
            self.assertIs(runtime._primary_heartbeat_worker_owner, owner)
            self.assertEqual((row['state'], owner.generation), ('running', 2))
            self.assertEqual(service._heartbeat_locks, {})

    def test_wait_exception_preserves_first_failure_and_unknown_lock_pin(self):
        runtime, service, scheduler, calls = model()
        owner, row, domain = self.wait_fixture(runtime, service, scheduler)
        failure = RuntimeError('physical wait outcome unknown')
        service._kernel.SleepConditionVariableSRW = lambda *args: (_ for _ in ()).throw(failure)
        with self.entered(service) as lease:
            with self.assertRaisesRegex(RuntimeError, 'physical wait'):
                service.heartbeat_wait(runtime, scheduler.manager, 120000)
            self.assertFalse(lease.suspended)
            self.assertEqual(service._heartbeat_locks[scheduler.manager + 0x30].state, 'wait_unknown')
            self.assertTrue(scheduler.failures)
            self.assertNotIn('ReleaseSRWLockExclusive', [name for name, args in calls])

    def test_start_failure_keeps_source_flag_state_and_never_publishes_future(self):
        runtime, service, scheduler, calls = model()
        with self.entered(service):
            with patch('qq_nt_replica.primary_feature_notifications.construct_thread',
                       side_effect=RuntimeError('creation failed')):
                with self.assertRaisesRegex(RuntimeError, 'creation failed'):
                    service.heartbeat_start(runtime, scheduler.manager)
            self.assertEqual(runtime.memory.load(scheduler.manager + 8, 1), 1)
            self.assertEqual(runtime.memory.load(scheduler.manager + 0x20, 8), 0)
            self.assertEqual(len(service._heartbeat_shared_states), 1)
            self.assertTrue(scheduler.failures)

    def test_host_thread_wait_allows_owner_wake_and_joins_without_fake_completion(self):
        runtime, service, scheduler, calls = model()
        ready, enter, sleeping, wake = (threading.Event() for _ in range(4))
        errors, identities, observed = [], [], []
        def sleep(*arguments):
            observed.append(('sleep', service._execution.locked(),
                             runtime.__dict__.get('_primary_heartbeat_worker_owner')))
            sleeping.set()
            if not wake.wait(5):
                raise RuntimeError('MODEL Host wait was never woken')
            return 1
        service._kernel.SleepConditionVariableSRW = sleep
        service._kernel.WakeConditionVariable = lambda *args: wake.set()
        def run():
            identities.append(threading.get_native_id())
            ready.set()
            enter.wait(5)
            service._execution.acquire()
            service._execution_tid = threading.get_native_id()
            try:
                with service._registrar.operation(token=service._close_token) as lease:
                    self.wait_fixture(runtime, service, scheduler)
                    service.heartbeat_wait(runtime, scheduler.manager, 3600000)
                    observed.append(('returned', lease.suspended, service._execution.locked()))
            except BaseException as error:
                errors.append(error)
            finally:
                service._execution_tid = None
                service._execution.release()
        host = threading.Thread(target=run, name='heartbeat-Host-MODEL')
        host.start()
        try:
            self.assertTrue(ready.wait(5))
            service._registrar.authorize_thread(identities[0], service._close_token)
            enter.set()
            self.assertTrue(sleeping.wait(5))
            with service._execution:
                service._execution_tid = threading.get_native_id()
                try:
                    with service._registrar.operation(token=service._close_token):
                        service.heartbeat_wake(runtime, scheduler.manager)
                finally:
                    service._execution_tid = None
            host.join(5)
            self.assertFalse(host.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(observed, [('sleep', False, None), ('returned', False, True)])
            self.assertNotEqual(identities[0], threading.get_native_id())
        finally:
            enter.set()
            wake.set()
            host.join(5)

    def test_prepare_stop_runs_before_quiesce_and_failure_preserves_backing(self):
        runtime, service, scheduler, calls = model()
        service._check_owner = lambda: None
        order = []
        service._quiesce = lambda **kw: order.append('join')
        service._check_teardown_obligations = lambda **kw: order.append('obligations')
        def stop(actual):
            self.assertTrue(actual._execution.locked())
            self.assertIs(actual._registrar.current_lease().registrar, actual._registrar)
            order.append('stop')
        with patch('qq_nt_replica.primary_feature4_worker.stop_for_close', side_effect=stop), \
                patch('qq_nt_replica.primary_client_configuration_scope.preflight_close'):
            service.prepare_close()
        self.assertEqual(order, ['stop', 'join', 'obligations'])
        self.assertTrue(service._closing)
        self.assertIn(scheduler.manager, runtime.allocations)
        self.assertIn(scheduler.worker, runtime.allocations)

    def stop_race(self, boundary):
        from qq_nt_replica.primary_feature4_worker import stop_for_close
        runtime, service, scheduler, calls = model()
        entered, permit, returned, blocked, armed, notified = (threading.Event() for _ in range(6))
        ready, launch = threading.Event(), threading.Event()
        main_tid, ids, errors, events = threading.get_native_id(), [], [], []
        class Execution:
            def __init__(self): self.lock = threading.Lock()
            def locked(self): return self.lock.locked()
            def acquire(self, *args, **kwargs):
                if threading.get_native_id() != main_tid and self.lock.locked():
                    blocked.set()
                return self.lock.acquire(*args, **kwargs)
            def release(self): return self.lock.release()
            def __enter__(self): self.acquire(); return self
            def __exit__(self, *args): self.release()
        service._execution = Execution()
        locks = {}
        region, offset = runtime.memory._span(scheduler.manager, 0x70)
        backing = (ctypes.c_ubyte * 0x70).from_buffer(region.data)
        wait_pointer = ctypes.addressof(backing) + 0x30
        def acquire(pointer):
            lock = locks.setdefault(pointer, threading.Lock())
            if pointer == wait_pointer and threading.get_native_id() == main_tid:
                self.assertFalse(service._execution.locked())
                events.append('Host_acquire_without_execution')
                permit.set()
            if not lock.acquire(timeout=5):
                raise RuntimeError('MODEL native SRW lock inversion')
        def release(pointer): locks[pointer].release()
        def wake(pointer):
            if armed.is_set():
                events.append('wake_after_wait_registered')
                notified.set()
            else:
                events.append('wake_before_wait_registered')
                if boundary == 'returned_lock': permit.set()
        def sleep(condition, mutex, timeout, flags):
            self.assertEqual(timeout, 3600000)
            entered.set()
            if not permit.wait(5):
                raise RuntimeError('MODEL wait gap was never released')
            if boundary == 'before_sleep':
                armed.set()
                locks[mutex].release()
                if not notified.wait(5):
                    raise RuntimeError('MODEL lost wake')
                if not locks[mutex].acquire(timeout=5):
                    raise RuntimeError('MODEL wait SRW was never returned')
            returned.set()
            return 1
        service._kernel.AcquireSRWLockExclusive = acquire
        service._kernel.ReleaseSRWLockExclusive = release
        service._kernel.WakeConditionVariable = wake
        service._kernel.SleepConditionVariableSRW = sleep
        runtime.memory.store(scheduler.manager + 8, 1, 1, source='MODEL running M')
        def run():
            ids.append(threading.get_native_id()); ready.set(); launch.wait(5)
            service._execution.acquire(); service._execution_tid = threading.get_native_id()
            try:
                with service._registrar.operation(token=service._close_token):
                    owner, row, domain = self.wait_fixture(runtime, service, scheduler)
                    with service.heartbeat_lock(runtime, scheduler.manager + 0x30) as wait_lock:
                        service.heartbeat_wait(runtime, scheduler.manager, 3600000, lock=wait_lock)
                        self.assertTrue(locks[wait_pointer].locked())
                        self.assertEqual(wait_lock.state, 'held')
                    events.append('worker_exited')
            except BaseException as error:
                errors.append(error)
            finally:
                service._execution_tid = None; service._execution.release()
        host = threading.Thread(target=run, name='heartbeat-deterministic-' + boundary)
        host.start()
        try:
            self.assertTrue(ready.wait(5))
            service._registrar.authorize_thread(ids[0], service._close_token)
            launch.set(); self.assertTrue(entered.wait(5))
            with service._execution:
                service._active_owner, service._execution_tid = True, main_tid
                try:
                    with service._registrar.operation(token=service._close_token):
                        stop_for_close(service)
                        self.assertEqual(runtime.memory.load(scheduler.manager + 8, 1), 0)
                        if boundary == 'returned_lock':
                            self.assertTrue(returned.wait(5))
                            self.assertTrue(blocked.wait(5))
                        service._heartbeat_close_waiter(runtime, scheduler.manager)
                        self.assertTrue(service._execution.locked())
                        self.assertFalse(service._registrar.current_lease().suspended)
                finally:
                    service._active_owner, service._execution_tid = False, None
            host.join(5)
            self.assertFalse(host.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(scheduler.failures, [])
            self.assertEqual(service._heartbeat_locks, {})
            self.assertIn('Host_acquire_without_execution', events)
            self.assertIn('wake_before_wait_registered', events)
            self.assertIn('worker_exited', events)
            if boundary == 'before_sleep': self.assertIn('wake_after_wait_registered', events)
        finally:
            permit.set(); notified.set(); launch.set(); host.join(5)
            self.assertFalse(host.is_alive(), 'Host child leaked from race test')

    def test_close_seals_deterministic_wake_before_sleep_gap(self):
        self.stop_race('before_sleep')

    def test_close_releases_execution_for_returned_waiter_holding_srw(self):
        self.stop_race('returned_lock')

    def test_host_close_wake_and_release_failures_preserve_first_cause_and_pins(self):
        runtime, service, scheduler, calls = model()
        scheduler.closing = True
        first, second = RuntimeError('Host wake failed'), RuntimeError('Host release failed')
        service._kernel.WakeConditionVariable = lambda *args: (_ for _ in ()).throw(first)
        service._kernel.ReleaseSRWLockExclusive = lambda *args: (_ for _ in ()).throw(second)
        with self.entered(service) as lease:
            service._active_owner = True
            with self.assertRaisesRegex(RuntimeError, 'Host wake failed'):
                service._heartbeat_close_waiter(runtime, scheduler.manager)
            self.assertTrue(service._execution.locked())
            self.assertFalse(lease.suspended)
            self.assertTrue(service._active_owner)
            self.assertEqual([entry[0] for entry in scheduler.failures],
                             ['Host_stop_release', 'Host_stop_handoff'])
            self.assertTrue(any('release also failed' in note for note in first.__notes__))
            with self.assertRaises(PrimaryMemoryLimit):
                runtime.memory.unmap(scheduler.manager)


class Admission(unittest.TestCase):
    def test_actual_start_tuple_records_distinct_heartbeat_kind_and_detaches_source_handle(self):
        runtime, service, scheduler, calls = model()
        records = {}
        allocate = runtime._operator_new
        def owned(size):
            pointer = allocate(size)
            records[pointer] = (runtime.memory._span(pointer, size)[0], size)
            return pointer
        runtime._operator_new = owned
        def zero_allocate(size, ignored):
            pointer = owned(size)
            runtime.memory.write(pointer, bytes(size), source='MODEL calloc zero initialization')
            return pointer
        runtime._allocate = zero_allocate
        runtime._custom_allocator_backend = SimpleNamespace(records=records)
        runtime.worker_observations = service
        runtime.worker_imports['CloseHandle'] = 900
        runtime.memory.map(runtime.image_base + 0x490FBD8, bytearray((900).to_bytes(8, 'little')),
                           name='MODEL CloseHandle IAT', initialized=True)
        from qq_nt_replica.primary_worker_tasks import _IMPORTS
        for index, name in enumerate(('GetModuleHandleExW', 'CreateThread')):
            runtime.worker_imports[name] = 910 + index
            runtime.memory.map(runtime.image_base + _IMPORTS[name], bytearray((910 + index).to_bytes(8, 'little')),
                               name='MODEL thread construction IAT', initialized=True)
        service._module_pending, service._gate = {}, threading.Event()
        service._bridge_capability = object()
        service._worker_bridge = SimpleNamespace(
            service_creation=lambda capability: nullcontext(),
            acquire_worker_reference=lambda *args: SimpleNamespace(result=0, module=0),
            launch=lambda *args, **kw: SimpleNamespace(handle=100, thread_id=777, creation_error=0))
        def duplicate(*arguments):
            arguments[3]._obj.value = 200
            return 1
        closed = []
        service._kernel.DuplicateHandle = duplicate
        service._kernel.CloseHandle = lambda value: closed.append(value) or 1
        service._execution.acquire()
        service._execution_tid = threading.get_native_id()
        try:
            with service._registrar.operation(token=service._close_token):
                service.heartbeat_start(runtime, scheduler.manager)
            self.assertEqual(len(service._secondary), 1)
            row = service._secondary[0]
            shared = runtime.memory.load(scheduler.manager + 0x20, 8)
            self.assertEqual((row['_kind'], row['task'], row['_heartbeat_object']),
                             ('heartbeat', shared, scheduler.manager))
            self.assertEqual((row['handle'], row['_launch'].handle, row['source_handle']), (200, 200, 100))
            self.assertTrue(row['source_handle_closed'])
            self.assertIsNot(row['_start_gate'], service._gate)
            self.assertTrue(row['_start_gate'].is_set())
            self.assertFalse(service._gate.is_set())
            self.assertEqual(closed, [100])
            self.assertEqual(runtime.memory.load(shared + 8, 4), 0)
            self.assertEqual(runtime.memory.load(shared + 0x30, 4), 2)
            with service._registrar.operation(token=service._close_token):
                with self.assertRaisesRegex(InputError, 'actual Source start'):
                    service._create_secondary((0, 0, runtime.image_base + 0x3E81800, row['context'], 0))
        finally:
            service._execution.release()
            from qq_nt_replica.primary_windows_threads import _LIVE_SERVICES
            _LIVE_SERVICES.discard(service)

    def test_unissued_owner_and_heartbeat_scope_cannot_use_client_identity(self):
        with self.assertRaises(InputError):
            _HeartbeatWorkerOwner(None, None, None, None, None, 1, object())
        runtime, service, scheduler, calls = model()
        scope = PrimaryDirectScope(runtime, heartbeat_owner=SimpleNamespace(runtime=runtime, valid=lambda: True))
        self.assertFalse(scope._valid_heartbeat())
        with self.assertRaises(Exception):
            scope._heartbeat_audit()
        self.assertIsNone(scope.client_owner)

    def test_secondary_source_chain_requires_shared_vtable_running_flag_and_allocation(self):
        runtime, service, scheduler, calls = model()
        shared = runtime._operator_new(0x40)
        control = runtime._operator_new(24)
        runtime.memory.write(shared, bytes(0x40), source='MODEL shared Source input')
        runtime.memory.store(control + 8, runtime.image_base + 0x36E0, 8, source='MODEL Source callback')
        runtime.memory.store(control + 16, shared, 8, source='MODEL Source shared capture')
        runtime.memory.store(shared, runtime.image_base + 0x414A1B8, 8, source='MODEL Source shared table')
        runtime.memory.store(shared + 0x38, scheduler.manager, 8, source='MODEL Source M capture')
        region, offset = runtime.memory._span(shared, 0x40)
        runtime._custom_allocator_backend = SimpleNamespace(records={shared: (region, 0x40)})
        with self.assertRaises(InputError):
            secondary_creation(service, 0, 0, control, shared)
        runtime.memory.store(scheduler.manager + 8, 1, 1, source='MODEL Source flag-before-create')
        self.assertEqual(secondary_creation(service, 0, 0, control, shared), scheduler.manager)
        runtime.memory.store(control + 8, runtime.image_base + 0xBD4B00, 8, source='MODEL foreign mode2 callback')
        with self.assertRaises(InputError):
            secondary_creation(service, 0, 0, control, shared)


if __name__ == '__main__':
    unittest.main()
