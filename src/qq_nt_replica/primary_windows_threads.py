from contextlib import contextmanager, nullcontext
import ctypes
import os
import sys
import threading
from types import SimpleNamespace

from .errors import InputError
from .primary_vm import PrimarySemanticUnavailable
from .primary_worker import WorkerObservations


_LIVE_SERVICES = set()
_ABSENT = object()
_HOST_FAILURE = 0xE0001025
_EXECUTION_DOMAIN = ('_primary_direct_scope', '_primary_public_direct_owner',
    '_primary_close_direct_owner', '_primary_provider_initialization_owner',
    '_primary_sdk_worker_owner', '_primary_secondary_postfetch_owner',
    '_primary_notification_worker_owner', '_primary_device_request_owner', '_primary_client_configuration_owner',
    '_primary_heartbeat_worker_owner',
    '_execute_thread', '_execute_depth', '_program_calls')


class _WorkerServiceObservations(WorkerObservations):
    def __init__(self, service, fallback):
        self.service, self.fallback = service, fallback

    def take(self, runtime, name, arguments):
        if self.service.handles(runtime, name, arguments):
            return self.service.take(runtime, name, arguments)
        return self.fallback.take(runtime, name, arguments)


class WindowsSDKThreadService(WorkerObservations):
    def __init__(self, *, timeout_ms=10000):
        if os.name != 'nt' or ctypes.sizeof(ctypes.c_void_p) != 8:
            raise PrimarySemanticUnavailable('SDK native threads require Windows x64')
        if type(timeout_ms) is not int or not 0 <= timeout_ms < 0xFFFFFFFF:
            raise InputError('SDK thread join requires a bounded DWORD timeout')
        self._owner = os.getpid(), threading.get_native_id()
        self._timeout_ms = timeout_ms
        self._wait_failure_details = None
        self._runtime = self._registrar = self._observer_factory = None
        self._gate = threading.Event()
        self._execution = threading.Lock()
        self._active_owner = False
        self._draining = False
        self._close_quiescing = False
        self._closed = False
        self._failure = None
        self._threads = []
        self._crt_domains = {}
        self._secondary = []
        self._secondary_direct_serial = 0
        self._device_request_serial = 0
        self._request_pump_row = None
        self._notification_direct_serial = 0
        self._worker_bridge = None
        self._bridge_capability = None
        self._execution_tid = None
        self._module_pending = {}
        self._closing = False
        self._close_token = object()
        self._holder_slot = None
        self._holder_values = {}
        self._holder_active = set()
        self._holder_failure = None
        self._holder_records = []
        self._holder_errors = {}
        self._ticket_sequence = 0
        self._wake_records = []
        self._kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        self._heartbeat_kernel = self._kernel
        self._callback_type = ctypes.WINFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p)
        for name, result, arguments in (
                ('CreateThread', ctypes.c_void_p, (ctypes.c_void_p, ctypes.c_size_t, self._callback_type,
                                                  ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32))),
                ('GetCurrentThreadId', ctypes.c_uint32, ()),
                ('GetThreadId', ctypes.c_uint32, (ctypes.c_void_p,)),
                ('WaitForSingleObject', ctypes.c_uint32, (ctypes.c_void_p, ctypes.c_uint32)),
                ('GetExitCodeThread', ctypes.c_int32, (ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32))),
                ('DuplicateHandle', ctypes.c_int32, (ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                                     ctypes.POINTER(ctypes.c_void_p), ctypes.c_uint32,
                                                     ctypes.c_int32, ctypes.c_uint32)),
                ('CloseHandle', ctypes.c_int32, (ctypes.c_void_p,))):
            function = getattr(self._kernel, name)
            function.restype, function.argtypes = result, arguments
        self._fls_callback_type = ctypes.WINFUNCTYPE(None, ctypes.c_void_p)
        self._holder_callback = self._fls_callback_type(self._holder_cleanup)
        for name, result, arguments in (
                ('FlsAlloc', ctypes.c_uint32, (self._fls_callback_type,)),
                ('FlsGetValue', ctypes.c_void_p, (ctypes.c_uint32,)),
                ('FlsSetValue', ctypes.c_int32, (ctypes.c_uint32, ctypes.c_void_p)),
                ('FlsFree', ctypes.c_int32, (ctypes.c_uint32,))):
            function = getattr(self._kernel, name)
            function.restype, function.argtypes = result, arguments

    def _check_owner(self):
        if self._owner != (os.getpid(), threading.get_native_id()):
            raise InputError('SDK thread service requires its creating process and native thread')

    def bind(self, runtime, registrar, observer_factory):
        self._check_owner()
        if self._runtime is not None or self._closed or not callable(observer_factory):
            raise InputError('SDK thread service requires one live runtime and observer factory binding')
        self._runtime, self._registrar, self._observer_factory = runtime, registrar, observer_factory
        from .primary_module_sync import _bind_service
        _bind_service(self)
        registrar.authorize_thread(self._owner[1], self._close_token)
        runtime.worker_resident_checkpoint = self.resident_checkpoint
        runtime.worker_stop_checkpoint = self.stop_checkpoint
        from .primary_client_configuration_scope import bind_service
        bind_service(self)

    def _sync_quiescent(self):
        from .primary_module_sync import _quiescent
        return _quiescent(self._runtime, sys.exception())

    @contextmanager
    def _execution_scope(self):
        self._execution.acquire()
        try:
            yield
        finally:
            if self._sync_quiescent():
                self._execution.release()

    def observations(self, fallback):
        return _WorkerServiceObservations(self, fallback)

    def bind_worker_bridge(self, bridge):
        self._check_owner()
        if self._worker_bridge is not None or self._secondary or self._closed:
            raise InputError('secondary bridge requires one fresh owner binding')
        self._worker_bridge = bridge
        self._bridge_capability = bridge.authorize_service(self._bridge_creation_authorized)

    def _bridge_creation_authorized(self):
        tid = threading.get_native_id()
        if os.getpid() != self._owner[0] or self._execution_tid != tid or self._closed:
            return False
        try:
            self._registrar.current_lease()
        except InputError:
            return False
        return tid == self._owner[1] and not self._closing or any(row['callback_thread_id'] == tid and row['state'] == 'running' for row in self._threads)

    def handles(self, runtime, name, arguments):
        if name == 'WakeConditionVariable':
            return True
        if runtime is not self._runtime:
            return False
        if name == 'SleepConditionVariableSRW':
            return len(arguments) == 4 and any(
                arguments[0] == port.condition and arguments[1] == port.address
                for port in self.__dict__.get('_caller_mode1_ports', {}).values())
        if name == 'Sleep':
            from .primary_client_configuration import _host
            from .primary_client_configuration_scope import _frame
            return _frame(_host.__code__, runtime) is not None
        if name == 'GetModuleHandleExW':
            return arguments == (4, runtime.image_base + 0x7879A0)
        if name == 'CreateThread':
            return True
        if name == 'CloseHandle':
            return len(arguments) == 1 and any(
                row.get('_kind') in ('notification', 'client_startup', 'heartbeat') and not row['source_handle_closed'] and
                row['source_handle'] == arguments[0] for row in self._threads)
        if name == 'GetThreadId':
            return any(row['handle'] == arguments[0] for row in self._secondary) if len(arguments) == 1 else False
        if name == 'FlsAlloc':
            return arguments == (runtime.image_base + 0x760280,)
        if name in ('FlsGetValue', 'FlsSetValue'):
            return bool(arguments) and self._holder_slot is not None and arguments[0] == self._holder_slot
        if name in ('ExitThread', 'FreeLibraryAndExitThread'):
            return True
        if name == 'GetLastError':
            return arguments == () and threading.get_native_id() in self._holder_errors
        return False

    def _client_srw_api(self,runtime,name,native,port):
        from .primary_client_configuration_startup import _SourceSRW
        source=sys._getframe(1)
        if (source.f_code is not _SourceSRW.call.__code__ or source.f_locals.get('self') is not port or
                type(port) is not _SourceSRW or port.service is not self or self._runtime is not runtime or
                getattr(self,'_client_source_srw',{}).get(port.address) is not port or port.pin is None or port.pin[2] is not native or
                name not in ('AcquireSRWLockExclusive','ReleaseSRWLockExclusive')):
            raise InputError('SOURCE_SRW native ABI requires its original issued port and live pin')
        port.identity()
        function=getattr(self._kernel,name)
        function.restype=None
        function.argtypes=(ctypes.c_void_p,)
        port._entered(name)
        return function(ctypes.c_void_p(ctypes.addressof(native)))

    def _client_sleep(self, runtime, arguments):
        from .primary_client_configuration import _host
        from .primary_client_configuration_scope import require_owner, _frame
        owner = require_owner(runtime)
        if (owner.service is not self or _frame(_host.__code__, runtime) is None or
                len(arguments) != 1 or type(arguments[0]) is not int or not 0 <= arguments[0] <= 0xFFFFFFFF):
            raise InputError('client Sleep requires its exact source import, owner and DWORD duration')
        tid = threading.get_native_id()
        domain = self._crt_domains.get(tid)
        if domain is None:
            raise PrimarySemanticUnavailable('client Sleep requires its retained original CRT/TLS domain')
        lease = self._registrar.current_lease()
        source_state = self._save_domain()
        domain['state'] = source_state
        self._restore_domain(domain['owner_state'])
        owner.row['state'] = 'client_sleeping'
        owner.image.debts.append(('sleep', (owner.row, arguments[0], lease)))
        function = self._kernel.Sleep
        function.restype, function.argtypes = None, (ctypes.c_uint32,)
        try:
            with lease.suspend():
                self._execution_tid = None
                self._execution.release()
                try:
                    result = function(arguments[0])
                    if result is not None:
                        raise InputError('physical client Sleep must return void')
                finally:
                    self._execution.acquire()
                    self._execution_tid = tid
        finally:
            domain['owner_state'] = self._save_domain()
            self._restore_retained_domain(source_state, tid)
            owner.row['state'] = 'running'
        require_owner(runtime)
        self._validate_execution_domain()
        return None, b''

    def _restore_retained_domain(self, state, tid):
        from .primary_client_configuration_scope import retain_domain
        primary = sys.exception()
        try:
            self._restore_domain(state)
        except BaseException as failure:
            if primary is None or not retain_domain(self, tid):
                raise
            primary.add_note('client retained-domain restore failed: ' + type(failure).__name__)

    def _secondary_row(self):
        tid = threading.get_native_id()
        rows = [row for row in self._secondary if row['thread_id'] == tid]
        if len(rows) != 1:
            raise InputError('source secondary operation requires its registered actual native thread')
        return rows[0]

    def _holder_cleanup(self, value):
        tid = threading.get_native_id()
        try:
            if self._holder_values.get(tid) != int(value or 0) or tid in self._holder_active:
                raise InputError('holder FLS callback requires its retained native-thread value')
            self._holder_active.add(tid)
            with self._callback_context(self._runtime, tid, 'holder'):
                vm = SimpleNamespace(cells=SimpleNamespace(value=lambda index: int(value or 0)))
                self._runtime.invoke(vm, 0x760280, (0,))
                self._holder_values.pop(tid)
                self._holder_records.append({'thread_id': tid, 'source_callback': 0x760280, 'completed': True})
        except BaseException as error:
            self._holder_failure = error
        finally:
            self._holder_active.discard(tid)

    def _pending_fls(self, tid):
        crt = getattr(self._runtime, 'crt_startup_observations', None)
        return tid in self._holder_values or tid in self._holder_active or (
            crt is not None and tid in crt.snapshot()['pending_thread_ids'])

    def source_start(self, *arguments):
        client = arguments == (0, 0, self._runtime.image_base + 0x1C22D90, 0, 0, 0) if self._runtime is not None else False
        if not client:
            self._check_owner()
        if self._runtime is None or self._closed or self._closing or self._draining:
            raise InputError('SDK source thread creation requires its live bound owner')
        if arguments == (0, 0, self._runtime.image_base + 0x1C1BB80, 0, 0, 0):
            return self.bootstrap_start(*arguments)
        receipt = None
        if client:
            from .primary_client_configuration_scope import startup_creation
            receipt = startup_creation(self)
        expected = (0, 0, self._runtime.image_base + (0x1C22D90 if client else 0x1C29910), 0 if client else 3000, 0, 0)
        if arguments != expected or any(type(value) is not int for value in arguments):
            raise InputError('SDK source thread requires a supported exact six-argument entry')
        row = {'_kind': 'client_startup' if client else 'notification', 'declared_parameter': arguments[3], 'state': 'creating', 'handle': 0, 'thread_id': 0,
               'callback_thread_id': None, 'source_handle': 0, 'source_handle_closed': False,
               'source_close_result': None, 'create_error': 0, 'host_failure': None,
               'source_completed': False, 'signaled': False, 'joined': False,
               'handle_closed': False, 'exit_code': None, 'crt_fls_cleanup': 'not_observed'}
        if client:
            row['_client_receipt'] = receipt
            receipt['row'] = row
            receipt['image'].rows.append(row)
            receipt['image'].row_receipts.append((row, receipt))
        self._threads.append(row)
        callback = self._callback_type(lambda parameter: self._notification_entry(row, parameter))
        row['_callback'] = callback
        if client:
            receipt['callback'] = callback
        identifier = ctypes.c_uint32()
        _LIVE_SERVICES.add(self)
        ctypes.set_last_error(0)
        source = int(self._kernel.CreateThread(None, 0, callback, ctypes.c_void_p(arguments[3]), 0,
                                              ctypes.byref(identifier)) or 0)
        row['source_handle'], row['thread_id'] = source, identifier.value
        if not source:
            row['state'], row['create_error'] = 'create_failed', ctypes.get_last_error()
            return (*arguments, 0)
        row['handle'] = source
        duplicate = ctypes.c_void_p()
        if not self._kernel.DuplicateHandle(ctypes.c_void_p(-1), source, ctypes.c_void_p(-1),
                                            ctypes.byref(duplicate), 0, False, 2):
            row['state'] = 'duplicate_failed'
            self._failure = PrimarySemanticUnavailable('notification join-handle duplication failed: ' +
                                                       str(ctypes.get_last_error()))
            raise self._failure_for_raise()
        row['handle'] = int(duplicate.value or 0)
        if not row['handle'] or row['handle'] == source:
            self._failure = PrimarySemanticUnavailable('notification requires an independent native join handle')
            raise self._failure_for_raise()
        row['state'] = 'created_pending'
        actual = self._kernel.GetThreadId(source)
        if not actual or actual != identifier.value or actual == self._owner[1]:
            self._failure = PrimarySemanticUnavailable('notification native thread identity validation failed')
        return (*arguments, source)

    def bootstrap_start(self, *arguments):
        self._check_owner()
        if self._runtime is None or self._closed or self._draining or self._threads:
            raise InputError('SDK bootstrap creation is unavailable or already attempted')
        expected = (0, 0, self._runtime.image_base + 0x1C1BB80, 0, 0, 0)
        if arguments != expected or any(type(value) is not int for value in arguments):
            raise InputError('SDK bootstrap requires the exact six source CreateThread arguments')
        row = {'_diagnostic_role': 'bootstrap', 'state': 'creating', 'handle': 0, 'thread_id': 0, 'callback_thread_id': None,
               'create_error': 0, 'host_failure': None, 'source_completed': False,
               'signaled': False, 'joined': False, 'handle_closed': False, 'exit_code': None,
               'crt_fls_cleanup': 'not_observed'}
        self._threads.append(row)
        callback = self._callback_type(lambda parameter: self._entry(row, parameter))
        row['_callback'] = callback
        identifier = ctypes.c_uint32()
        _LIVE_SERVICES.add(self)
        ctypes.set_last_error(0)
        handle = self._kernel.CreateThread(None, 0, callback, None, 0, ctypes.byref(identifier))
        error = ctypes.get_last_error()
        row['handle'], row['thread_id'] = int(handle or 0), identifier.value
        if not handle:
            row['state'], row['create_error'] = 'create_failed', error
            _LIVE_SERVICES.discard(self)
            return (*arguments, 0)
        row['state'] = 'created_pending'
        actual = self._kernel.GetThreadId(handle)
        error = ctypes.get_last_error()
        if not actual or actual != identifier.value or actual == self._owner[1]:
            self._failure = PrimarySemanticUnavailable('native SDK thread identity validation failed: ' + str(error))
        return (*arguments, int(handle))

    def take(self, runtime, name, arguments):
        if runtime is not self._runtime or os.getpid() != self._owner[0]:
            raise InputError('SDK thread observation requires its bound runtime and process')
        if not isinstance(arguments, tuple):
            raise InputError('SDK source observation requires tuple arguments')
        if name == 'SleepConditionVariableSRW' and self.handles(runtime, name, arguments):
            condition, address, milliseconds, flags = arguments
            if flags != 0:
                raise InputError('caller SleepCV requires exclusive flags0')
            port = next(port for port in self._caller_mode1_ports.values()
                        if port.address == address and port.condition == condition)
            return self.caller_mode1_sleep(runtime, port, milliseconds)
        if name == 'Sleep':
            return self._client_sleep(runtime, arguments)
        if name == 'WakeConditionVariable':
            return self._wake_condition(runtime, arguments)
        if name == 'GetModuleHandleExW' and arguments == (4, runtime.image_base + 0x7879A0):
            if self._worker_bridge is None:
                raise PrimarySemanticUnavailable('secondary source module requires its owned worker bridge binding')
            tid = threading.get_native_id()
            if tid in self._module_pending:
                raise InputError('source creator retains an unconsumed module lookup')
            with self._worker_bridge.service_creation(self._bridge_capability):
                reference = self._worker_bridge.acquire_worker_reference(runtime.image_base, arguments[1])
            self._module_pending[tid] = reference
            return reference.result, reference.module if reference.result else None
        if name == 'CreateThread':
            return self._create_secondary(arguments)
        if name == 'CloseHandle' and self.handles(runtime, name, arguments):
            heartbeat = any(row.get('_kind') == 'heartbeat' and row.get('source_handle') == arguments[0]
                            for row in self._threads)
            client = any(row.get('_kind') == 'client_startup' and row.get('source_handle') == arguments[0] for row in self._threads)
            if heartbeat:
                self._heartbeat_context(runtime)
            elif client:
                from .primary_client_configuration_scope import require_creator
                require_creator(self)
            else:
                self._check_owner()
            row = next(row for row in self._threads if row.get('_kind') in ('notification', 'client_startup', 'heartbeat') and
                       not row['source_handle_closed'] and row['source_handle'] == arguments[0])
            result = int(self._kernel.CloseHandle(arguments[0]))
            row['source_close_result'] = result
            if result or not arguments[0]:
                row['source_handle_closed'] = True
            return result, b''
        if name == 'GetThreadId' and len(arguments) == 1:
            for row in self._secondary:
                if row['handle'] == arguments[0]:
                    with self._worker_bridge.service_creation(self._bridge_capability):
                        return row['_launch'].get_thread_id(), None
            raise InputError('source thread ID requires its retained secondary handle')
        if name == 'FlsAlloc' and arguments == (runtime.image_base + 0x760280,):
            if self._holder_slot is not None:
                raise InputError('source holder FLS slot was already allocated')
            result = self._kernel.FlsAlloc(self._holder_callback)
            if result != 0xFFFFFFFF:
                self._holder_slot = result
            else:
                self._holder_errors[threading.get_native_id()] = ctypes.get_last_error()
            return result, b''
        if name in ('FlsGetValue', 'FlsSetValue') and arguments and arguments[0] == self._holder_slot and self._holder_slot is not None:
            self._secondary_row()
            tid = threading.get_native_id()
            if name == 'FlsGetValue' and len(arguments) == 1:
                actual = int(self._kernel.FlsGetValue(self._holder_slot) or 0)
                if actual != self._holder_values.get(tid, 0):
                    raise PrimarySemanticUnavailable('native holder FLS value differs from its source provenance')
                return actual, b''
            if name == 'FlsSetValue' and len(arguments) == 2 and type(arguments[1]) is int and 0 <= arguments[1] < 1 << 64:
                result = self._kernel.FlsSetValue(self._holder_slot, arguments[1])
                if result:
                    if arguments[1]:
                        self._holder_values[tid] = arguments[1]
                    else:
                        self._holder_values.pop(tid, None)
                else:
                    self._holder_errors[tid] = ctypes.get_last_error()
                return result & 0xFFFFFFFF, b''
            raise InputError('holder FLS arguments differ from their finite source ABI')
        if name == 'GetLastError' and arguments == () and threading.get_native_id() in self._holder_errors:
            owner = runtime.__dict__.get('_primary_secondary_postfetch_owner')
            effects = () if owner is not None and owner.row.get('_caller_mode1_port') is not None else b''
            return self._holder_errors.pop(threading.get_native_id()), effects
        if name in ('ExitThread', 'FreeLibraryAndExitThread'):
            row = self._secondary_row()
            from .primary_windows_worker_bridge import NativeWorkerExit
            if name == 'ExitThread' and len(arguments) == 1:
                module, code = 0, arguments[0]
            elif name == 'FreeLibraryAndExitThread' and len(arguments) == 2:
                module, code = arguments
                reference = row['_reference']
                if reference is None or reference.state != 'acquired' or module != reference.module:
                    raise InputError('source native epilogue requires its personally acquired worker module')
            else:
                raise InputError('source thread exit arguments differ from their ABI')
            if type(code) is not int or not 0 <= code <= 0xFFFFFFFF or row.get('_exit_request') is not None:
                raise InputError('source thread exit requires one exact DWORD request')
            row['_exit_request'] = NativeWorkerExit(name, code, module)
            return None, b''
        raise PrimarySemanticUnavailable('SDK thread source observation is unavailable: ' + name)

    def _save_domain(self):
        state = {name: getattr(self._runtime, name, _ABSENT) for name in (
            'worker_observations', 'tls_epoch_address', 'tls_base_address',
            'crt_thread_address', '_crt_dispatch_active', '_filetimes', *_EXECUTION_DOMAIN)}
        # MaterialStateScope installs an owner-specific closure. Preserve an
        # absent instance hook rather than saving the inherited bound method.
        state['_run_primary_material_state'] = self._runtime.__dict__.get('_run_primary_material_state', _ABSENT)
        return state

    def _enter_worker_domain(self):
        runtime = self._runtime
        for name in _EXECUTION_DOMAIN:
            runtime.__dict__.pop(name, None)
        runtime.__dict__.pop('_run_primary_material_state', None)
        runtime._execute_thread, runtime._execute_depth, runtime._program_calls = None, 0, []

    def _validate_execution_domain(self):
        runtime = self._runtime
        depth, calls = runtime._execute_depth, runtime._program_calls
        if (type(depth) is not int or depth < 0 or type(calls) is not list or len(calls) != depth or
                runtime._execute_thread != (threading.get_ident() if depth else None) or
                runtime._active_main is not None):
            raise InputError('resident execution stack differs from its current native domain')
        scope = runtime.__dict__.get('_primary_direct_scope')
        owners = tuple(runtime.__dict__.get(name) for name in _EXECUTION_DOMAIN[1:10])
        if scope is None:
            if any(owner is not None for owner in owners):
                raise InputError('resident lifecycle owner has no paired direct scope')
            return
        from .primary_direct_scopes import PrimaryDirectScope
        if type(scope) is not PrimaryDirectScope or scope.runtime is not runtime:
            raise InputError('resident execution requires its exact direct scope')
        paired = (scope.public_owner, scope.close_owner, scope.initialization_owner,
                  scope.worker_owner, scope.secondary_owner, scope.notification_owner, scope.device_owner, scope.client_owner,
                  scope.heartbeat_owner)
        if any(owner is not expected for owner, expected in zip(owners, paired)) or sum(owner is not None for owner in owners) != 1:
            raise InputError('resident direct scope and lifecycle owner differ')
        scope._require_live()

    def _heartbeat_context(self, runtime):
        from .primary_feature4_worker import HeartbeatScheduler
        scheduler = getattr(runtime, '_feature4_scheduler', None)
        if (type(scheduler) is not HeartbeatScheduler or scheduler.service is not self or self._runtime is not runtime or
                self._kernel is not self._heartbeat_kernel):
            raise InputError('heartbeat requires its original bound scheduler')
        scheduler.validate()
        tid = threading.get_native_id()
        lease = self._registrar.current_lease()
        if (self._closed or self._execution_tid != tid or not self._execution.locked() or
                lease.registrar is not self._registrar or lease.thread_id != tid or not lease.active or lease.suspended):
            raise InputError('heartbeat requires its current serialized native execution lease')
        return scheduler, lease

    def _heartbeat_import(self, runtime, name):
        slots = {'AcquireSRWLockExclusive': 0x490FBC0, 'ReleaseSRWLockExclusive': 0x4910298,
                 'SleepConditionVariableSRW': 0x4910370, 'WakeConditionVariable': 0x4910458,
                 'WakeAllConditionVariable': 0x4910450}
        target = runtime.worker_imports.get(name)
        if type(target) is not int or runtime.memory.load(runtime.image_base + slots[name], 8) != target:
            raise InputError('heartbeat current native import differs: ' + name)
        function = getattr(self._kernel, name)
        function.restype = ctypes.c_int32 if name == 'SleepConditionVariableSRW' else None
        function.argtypes = ((ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32)
                             if name == 'SleepConditionVariableSRW' else (ctypes.c_void_p,))
        return function

    def _heartbeat_api(self, runtime, name, *arguments):
        return self._heartbeat_import(runtime, name)(*arguments)

    @contextmanager
    def heartbeat_lock(self, runtime, address):
        scheduler, lease = self._heartbeat_context(runtime)
        allowed = {runtime.image_base + 0x677CEE0}
        for obj in (scheduler.manager, scheduler.worker):
            allowed.update(obj + offset for offset in (0x10, 0x30, 0x50))
        allowed.update((scheduler.worker + 0x78, scheduler.worker + 0xA0))
        configuration = runtime.memory.load(runtime.image_base + 0x677CED8, 8)
        if configuration:
            allowed.add(configuration + 0xA0)
        states = getattr(self, '_heartbeat_shared_states', {})
        allowed.update(state + 0x20 for state in states)
        if address not in allowed:
            raise InputError('heartbeat SRW is outside its Source M/W/shared/configuration locks')
        runtime.memory.read(address, 8)
        ports = self.__dict__.setdefault('_heartbeat_locks', {})
        if address in ports:
            raise PrimarySemanticUnavailable('heartbeat SRW retains a held or failed native operation')
        port = SimpleNamespace(address=address, lease=lease, state='pinning', thread=threading.get_native_id())
        ports[address] = port
        token, view = runtime.memory._pin_native_span(address, 8, port)
        native = (ctypes.c_ubyte * 8).from_buffer(view)
        port.pin, port.native = (token, view), native
        try:
            port.state = 'acquire_unknown'
            result = self._heartbeat_api(runtime, 'AcquireSRWLockExclusive', ctypes.addressof(native))
            if result is not None:
                raise InputError('heartbeat SRW acquire must return void')
            runtime.memory._record_native_write(token, port, source='heartbeat.SRW.acquire')
            port.state = 'held'
            try:
                yield port
            finally:
                if port.state != 'held':
                    primary = sys.exception()
                    if primary is None:
                        raise PrimarySemanticUnavailable('heartbeat SRW ownership is unknown after native wait')
                    primary.add_note('heartbeat SRW pin retained: native wait ownership is unknown')
                else:
                    self._heartbeat_context(runtime)
                    runtime.memory._validate_native_pin(token, port)
                    port.state = 'release_unknown'
                    result = self._heartbeat_api(runtime, 'ReleaseSRWLockExclusive', ctypes.addressof(native))
                    if result is not None:
                        raise InputError('heartbeat SRW release must return void')
                    runtime.memory._record_native_write(token, port, source='heartbeat.SRW.release')
                    port.state = 'released'
        except BaseException as error:
            if port.state != 'released':
                scheduler.failures.append(('SRW', address, port.state, error, port))
            raise
        finally:
            if port.state == 'released':
                del port.native
                del native
                runtime.memory._unpin_native_span(token, port)
                del ports[address]

    def heartbeat_start(self, runtime, obj):
        from .primary_feature_notifications import construct_thread, _detach
        from .primary_worker_response import _frame
        scheduler, lease = self._heartbeat_context(runtime)
        if obj not in (scheduler.manager, scheduler.worker) or self._closing or scheduler.closing:
            raise InputError('heartbeat start requires its live Source M/W object')
        memory, base = runtime.memory, runtime.image_base
        with self.heartbeat_lock(runtime, obj + 0x10):
            if memory.load(obj + 8, 1):
                return
            memory.store(obj + 8, 1, 1, source='1C411C0.heartbeat_started_claim')
            frame, _ = _frame(runtime, 0x48, '1C412A0.heartbeat_shared_constructor_frame')
            state = runtime._operator_new(0x40)
            self.__dict__.setdefault('_heartbeat_shared_states', {})[state] = obj
            memory.store(state + 8, 0, 4, source='1C412A0.heartbeat_shared_reference')
            memory.write(state + 0x10, bytes(0x20), source='1C412A0.heartbeat_shared_exception_sync_zero')
            memory.store(state + 0x30, 0, 4, source='1C412A0.heartbeat_shared_flags')
            memory.store(state, base + 0x414A1B8, 8, source='1C412A0.heartbeat_shared_vtable')
            memory.store(state + 0x38, obj, 8, source='1C412A0.heartbeat_shared_object')
            memory.store(frame + 0x20, state, 8, source='1C412A0.heartbeat_thread_argument')
            memory.store(frame + 0x28, base + 0x36E0, 8, source='1C412A0.heartbeat_virtual_entry')
            try:
                construct_thread(runtime, frame + 0x30, frame + 0x28, frame + 0x20)
                _detach(runtime, frame + 0x30)
                with self.heartbeat_lock(runtime, state + 0x20):
                    flags = memory.load(state + 0x30, 4)
                    if flags & 2:
                        raise PrimarySemanticUnavailable('heartbeat shared future already retrieved')
                    memory.store(state + 8, memory.load(state + 8, 4) + 1, 4, source='D46B71.heartbeat_future_acquire')
                    memory.store(state + 0x30, flags | 2, 4, source='D46B78.heartbeat_future_retrieved')
                previous = memory.load(obj + 0x20, 8)
                memory.store(obj + 0x20, state, 8, source='1C411C0.heartbeat_shared_owner_publish')
                self._heartbeat_release(runtime, state)
                if previous:
                    self._heartbeat_release(runtime, previous)
                rows = [row for row in self._secondary if row.get('_kind') == 'heartbeat' and row['task'] == state]
                if len(rows) != 1 or not rows[0].get('handle') or not rows[0].get('thread_id'):
                    raise InputError('heartbeat publication lost its personally created native thread')
                rows[0]['_start_gate'].set()
            except BaseException as error:
                scheduler.failures.append(('start', obj, state, frame, error))
                raise
            memory.unmap(frame)

    def _heartbeat_release(self, runtime, state):
        memory = runtime.memory
        count = memory.load(state + 8, 4)
        memory.store(state + 8, (count - 1) & 0xffffffff, 4, source='D46BD0.heartbeat_shared_release')
        if not count:
            # Source deleting destructor waits for readiness. At thread completion
            # or post-join close it is already ready; an earlier drop retains debt.
            if not memory.load(state + 0x30, 1) & 4 or memory.load(state + 0x18, 8):
                raise PrimarySemanticUnavailable('heartbeat shared state retains completion/exception ownership')
            memory.store(state, runtime.image_base + 0x3FF03A8, 8, source='D46CD2.heartbeat_base_shared_vtable')
            runtime._free_allocation(state)
            del self._heartbeat_shared_states[state]

    def heartbeat_complete(self, runtime, state):
        scheduler, lease = self._heartbeat_context(runtime)
        owner = runtime.__dict__.get('_primary_heartbeat_worker_owner')
        if (owner is None or not owner.valid() or owner.row['task'] != state or
                state not in getattr(self, '_heartbeat_shared_states', {})):
            raise InputError('heartbeat completion requires its actual constructed shared state')
        with self.heartbeat_lock(runtime, state + 0x20):
            flags = runtime.memory.load(state + 0x30, 1)
            if flags & 1 or runtime.memory.load(state + 0x10, 8):
                raise PrimarySemanticUnavailable('heartbeat shared state is already satisfied or exceptional')
            runtime.memory.store(state + 0x30, flags | 5, 1, source='D46894.heartbeat_completed')
            self._heartbeat_wake_at(runtime, state + 0x28, 'WakeAllConditionVariable')

    def _heartbeat_wake_at(self, runtime, address, name):
        scheduler, lease = self._heartbeat_context(runtime)
        runtime.memory.read(address, 8)
        port = SimpleNamespace(address=address)
        token, view = runtime.memory._pin_native_span(address, 8, port)
        native = (ctypes.c_ubyte * 8).from_buffer(view)
        try:
            result = self._heartbeat_api(runtime, name, ctypes.addressof(native))
            if result is not None:
                raise InputError('heartbeat condition wake must return void')
            runtime.memory._record_native_write(token, port, source='heartbeat.' + name)
        except BaseException as error:
            scheduler.failures.append((name, address, error, port, token, view, native))
            raise
        else:
            del native
            runtime.memory._unpin_native_span(token, port)

    def heartbeat_wake(self, runtime, obj):
        scheduler, lease = self._heartbeat_context(runtime)
        if obj not in (scheduler.manager, scheduler.worker):
            raise InputError('heartbeat wake requires its Source M/W object')
        self._heartbeat_wake_at(runtime, obj + 0x28, 'WakeConditionVariable')

    def heartbeat_wait(self, runtime, obj, timeout_ms, *, lock=None):
        scheduler, lease = self._heartbeat_context(runtime)
        owner = runtime.__dict__.get('_primary_heartbeat_worker_owner')
        if (owner is None or not owner.valid() or owner.row.get('_heartbeat_object') != obj or
                type(timeout_ms) is not int or not 0 <= timeout_ms <= 0xffffffff):
            raise InputError('heartbeat wait requires its actual M/W execution owner and DWORD timeout')
        tid, row = threading.get_native_id(), owner.row
        domain = self._crt_domains.get(tid)
        if domain is None:
            raise PrimarySemanticUnavailable('heartbeat wait requires its retained actual CRT domain')
        if lock is None:
            with self.heartbeat_lock(runtime, obj + 0x30) as held:
                return self.heartbeat_wait(runtime, obj, timeout_ms, lock=held)
        if (getattr(self, '_heartbeat_locks', {}).get(obj + 0x30) is not lock or
                lock.state != 'held' or lock.lease is not lease or lock.thread != tid):
            raise InputError('heartbeat wait requires its original held Source loop SRW')
        # The caller retains this SRW around the post-wait virtual step, as in
        # 1C41460. Only the OS wait atomically releases/reacquires the native SRW.
        runtime.memory.read(obj + 0x28, 8)
        port = SimpleNamespace(address=obj + 0x28)
        token, view = runtime.memory._pin_native_span(obj + 0x28, 8, port)
        native = (ctypes.c_ubyte * 8).from_buffer(view)
        sleep = self._heartbeat_import(runtime, 'SleepConditionVariableSRW')
        state = self._save_domain()
        domain['state'] = state
        self._restore_domain(domain['owner_state'])
        row['state'] = 'heartbeat_waiting'
        try:
            with lease.suspend():
                self._execution_tid = None
                self._execution.release()
                try:
                    lock.state = 'wait_unknown'
                    result = sleep(ctypes.addressof(native), ctypes.addressof(lock.native), timeout_ms, 0)
                    lock.state = 'held'
                    error = ctypes.get_last_error() if not result else 0
                    if type(result) is not int or error not in (0, 1460):
                        raise PrimarySemanticUnavailable('heartbeat condition wait failed: ' + str(error))
                finally:
                    self._execution.acquire()
                    self._execution_tid = tid
        except BaseException as failure:
            scheduler.failures.append(('wait', obj, failure, port, token, view, native))
            raise
        else:
            try:
                runtime.memory._record_native_write(token, port, source='heartbeat.condition_wait')
                runtime.memory._record_native_write(lock.pin[0], lock, source='heartbeat.SRW.wait_reacquired')
            except BaseException as failure:
                scheduler.failures.append(('wait_record', obj, failure, port, token, view, native))
                raise
            else:
                del native
                runtime.memory._unpin_native_span(token, port)
        finally:
            domain['owner_state'] = self._save_domain()
            self._restore_retained_domain(state, tid)
            owner.generation = runtime._main_generation
            row['state'] = 'running'
        self._validate_execution_domain()

    def _caller_mode1_identity(self, task, control):
        """Validate the original caller consumer and reverse manager link."""
        from .primary_caller_online import _VTABLE
        memory, base = self._runtime.memory, self._runtime.image_base
        if (memory.load(control + 8, 8) != base + 0xBD4B00 or
                memory.load(control + 16, 8) != task):
            raise PrimarySemanticUnavailable('caller mode1 requires its original task/control/consumer chain')
        return self._caller_mode1_consumer_identity(task)

    def _caller_mode1_consumer_identity(self, task):
        from .primary_caller_online import _VTABLE
        memory, base = self._runtime.memory, self._runtime.image_base
        consumer = memory.load(task + 0xB8, 8)
        if (memory.load(task + 0xD8, 4) != 1 or not consumer or
                memory.load(consumer, 8) != base + _VTABLE or
                memory.load(consumer + 8, 8) != base + 0x1D019D0):
            raise PrimarySemanticUnavailable('caller mode1 requires its original task/control/consumer chain')
        manager = memory.load(consumer + 16, 8)
        if not manager or memory.load(manager + 0xC0, 8) != task:
            raise InputError('caller mode1 consumer lost its reverse manager task link')
        return manager, consumer

    def _caller_mode1_port(self, task, control):
        identity = self._caller_mode1_identity(task, control)
        ports = self.__dict__.setdefault('_caller_mode1_ports', {})
        if task in ports:
            port = ports[task]
            if port.control != control or port.identity != identity:
                raise InputError('caller mode1 pinned identity changed')
            if port.state in ('pinning', 'pin_failed', 'release_unknown'):
                raise PrimarySemanticUnavailable('caller mode1 pin retains unresolved native debt')
            return port
        port = SimpleNamespace(task=task, control=control, identity=identity,
            address=task + 0x78, condition=task + 0x80, pins=[],
            held=None, state='pinning', failures=[])
        # Publish before pinning: partial pin failure remains an explicit debt.
        ports[task] = port
        try:
            for address in (port.address, port.condition):
                token, view = self._runtime.memory._pin_native_span(address, 8, port)
                port.pins.append([token, view, None])
                port.pins[-1][2] = (ctypes.c_ubyte * 8).from_buffer(view)
            port.state = 'idle'
        except BaseException as failure:
            port.state = 'pin_failed'
            port.failures.append(failure)
            raise
        return port

    def _caller_mode1_context(self, runtime, port):
        tid = threading.get_native_id()
        lease = self._registrar.current_lease()
        if (runtime is not self._runtime or self._closed or
                self.__dict__.get('_caller_mode1_ports', {}).get(port.task) is not port or
                self._execution_tid != tid or not self._execution.locked() or
                lease.registrar is not self._registrar or lease.thread_id != tid or
                not lease.active or lease.suspended or
                (lease.closing and not (self._closing and self._active_owner))):
            raise InputError('caller SRW requires its current serialized source execution lease')
        terminal = (self.__dict__.get('_private_online_stop')
                    if self._closing and self._active_owner and tid == self._owner[1] else None)
        if terminal is not None:
            self._private_online_stop_context(runtime, port, terminal, lease)
        elif self._caller_mode1_identity(port.task, port.control) != port.identity:
            raise InputError('caller pinned consumer identity changed')
        domain = self._crt_domains.get(tid)
        if domain is None:
            raise PrimarySemanticUnavailable('caller SRW requires its retained native CRT domain')
        from .primary_sign_lifecycle import _NotificationWorkerOwner
        notification = runtime.__dict__.get('_primary_notification_worker_owner')
        secondary = runtime.__dict__.get('_primary_secondary_postfetch_owner')
        public = runtime.__dict__.get('_primary_public_direct_owner')
        close = runtime.__dict__.get('_primary_close_direct_owner')
        if notification is not None:
            if (type(notification) is not _NotificationWorkerOwner or notification.service is not self or
                    notification.runtime is not runtime or notification.lease is not lease or
                    notification.domain.gen.gi_frame is None or
                    notification.domain.gen.gi_frame.f_locals.get('self') is not self or
                    notification.source.f_locals.get('domain') is not notification.domain or
                    domain.get('tls') != runtime.tls_base_address or
                    runtime.tls_epoch_address != domain.get('tls', 0) + 0xA8 or
                    domain.get('services_closed') is not False or lease.token is not None or
                    self._closing or not notification.valid()):
                raise InputError('caller SRW requires its original notification producer')
        elif secondary is not None:
            if secondary.service is not self or secondary.lease is not lease or lease.token is not self._close_token or not secondary.valid():
                raise InputError('caller SRW requires its original secondary owner')
        elif terminal is not None:
            pass  # The finish-bound validator checks both nested closing leases.
        elif close is not None:
            if (not self._closing or not self._active_owner or tid != self._owner[1] or
                    not close.valid()):
                raise InputError('caller SRW requires its original close owner')
        elif self._closing and self._active_owner and tid == self._owner[1]:
            from .primary_creator_domain import _close_lease_active, _for_service
            source = sys._getframe(1)
            while source is not None and source.f_code is not WindowsSDKThreadService.stop_checkpoint.__code__:
                source = source.f_back
            record = _for_service(self)
            if (source is None or source.f_locals.get('self') is not self or
                    source.f_locals.get('runtime') is not runtime or
                    source.f_locals.get('task') != port.task or source.f_locals.get('port') is not port or
                    not source.f_locals.get('caller') or record is None or
                    getattr(record, 'close_lease', None) is not lease or
                    not lease.closing or lease.token is not None or not _close_lease_active(self)):
                raise InputError('caller stop SRW requires its original source stop and creator close lease')
        elif public is not None:
            if tid != self._owner[1] or lease.token is not None or not public.valid():
                raise InputError('caller SRW requires its original public owner')
        else:
            raise InputError('caller SRW requires an exact source execution owner')
        return tid, lease, domain

    def _private_online_stop_context(self, runtime, port, record, lease):
        """Use only the live finish/destroy/stop interval's prevalidated chain.

        The tuple thread may already have freed control/start. Neither is an
        object whose lifetime the closing SRW operation can extend.
        """
        finish = sys._getframe(1)
        stop = None
        while finish is not None and finish is not record.frame:
            if finish.f_code is WindowsSDKThreadService.stop_checkpoint.__code__:
                stop = finish
            finish = finish.f_back
        row, launch = record.row, record.launch
        from .primary_task_exit import destroy_task
        destroy = None if stop is None else stop.f_back
        if (not record.active or finish is None or stop is None or
                destroy is None or destroy.f_code is not destroy_task.__code__ or
                destroy.f_locals.get('runtime') is not runtime or destroy.f_locals.get('pointer') != port.task or
                stop.f_locals.get('self') is not self or stop.f_locals.get('runtime') is not runtime or
                stop.f_locals.get('task') != port.task or stop.f_locals.get('port') is not port or
                record.runtime is not runtime or runtime.memory is not record.memory or runtime.image_base != record.base or
                self._registrar is not record.registrar or self._registrar._runtime is not runtime or
                lease is not record.lease or not lease.closing or lease.token is not None or
                self._registrar._leases.get(threading.get_native_id(), ())[-1:] != [lease] or
                self._owner != record.owner or self._owner != (os.getpid(), threading.get_native_id()) or
                not self._closing or not self._active_owner or
                row is not record.frame.f_locals.get('row') or
                not any(item is row for item in self._threads) or not any(item is row for item in self._secondary) or
                row.get('_source_chain') != record.chain or row.get('context') != record.chain[0] or
                row.get('task') != port.task or row.get('_caller_mode1_port') is not port or
                row.get('_launch') is not launch or port is not record.port or
                port.control != record.chain[2] or port.identity != record.identity or
                self._caller_mode1_consumer_identity(port.task) != record.identity or
                runtime.memory.load(runtime.image_base + 0x677DC88, 8) != record.identity[0] or
                self._worker_bridge is not record.bridge or launch.bridge is not record.bridge or
                launch.token is not record.launch_token or record.bridge._launches.get(record.launch_token) is not launch or
                record.bridge._service_capability is not record.capability or self._bridge_capability is not record.capability or
                launch.context != record.chain[0] or launch.thread_id != record.thread_id or
                row.get('thread_id') != record.thread_id or launch.handle != record.handle or
                row.get('handle') != record.handle or launch.retired or
                getattr(runtime, 'task_exit_states', {}).get(port.task) != 'incomplete' or
                runtime.locks.get(port.task + 0xE0, 0) or
                getattr(runtime, '_logger_locks', {}).get(port.task + 0xE0, False) or
                any(runtime.memory.load(port.task + off, 1) for off in (0x20, 0x55, 0x8D))):
            raise InputError('private online stop lost its original close interval')
        for address, size, region, offset, backing in record.regions:
            actual, observed = runtime.memory._span(address, size)
            if actual is not region or observed != offset or actual.data is not backing:
                raise InputError('private online stop allocation region replaced')
        if (runtime.allocations.get(record.identity[0]) != 208 or runtime.allocations.get(port.task) != 256 or
                len(port.pins) != 2 or any(len(actual) != 3 or any(a is not b for a, b in zip(actual, original))
                    for actual, original in zip(port.pins, record.pins))):
            raise InputError('private online stop lost its allocations or native pins')
        for pin in port.pins:
            runtime.memory._validate_native_pin(pin[0], port)
        close = runtime.__dict__.get('_primary_close_direct_owner')
        if close is not record.close or close is not None and not close.valid():
            raise InputError('private online stop close owner changed')
        from .primary_creator_domain import _for_service, _close_lease_active, _validate_domain
        creator = _for_service(self)
        if creator is not record.creator:
            raise InputError('private online stop creator changed')
        if creator is not None:
            outer = record.creator_lease
            if (outer is None or getattr(creator, 'close_lease', None) is not outer or
                    not outer.closing or outer.token is not None or outer.thread_id != threading.get_native_id() or
                    not _close_lease_active(self)):
                raise InputError('private online stop creator close lease changed')
            _validate_domain(self, self._crt_domains[threading.get_native_id()])
        elif close is None:
            raise InputError('private online stop requires its original close owner')

    def caller_mode1_srw_acquire(self, runtime, port):
        tid, lease, domain = self._caller_mode1_context(runtime, port)
        if port.state not in ('idle', 'held') or port.held == tid:
            raise InputError('caller SRW pin is failed or recursively acquired')
        owner = runtime.__dict__.get('_primary_secondary_postfetch_owner')
        row = owner.row if owner is not None else None
        notification = runtime.__dict__.get('_primary_notification_worker_owner')
        if owner is not None and not owner.valid():
            raise InputError('caller acquire lost its actual secondary owner')
        domain['main_generation'] = runtime._main_generation
        function = self._heartbeat_import(runtime, 'AcquireSRWLockExclusive')
        release = self._heartbeat_import(runtime, 'ReleaseSRWLockExclusive')
        saved, active = self._save_domain(), self._active_owner
        domain['state'] = saved
        self._restore_domain(domain['owner_state'])
        acquired = False
        duty = SimpleNamespace(runtime=runtime, memory=runtime.memory, port=port,
            pins=tuple(tuple(pin) for pin in port.pins), tid=tid, state='pending',
            release=release)
        primary = None
        native_error = None
        try:
            try:
                with lease.suspend():
                    try:
                        self._active_owner, self._execution_tid = False, None
                        self._execution.release()
                        try:
                            function(ctypes.addressof(duty.pins[0][2]))
                            acquired = True
                            duty.state = 'held'
                            port._srw_obligation = duty
                            port.held, port.state = tid, 'held'
                        except BaseException as failure:
                            native_error = failure
                            duty.state = port.state = 'acquire_unknown'
                            port.failures.append(failure)
                            raise
                        finally:
                            try:
                                self._execution.acquire()
                                self._active_owner, self._execution_tid = active, tid
                            except BaseException as restoration:
                                if native_error is None:
                                    raise
                                port.failures.append(restoration)
                                native_error.add_note('caller acquire execution restore failed: ' + type(restoration).__name__)
                    except BaseException as failure:
                        # Capture the body error before lease.suspend's finally
                        # can fail while restoring its original lease stack.
                        primary = failure
                        raise
            except BaseException as failure:
                if primary is None:
                    primary = failure
                elif failure is not primary:
                    port.failures.append(failure)
                    primary.add_note('caller acquire lease restore failed: ' + type(failure).__name__)
                    raise primary
                raise
            finally:
                try:
                    domain['owner_state'] = self._save_domain()
                    self._restore_retained_domain(saved, tid)
                except BaseException as restoration:
                    if primary is None:
                        raise
                    port.failures.append(restoration)
                    primary.add_note('caller acquire restoration failed: ' + type(restoration).__name__)
            if acquired and getattr(self, '_failure', None) is not None and owner is not None:
                from .primary_sign_lifecycle import _resume_failure_cleanup
                _resume_failure_cleanup(self, row, domain, 'acquire', port)
            if notification is not None:
                notification._resume_caller_acquire(self, port, domain)
            if owner is not None:
                owner._resume(self, row, domain, None)
            self._caller_mode1_context(runtime, port)
            runtime.memory._record_native_write(duty.pins[0][0], port, source='caller.SRW.acquire')
        except BaseException as failure:
            port.failures.append(failure)
            if acquired and duty.state == 'held':
                try:
                    self._caller_mode1_release_native(runtime, port, duty, source='caller.SRW.acquire_cleanup')
                except BaseException as secondary:
                    duty.failure = secondary
                    failure.add_note('caller acquire SRW cleanup failed: ' + type(secondary).__name__)
            raise

    def _caller_mode1_release_native(self, runtime, port, duty=None, *, source):
        """Discharge one native return's obligation, independent of business context.

        Mark returned release before write recording: recording cannot create a
        second native release, and an unknown release must never be retried.
        """
        if duty is None:
            duty = getattr(port, '_srw_obligation', None)
            if duty is None or duty.state == 'released':
                duty = SimpleNamespace(runtime=runtime, memory=runtime.memory, port=port,
                    pins=tuple(tuple(pin) for pin in port.pins), tid=threading.get_native_id(), state='held',
                    release=self._heartbeat_import(runtime, 'ReleaseSRWLockExclusive'))
                port._srw_obligation = duty
        if (duty.runtime is not runtime or duty.port is not port or duty.state != 'held' or
                duty.tid != threading.get_native_id()):
            raise InputError('caller SRW native release lost its one returned acquire')
        try:
            duty.release(ctypes.addressof(duty.pins[0][2]))
        except BaseException as failure:
            duty.state = port.state = 'release_unknown'
            port.failures.append(failure)
            raise
        duty.state = 'released'
        port.held, port.state = None, 'idle'
        if source is not None:
            duty.memory._record_native_write(duty.pins[0][0], port, source=source)
        return duty

    def caller_mode1_srw_release(self, runtime, port):
        owner = runtime.__dict__.get('_primary_secondary_postfetch_owner')
        row = owner.row if owner is not None else None
        record = row.get('_failure_cleanup_release') if row is not None else None
        if record is not None:
            frame = sys._getframe(1)
            while frame is not None and frame is not record[2]:
                frame = frame.f_back
            if (record[0] is not port or record[1] is not owner or frame is None or
                    record[3] != threading.get_native_id() or self._failure is not record[5] or
                    sys.exception() is not record[5] or port.held is not None or port.state != 'idle' or
                    owner.service is not self or self._runtime is not runtime):
                raise InputError('compensating release lost its original cleanup operation')
            row.pop('_failure_cleanup_release')
            return False
        tid, lease, domain = self._caller_mode1_context(runtime, port)
        if port.state != 'held' or port.held != tid:
            raise InputError('caller SRW release requires its actual native holder')
        self._caller_mode1_release_native(runtime, port, source='caller.SRW.release')

    def _caller_mode1_wait_source(self, runtime, port, milliseconds):
        from .primary_worker_entry import take_vector_batch
        from .primary_pending_thread import wait_nanoseconds
        from .primary_notification_thread import wait_absolute, _dword_api, _api
        wanted = (take_vector_batch, wait_nanoseconds, wait_absolute, _dword_api, _api)
        frames = {}
        frame = sys._getframe(1)
        while frame is not None:
            for function in wanted:
                if frame.f_code is function.__code__ and frame.f_locals.get('runtime') is runtime:
                    if function in frames:
                        raise InputError('caller wait contains duplicate source frames')
                    frames[function] = frame
            frame = frame.f_back
        if len(frames) != len(wanted):
            raise InputError('caller SleepCV requires the complete original BD51D0 wait chain')
        take, nano, absolute, api, dispatch = (frames[function] for function in wanted)
        local = take.f_locals
        owner, operation = local.get('owner'), local.get('state')
        memory = runtime.memory
        if (local.get('queue') != port.task + 0x60 or local.get('period') is None or
                operation is None or operation is not getattr(runtime, 'worker_list_operations', {}).get(
                    (0xBD51D0, port.task + 0x60, local.get('destination'))) or
                operation.phase != 'waiting' or not operation.lock_acquired or operation.failure is not None or
                owner != local.get('frame', 0) + 0x48 or
                memory.load(owner, 8) != port.address or memory.load(owner + 8, 1) != 1 or
                nano.f_locals.get('owner') != owner or nano.f_locals.get('condition') != port.condition or
                nano.f_locals.get('duration_pointer') != local.get('frame', 0) + 0x58 or
                absolute.f_locals.get('owner') != owner or absolute.f_locals.get('mutex') != port.address or
                absolute.f_locals.get('condition') != port.condition or
                absolute.f_locals.get('timeout') != milliseconds or
                dispatch.f_locals.get('name') != 'SleepConditionVariableSRW' or
                dispatch.f_locals.get('arguments') != api.f_locals.get('arguments') or
                api.f_locals.get('name') != 'SleepConditionVariableSRW' or
                api.f_locals.get('arguments') != (port.condition, port.address, milliseconds, 0)):
            raise InputError('caller SleepCV source owner, operation or wait arguments changed')
        return tuple(frames[function] for function in wanted)

    def caller_mode1_sleep(self, runtime, port, milliseconds):
        tid, lease, domain = self._caller_mode1_context(runtime, port)
        owner = runtime.__dict__.get('_primary_secondary_postfetch_owner')
        if (owner is None or not owner.valid() or owner.row.get('task') != port.task or
                port.held != tid or port.state != 'held' or
                type(milliseconds) is not int or not 0 <= milliseconds <= 0xffffffff):
            raise InputError('caller SleepCV requires its actual worker owner and held SRW')
        row = owner.row
        wait_source = self._caller_mode1_wait_source(runtime, port, milliseconds)
        row['_caller_wait_source'] = wait_source
        function = self._heartbeat_import(runtime, 'SleepConditionVariableSRW')
        saved, active = self._save_domain(), self._active_owner
        domain['state'] = saved
        domain['main_generation'] = runtime._main_generation
        self._restore_domain(domain['owner_state'])
        row['state'] = 'caller_mode1_waiting'
        row['_checkpoint'].set()
        row.setdefault('_caller_progress', threading.Event()).set()
        returned = False
        try:
            with lease.suspend():
                self._active_owner, self._execution_tid = False, None
                self._execution.release()
                try:
                    result = function(ctypes.addressof(port.pins[1][2]),
                        ctypes.addressof(port.pins[0][2]), milliseconds, 0)
                    error = ctypes.get_last_error() if not result else 0
                    returned = True
                finally:
                    self._execution.acquire()
                    self._active_owner, self._execution_tid = active, tid
        except BaseException as failure:
            port.failures.append(failure)
            if not returned:
                port.state = 'wait_unknown'
            raise
        finally:
            if returned:
                port.held, port.state = tid, 'held'
            domain['owner_state'] = self._save_domain()
            self._restore_retained_domain(saved, tid)
            if returned:
                row['state'] = 'running'
                row['_checkpoint'].clear()
        if returned and getattr(self, '_failure', None) is not None:
            from .primary_sign_lifecycle import _resume_failure_cleanup
            _resume_failure_cleanup(self, row, domain, 'sleep', port)
        owner._resume(self, row, domain, None)
        self._caller_mode1_context(runtime, port)
        if type(result) is not int:
            raise InputError('native caller SleepCV did not return BOOL')
        self._holder_errors[tid] = error
        for pin in port.pins:
            runtime.memory._record_native_write(pin[0], port, source='caller.SleepCV')
        row.pop('_caller_wait_source', None)
        return result, ()

    def _create_secondary(self, arguments):
        runtime = self._runtime
        if self._worker_bridge is None or not self._bridge_creation_authorized():
            raise PrimarySemanticUnavailable('secondary creation requires its owned bridge and source creator execution lease')
        if (len(arguments) != 5 or arguments[:3] != (0, 0, runtime.image_base + 0x3E81800) or arguments[4] != 0 or
                any(type(value) is not int for value in arguments)):
            raise InputError('secondary creation requires the exact five source arguments')
        context = arguments[3]
        memory, base = runtime.memory, runtime.image_base
        start = memory.load(context + 8, 8)
        control = memory.load(start + 8, 8)
        task = memory.load(control + 16, 8)
        client = memory.load(control + 8, 8) == base + 0x1C50F70
        heartbeat = memory.load(control + 8, 8) == base + 0x36E0
        client_receipt = None
        if memory.load(context, 8) != base + 0x7879A0 or memory.load(start, 8) != base + 0xBD55C0:
            raise PrimarySemanticUnavailable('secondary creation requires its actual source CRT/control chain')
        if heartbeat:
            from .primary_feature_notifications import construct_thread
            source = sys._getframe(1)
            building = creating = None
            while source is not None:
                if source.f_code is construct_thread.__code__ and source.f_locals.get('runtime') is runtime:
                    building = source
                if source.f_code is WindowsSDKThreadService.heartbeat_start.__code__ and source.f_locals.get('self') is self:
                    creating = source
                    break
                source = source.f_back
            if (building is None or creating is None or building.f_locals.get('context') != context or
                    building.f_locals.get('start') != start or building.f_locals.get('control') != control or
                    creating.f_locals.get('state') != task or
                    getattr(self, '_heartbeat_shared_states', {}).get(task) != creating.f_locals.get('obj')):
                raise InputError('heartbeat secondary creation requires its actual Source start and CRT tuple frames')
            from .primary_feature4_worker import secondary_creation
            secondary_creation(self, context, start, control, task)
        elif client:
            from .primary_client_configuration_scope import secondary_creation
            client_receipt = secondary_creation(self, context, start, control, task)
        elif memory.load(task + 0xD8, 4) == 1:
            if not memory.load(task + 32, 1) & 1:
                raise PrimarySemanticUnavailable('caller mode1 creation requires its running source task')
            self._caller_mode1_port(task, control)
        elif (memory.load(control + 8, 8) != base + 0xBD4B00 or memory.load(task + 0xD8, 4) != 2 or
                not memory.load(task + 32, 1) & 1):
            raise PrimarySemanticUnavailable('secondary creation requires the source mode2 worker control chain')
        tid = threading.get_native_id()
        if tid not in self._module_pending:
            raise InputError('secondary creation requires its preceding source module lookup')
        reference = self._module_pending.pop(tid)
        if memory.load(context + 24, 8) != (reference.module if reference.result else 0):
            self._module_pending[tid] = reference
            raise InputError('source CRT context module differs from its acquired worker reference')
        row = {'state': 'created_pending', 'handle': 0, 'thread_id': 0, 'callback_thread_id': None,
               'task': task, 'context': context, 'source_completed': False, 'signaled': False,
               'joined': False, 'handle_closed': False, 'exit_code': None, 'host_failure': None,
               'crt_fls_cleanup': 'not_observed', 'holder_fls_cleanup': 'not_observed',
               '_reference': reference if reference.result else None, '_checkpoint': threading.Event(),
               '_resume': threading.Event(), '_kind': 'heartbeat' if heartbeat else 'client_loop' if client else 'secondary',
               '_source_chain': (context, start, control, task),
               '_start_gate': threading.Event() if heartbeat or task == base + 0x6751C58 else self._gate}
        if not heartbeat and not client and memory.load(task + 0xD8, 4) == 1:
            row['_caller_mode1_port'] = self._caller_mode1_ports[task]
        if heartbeat:
            row['_heartbeat_object'] = memory.load(task + 0x38, 8)
        if client:
            row['_client_receipt'] = client_receipt
            client_receipt['row'] = row
            client_receipt['image'].rows.append(row)
            client_receipt['image'].row_receipts.append((row, client_receipt))
        self._secondary.append(row)
        self._threads.append(row)
        _LIVE_SERVICES.add(self)
        with self._worker_bridge.service_creation(self._bridge_capability):
            launch = self._worker_bridge.launch(lambda ignored: self._secondary_entry(row), context,
                module_reference=row['_reference'], quiescence_check=lambda: self._secondary_quiescent(row))
        row['_launch'] = launch
        if client:
            client_receipt['launch'] = launch
            client_receipt['bridge'] = self._worker_bridge
        row['handle'], row['thread_id'], row['create_error'] = launch.handle, launch.thread_id, launch.creation_error
        if launch.handle:
            self._registrar.authorize_thread(launch.thread_id, self._close_token)
            if heartbeat:
                row['source_handle'], row['source_handle_closed'] = launch.handle, False
                duplicate = ctypes.c_void_p()
                if not self._kernel.DuplicateHandle(ctypes.c_void_p(-1), launch.handle, ctypes.c_void_p(-1),
                                                    ctypes.byref(duplicate), 0, False, 2):
                    error = PrimarySemanticUnavailable('heartbeat join-handle duplication failed: ' + str(ctypes.get_last_error()))
                    self._remember_failure(error, row)
                    raise error
                if not duplicate.value or duplicate.value == launch.handle:
                    error = PrimarySemanticUnavailable('heartbeat requires its independent native join handle')
                    self._remember_failure(error, row)
                    raise error
                launch.handle = row['handle'] = int(duplicate.value)
        else:
            row['state'] = 'create_failed_source_cleanup_missing'
            self._failure = PrimarySemanticUnavailable('3E8172E source creation-failure cleanup is unavailable; start16 and source ownership retained')
        return row.get('source_handle', launch.handle), launch.thread_id

    def _secondary_entry(self, row):
        from .primary_thread_dispatch import ThreadTerminated
        try:
            row['callback_thread_id'] = threading.get_native_id()
            row.get('_start_gate', self._gate).wait()
            with self._execution_scope():
                with self._registrar.operation(token=self._close_token):
                    self._execution_tid = threading.get_native_id()
                    row['state'] = 'running'
                    try:
                        if row.get('_kind') == 'client_loop':
                            from .primary_client_configuration_scope import entry_preflight
                            entry_preflight(self, row)
                        domain = self._context()
                        with domain:
                            from .primary_sign_lifecycle import secondary_postfetch_call
                            from .primary_sign_lifecycle import heartbeat_worker_call
                            from .primary_client_configuration_scope import worker_call as client_call
                            with (heartbeat_worker_call(self, row, domain) if row['_kind'] == 'heartbeat' else
                                  client_call(self, row, domain) if row['_kind'] == 'client_loop' else
                                  nullcontext() if row['task'] == self._runtime.image_base + 0x6751C58 else
                                  secondary_postfetch_call(self, row, domain)):
                                vm = SimpleNamespace(cells=SimpleNamespace(value=lambda index: row['context']))
                                try:
                                    self._runtime.invoke(vm, 0x3E81800, (0,))
                                except ThreadTerminated as signal:
                                    request = row.get('_exit_request')
                                    expected = (request.module, request.code) if request is not None and request.action == 'FreeLibraryAndExitThread' else (() if request is None else (request.code,))
                                    if request is None or signal.api != request.action or signal.arguments != expected:
                                        raise InputError('source terminal signal differs from its validated native exit request')
                                else:
                                    raise PrimarySemanticUnavailable('source CRT secondary entry returned without its terminal signal')
                        row['source_completed'] = True
                        row['state'] = 'source_terminated'
                    finally:
                        if self._sync_quiescent():
                            self._execution_tid = None
            return row['_exit_request']
        except BaseException as error:
            self._remember_failure(error, row)
            row['host_failure'], row['state'] = type(error).__name__, 'host_failed'
            raise
        finally:
            from .primary_device_request import _revoke_drain
            _revoke_drain(row)
            row['_checkpoint'].set()

    def _wake_condition(self, runtime, arguments):
        tid = threading.get_native_id()
        if (self._closed or runtime is not self._runtime or self._execution_tid != tid or not self._execution.locked() or self._failure is not None or
                self._holder_failure is not None or self._holder_active):
            raise PrimarySemanticUnavailable('condition wake requires live serialized execution without host failure')
        lease = self._registrar.current_lease()
        if (lease.registrar is not self._registrar or lease.thread_id != tid or not lease.active or lease.suspended or
                self._registrar._runtime is not runtime):
            raise InputError('condition wake requires its bound current registrar execution lease')
        current = [row for row in self._threads if row.get('callback_thread_id') == tid and row['state'] == 'running']
        if self._active_owner:
            if tid != self._owner[1] or current:
                raise InputError('condition wake owner identity differs from its explicit execution owner')
        elif len(current) != 1 or current[0]['thread_id'] != tid:
            raise InputError('condition wake requires its unique running bootstrap or secondary identity')
        # Closing still runs the original bootstrap/secondary Source bodies.
        # Only their wake inside this service's active close quiescence may pass;
        # _draining alone can remain set after a failed join.
        if self._closing and (not self._draining or not getattr(self, '_close_quiescing', False) or self._active_owner):
            raise PrimarySemanticUnavailable('condition wake while closing requires its active Source close quiescence')
        if len(arguments) != 1 or type(arguments[0]) is not int:
            raise InputError('condition wake requires its exact owned condition address')
        condition = arguments[0]
        owned = [row for row in self._secondary if row['task'] + 0x48 == condition]
        if len(owned) != 1:
            raise PrimarySemanticUnavailable('condition wake does not identify one owned secondary task')
        target = owned[0]
        if (sum(row is target for row in self._threads) != 1 or type(target['handle']) is not int or
                target['handle'] <= 0 or type(target['thread_id']) is not int or target['thread_id'] <= 0 or
                target.get('_launch') is None or target.get('joined') or target.get('handle_closed')):
            raise PrimarySemanticUnavailable('condition wake task has no live successful native creation')
        task, memory = target['task'], runtime.memory
        expected = runtime.worker_imports.get('WakeConditionVariable')
        if type(expected) is not int or not expected or memory.load(runtime.image_base + 0x4910458, 8) != expected:
            raise PrimarySemanticUnavailable('condition wake current import is not bound')
        if memory.load(task + 0xD8, 4) != 2 or memory.load(condition, 8) != 0:
            raise PrimarySemanticUnavailable('condition wake requires its known-zero source mode2 condition')
        if getattr(runtime, '_logger_locks', {}).get(task + 0x40) is not True:
            raise PrimarySemanticUnavailable('condition wake requires its currently held source queue SRW')
        self._queues_empty(task)
        if memory.load(task + 0x38, 8) == 0:
            raise PrimarySemanticUnavailable('condition wake requires a committed nonempty source queue')
        crt = getattr(runtime, 'crt_startup_observations', None)
        if crt is not None:
            snapshot = crt.snapshot()
            from .primary_windows_crt import WindowsCRTObservations
            from .primary_windows_signer import WindowsSigner
            callback_context = getattr(crt, '_callback_context', None)
            callback_owner = getattr(callback_context, '__self__', None)
            callback_function = getattr(callback_context, '__func__', None)
            service_bound = callback_owner is self and callback_function is WindowsSDKThreadService.crt_callback_context
            owner_bound = (type(callback_owner) is WindowsSigner and
                callback_function is WindowsSigner._crt_callback_context and
                callback_owner._threads is self and callback_owner._crt is crt and
                callback_owner._registrar is self._registrar and
                callback_owner._signer is not None and callback_owner._signer.runtime is runtime)
            # Native FLS callbacks count as active while waiting for this
            # execution lock and after restoring their Source domain. They
            # remain native teardown debt, but cannot race this queue wake.
            serialized_callbacks = (type(crt) is WindowsCRTObservations and crt._runtime is runtime and
                (service_bound or owner_bound) and
                snapshot.get('source_callbacks_active') == 0)
            if snapshot['callback_failure'] is not None or snapshot['callbacks_active'] and not serialized_callbacks:
                error = PrimarySemanticUnavailable('condition wake cannot prove CRT callback quiescence')
                error.add_note(str({'observer_bound': type(crt) is WindowsCRTObservations and crt._runtime is runtime,
                    'service_callback_bound': service_bound, 'owner_callback_bound': owner_bound,
                    'callbacks_active': snapshot['callbacks_active'],
                    'source_callbacks_active': snapshot.get('source_callbacks_active'),
                    'callback_failure': snapshot['callback_failure'], 'current_thread_id': tid,
                    'callback_thread_ids': tuple(getattr(crt, '_active_callback_threads', ())),
                    'current_roles': tuple((row.get('_kind'), row.get('_diagnostic_role'),
                        row.get('task', runtime.image_base) - runtime.image_base) for row in current),
                    'target_task_rva': task - runtime.image_base, 'target_thread_id': target['thread_id']}))
                raise error
        if any(row.get('host_failure') is not None for row in self._threads):
            raise PrimarySemanticUnavailable('condition wake retains a failed native continuation')
        # Only this condition's task can wait on it. Other Source bodies may
        # have returned while their native/FLS epilogues and host joins remain.
        row, launch = target, target['_launch']
        chain = row.get('_source_chain')
        if (row.get('callback_thread_id') not in (None, row['thread_id']) or row.get('source_completed') or
                getattr(launch, 'thread_id', None) != row['thread_id'] or
                getattr(launch, 'handle', None) != row['handle'] or getattr(launch, 'failure', None) is not None or
                type(chain) is not tuple or len(chain) != 4 or chain[0] != row.get('context') or chain[3] != task or
                any(type(value) is not int or value <= 0 for value in chain) or
                getattr(launch, 'context', None) != chain[0]):
            raise PrimarySemanticUnavailable('condition wake target lost its original launch and source identity')
        state = row['state']
        if current and row is current[0]:
            state = 'current_running'
        elif state == 'created_pending':
            if row.get('_ticket') is not None or task in getattr(runtime, 'worker_entry_states', {}):
                raise PrimarySemanticUnavailable('condition wake cannot prove continuation precedes guest entry')
        elif state in ('parked_at_BD4B60', 'continuation_issued'):
            witness = row.get('_park_witness')
            entry = getattr(runtime, 'worker_entry_states', {}).get(task)
            if (type(witness) is not tuple or len(witness) != 4 or witness[0] is not entry or entry is None or entry.failure is not None or
                    entry.call_pending or witness[1] != self._park_signature(entry) or
                    witness[2] != row.get('consumed_ticket', 0) or row.get('resident_rva') != 0xBD4B60 or
                    row.get('source_frame') != entry.frame or
                    type(witness[3]) is not dict or self._crt_domains.get(row['thread_id']) is not witness[3]):
                raise PrimarySemanticUnavailable('condition wake requires its original pre-read source park and domain')
            if state == 'parked_at_BD4B60':
                if row.get('_ticket') is not None or not row['_checkpoint'].is_set() or row['_resume'].is_set():
                    raise PrimarySemanticUnavailable('condition wake requires its verified unticketed pre-read source park')
            else:
                ticket = row.get('_ticket')
                if (type(ticket) is not tuple or len(ticket) != 3 or type(ticket[0]) is not int or
                        not row.get('consumed_ticket', 0) < ticket[0] <= self._ticket_sequence or
                        ticket[1] != row['thread_id'] or ticket[2] not in ('drain', 'close', 'request') or
                        row['_checkpoint'].is_set() or not row['_resume'].is_set()):
                    raise PrimarySemanticUnavailable('condition wake requires its fresh unclaimed original-thread ticket')
        else:
            raise PrimarySemanticUnavailable('condition wake target has an unproved source CV waiter state')
        if not hasattr(self, '_wake_records'):
            self._wake_records = []
        self._wake_records.append({'task': task, 'condition': condition, 'thread_id': tid,
            'continuations': (state,), 'reason': 'serialized_no_source_CV_waiter'})
        return None, ()

    @staticmethod
    def _park_signature(state):
        return state.phase, state.iterations, state.mode, state.local_initialized, state.frame, state.local_list

    def _queues_empty(self, task):
        memory = self._runtime.memory
        empty = True
        for offset in (0x28, 0x60):
            head = task + offset
            previous, following, count = (memory.load(head + index * 8, 8) for index in range(3))
            low = memory.load(head + 16, 4)
            if low != count:
                raise PrimarySemanticUnavailable('resident queue DWORD and full count disagree')
            if count > 100000:
                raise PrimarySemanticUnavailable('resident queue exceeds the supported 100000-node validation bound')
            if not count:
                if previous != head or following != head:
                    raise PrimarySemanticUnavailable('resident empty queue has inconsistent sentinel links')
            else:
                if previous == head or following == head or memory.load(previous + 8, 8) != head or memory.load(following, 8) != head:
                    raise PrimarySemanticUnavailable('resident nonempty queue has inconsistent boundary links')
                seen = set()
                cursor, predecessor = following, head
                for index in range(count):
                    if cursor == head:
                        raise PrimarySemanticUnavailable('resident queue reaches its sentinel before its exact count')
                    if cursor in seen:
                        raise PrimarySemanticUnavailable('resident queue contains a non-sentinel cycle')
                    seen.add(cursor)
                    before, after = memory.load(cursor, 8), memory.load(cursor + 8, 8)
                    if before != predecessor or memory.load(after, 8) != cursor:
                        raise PrimarySemanticUnavailable('resident queue has inconsistent internal reciprocal links')
                    predecessor, cursor = cursor, after
                if cursor != head or predecessor != previous:
                    raise PrimarySemanticUnavailable('resident queue node chain differs from its exact count or tail')
                empty = False
        return empty

    def resident_failure_observation(self, runtime, state=None):
        if runtime is not self._runtime:
            raise InputError('resident observation requires its bound runtime')
        logger = getattr(runtime, '_logger_locks', {})
        source = getattr(runtime, 'locks', {})
        categories = {}
        for row in self._secondary[:128]:
            task = row.get('task')
            if type(task) is int:
                for offset, name in ((0xE0, 'TASK_STARTUP'), (0xE8, 'TASK_LIFECYCLE'),
                        (0x40, 'TASK_FUNCTION_QUEUE'), (0x78, 'TASK_VECTOR_QUEUE')):
                    categories[task + offset] = name
        def held(table):
            counts = {}
            for index, (key, value) in enumerate(table.items()):
                if index == 1024:
                    return dict(count='UNKNOWN', categories=counts, truncated=True)
                if value:
                    name = categories.get(key, 'UNKNOWN')
                    counts[name] = counts.get(name, 0) + 1
            return dict(count=sum(counts.values()), categories=counts, truncated=False)
        lease = None
        try:
            lease = self._registrar.current_lease()
        except InputError:
            pass
        tid = threading.get_native_id()
        phase = getattr(state, 'phase', None)
        phases = ('created', 'start_lock', 'stop_lock', 'loop', 'function_batch',
            'vector_batch', 'vector_cleanup', 'budget_exhausted', 'complete')
        return dict(callPending=None if state is None else bool(state.call_pending),
            anyLogger=any(logger.values()), anySource=any(source.values()),
            loggerHeld=held(logger), sourceHeld=held(source),
            phase=phase if phase in phases else 'UNKNOWN', executionLocked=self._execution.locked(),
            executionThreadMatches=self._execution_tid == tid, ownerThread=tid == self._owner[1],
            leaseCurrent=lease is not None and lease.registrar is self._registrar and lease.thread_id == tid,
            leaseActive=lease is not None and lease.active, leaseSuspended=lease is not None and lease.suspended)

    def resident_checkpoint(self, runtime, state):
        if not self._secondary or threading.get_native_id() == self._owner[1]:
            return
        row = self._secondary_row()
        if runtime is not self._runtime or state.task != row['task'] or self._execution_tid != threading.get_native_id():
            raise InputError('resident checkpoint requires the exact worker task and execution domain')
        if row.get('_caller_mode1_port') is not None:
            self._caller_mode1_context(runtime, row['_caller_mode1_port'])
            return
        if runtime.memory.load(state.task + 0xD8, 4) != 2:
            raise PrimarySemanticUnavailable('native resident mode0/1 waiting is unavailable')
        self._queues_empty(state.task)
        if state.call_pending or any(getattr(runtime, '_logger_locks', {}).values()) or any(getattr(runtime, 'locks', {}).values()):
            error = PrimarySemanticUnavailable('resident checkpoint retains a source lock or active callback')
            error.residentRefusal = 'UNKNOWN'
            try:
                row['resident_refusal'] = 'UNKNOWN'
                observation = self.resident_failure_observation(runtime, state)
                row['resident_refusal'] = observation
                error.residentRefusal = observation
            except BaseException:
                pass
            raise error
        batch = getattr(runtime, 'worker_batch_states', {}).get(state.task)
        if batch is not None and (batch.phase != 'complete' or batch.call_pending or batch.cleanup is None or batch.cleanup.phase != 'complete'):
            raise PrimarySemanticUnavailable('resident checkpoint retains private batch ownership')
        for operation in getattr(runtime, 'worker_list_operations', {}).values():
            if (operation.source in (state.task + 0x28, state.task + 0x60, state.local_list) or
                    operation.destination in (state.task + 0x28, state.task + 0x60, state.local_list)) and operation.phase != 'complete':
                raise PrimarySemanticUnavailable('resident checkpoint retains a source list transfer')
        if state.local_initialized:
            local = state.local_list
            if tuple(runtime.memory.load(local + offset, 8) for offset in (0, 8, 16)) != (local, local, 0):
                raise PrimarySemanticUnavailable('resident checkpoint private list is not source-cleaned')
        from .primary_device_request import _finish_drain
        _finish_drain(self, row, state, batch)
        self._validate_execution_domain()
        tid = threading.get_native_id()
        domain = self._crt_domains[tid]
        lease = self._registrar.current_lease()
        domain['state'] = self._save_domain()
        domain['main_generation'] = runtime._main_generation
        self._restore_domain(domain['owner_state'])
        row['_resume'].clear()
        row['state'], row['resident_rva'], row['source_frame'] = 'parked_at_BD4B60', 0xBD4B60, state.frame
        row['_park_witness'] = state, self._park_signature(state), row.get('consumed_ticket', 0), domain
        with lease.suspend():
            self._execution_tid = None
            self._execution.release()
            row['_checkpoint'].set()
            try:
                row['_resume'].wait()
            finally:
                self._execution.acquire()
                self._execution_tid = tid
        # TLS activation requires the original lease stack to be active again.
        current_owner = self._save_domain()
        domain['owner_state'].clear()
        domain['owner_state'].update(current_owner)
        self._restore_domain(domain['state'])
        ticket = self._claim_continuation(row, domain)
        row.pop('_park_witness', None)
        row['state'] = 'running'
        owner = domain['state'].get('_primary_secondary_postfetch_owner', _ABSENT)
        if owner is not _ABSENT and owner is not None:
            from .primary_sign_lifecycle import _SecondaryPostfetchOwner
            if type(owner) is not _SecondaryPostfetchOwner:
                raise InputError('resident continuation lost its exact secondary lifecycle owner')
            owner._resume(self, row, domain, ticket)
        self._validate_execution_domain()

    def _secondary_quiescent(self, row):
        tid = row['thread_id']
        crt = self._runtime.crt_startup_observations.snapshot()
        return (row['joined'] and row['handle_closed'] and tid not in self._crt_domains and
                not self._pending_fls(tid) and not self._holder_active and self._holder_failure is None and
                crt['callback_failure'] is None and not crt['callbacks_active'])

    def _restore_domain(self, domain):
        from .primary_creator_domain import _safe_restore
        domain=_safe_restore(self,domain)
        from .primary_shared_locale import _invalidate_module_tls,_activate_native_module_tls,_has_registered_native_module_tls
        _invalidate_module_tls(self._runtime)
        for name, value in domain.items():
            if value is _ABSENT:
                self._runtime.__dict__.pop(name, None)
            else:
                setattr(self._runtime, name, value)

        current=self._crt_domains.get(threading.get_native_id())
        from .primary_creator_domain import _for_service
        creator=_for_service(self)
        if creator is not None and creator.domain is not None and current is creator.domain['value'] and creator.domain['active'] and not creator.ptd['consumed'] and self._runtime.tls_base_address==creator.domain['tls']:
            from .primary_shared_locale import _activate_creator_module_tls
            _activate_creator_module_tls(self._runtime,self,current)
        elif (current is not None and not self._closed and
                _has_registered_native_module_tls(self._runtime,self,current) and
                self._runtime.tls_base_address==current['tls'] and
                self._runtime.tls_epoch_address==current['tls']+0xA8):
            _activate_native_module_tls(self._runtime,self,current)

    def _release_crt_domain(self, tid):
        domain = self._crt_domains[tid]
        from .primary_shared_locale import _invalidate_module_tls
        _invalidate_module_tls(self._runtime,domain=domain)
        domain['services'].__exit__(None, None, None)
        self._runtime._free_allocation(domain['tls'])
        del self._crt_domains[tid]

    @contextmanager
    def crt_callback_context(self, runtime, tid):
        with self._callback_context(runtime, tid, 'crt'):
            yield

    @contextmanager
    def _callback_context(self, runtime, tid, kind):
        if runtime is not self._runtime or tid != threading.get_native_id() or os.getpid() != self._owner[0]:
            raise InputError('CRT callback requires its original native thread and runtime')
        if tid == self._owner[1]:
            from .primary_creator_domain import _close_lease_active
            if _close_lease_active(self):
                yield
                return
            if self._active_owner:
                with self._registrar.operation(token=self._close_token):
                    yield
            else:
                with self._execution_scope():
                    with self._registrar.operation(token=self._close_token):
                        yield
            return
        if tid not in self._crt_domains:
            raise InputError('CRT callback requires its retained original native thread domain')
        with self._execution_scope():
            with self._registrar.operation(token=self._close_token):
                saved = self._save_domain()
                self._restore_domain(self._crt_domains[tid]['state'])
                try:
                    yield
                    domain = self._crt_domains[tid]
                    domain['state'] = self._save_domain()
                    if kind == 'crt':
                        domain['source_fls_completed'] = True
                        for row in self._threads:
                            if row['thread_id'] == tid:
                                row['crt_fls_cleanup'] = 'source_callback_returning'
                    else:
                        domain['holder_fls_completed'] = True
                    crt = runtime.crt_startup_observations.snapshot()
                    other_pending = tid in self._holder_values if kind == 'crt' else tid in crt['pending_thread_ids']
                    from .primary_client_configuration_scope import retain_domain
                    if not other_pending and not retain_domain(self, tid):
                        domain['services'].__exit__(None, None, None)
                        domain['services_closed'] = True
                finally:
                    self._restore_domain(saved)

    @contextmanager
    def _creator_closing_context(self):
        from .primary_creator_domain import _for_service,_safe_restore
        from .primary_host_services import _ExecutionLease
        from .primary_windows_signer import WindowsSigner
        from .primary_shared_locale import _activate_creator_module_tls,_invalidate_module_tls
        import sys
        record=_for_service(self)
        if record is None:raise InputError('creator closing context issuer missing')
        record.validate(lease=False,closing=True)
        f=sys._getframe(1);owner_close=False;release=False
        while f is not None:
            if f.f_code is WindowsSigner.close.__code__ and f.f_locals.get('self') is record.owner:owner_close=True
            if f.f_code is WindowsSigner._release_resources.__code__ and f.f_locals.get('self') is record.owner:release=True
            f=f.f_back
        if not owner_close or not release or getattr(record,'close_lease',None) is not None:
            raise InputError('creator close lease requires original private owner close path')
        saved=self._save_domain();d=record.domain
        with _ExecutionLease(self._registrar,closing=True) as lease:
            record.close_lease=lease
            try:
                if d is not None:
                    d['active']=True
                    values=_safe_restore(self,d['value']['state'])
                    for name,value in values.items():
                        if value is _ABSENT:self._runtime.__dict__.pop(name,None)
                        else:setattr(self._runtime,name,value)
                    if record.ptd is not None and not record.ptd['consumed']:
                        try:
                            _activate_creator_module_tls(self._runtime,self,d['value'])
                        except InputError as error:
                            if str(error)=='creator aliases/D78 backing changed: runtime_tls_base':
                                state=d['value']['state'];base=state.get('tls_base_address',_ABSENT)
                                error.add_note('creator close alias relations: '
                                    'saved_state_has_tls_base='+str('tls_base_address' in state)+
                                    ', saved_base_matches_domain='+str(base==d['tls'])+
                                    ', restored_base_matches_saved='+str(self._runtime.tls_base_address==base))
                            raise
                yield
            finally:
                try:
                    _invalidate_module_tls(self._runtime)
                    if d is not None:d['value']['state']=self._save_domain();d['active']=False
                    self._restore_domain(saved)
                finally:
                    record.close_lease=None

    @contextmanager
    def _creator_crt_context(self):
        from .primary_creator_domain import _for_service,_register_domain,_associate_ptd
        from .primary_shared_locale import _activate_creator_module_tls,_invalidate_module_tls
        record=_for_service(self)
        if record is None:raise InputError('creator context has no private factory issuer')
        record.validate();runtime=self._runtime;tid=threading.get_native_id()
        if getattr(record,'pending_unpublished',None) is not None:
            raise PrimarySemanticUnavailable('creator retains unresolved partial service effects; retry denied')
        if record.ptd is None or not record.ptd['initialized'] or record.ptd['cleanup'] or record.ptd['consumed']:
            raise PrimarySemanticUnavailable('creator consumer requires complete unconsumed PTD')
        if self._closing or record.domain is not None and record.domain['active']:
            raise InputError('creator public context cannot reenter/close-resume')
        saved=self._save_domain();entered=False;services=None;tls=None;published=False
        try:
            if record.domain is None:
                self._enter_worker_domain()
                services=self._observer_factory();record.service_phase='entering';record.events.append(('services_enter_start',))
                values=services.__enter__();entered=True;record.service_phase='entered';record.events.append(('services_entered',))
                runtime.worker_observations=values['observations'];runtime._filetimes=values['filetime']
                runtime.crt_thread_address=None
                runtime.__dict__.pop('_crt_dispatch_active',None)
                tls=runtime._allocate(0xd78,True);record.events.append(('tls_allocated',tls))
                runtime.tls_base_address= tls;runtime.tls_epoch_address=tls+0xa8;record.events.append(('aliases_published',tls))
                runtime.memory.store(tls+0xa8,0x80000001,4,source='MODEL_creator.initial_TLS_epoch')
                domain={'services':services,'values':values,'tls':tls,'state':self._save_domain(),'owner_state':saved,'services_closed':False,'source_fls_completed':False}
                self._crt_domains[tid]=domain;published=True;record.events.append(('domain_published',tls))
                _register_domain(self,domain);record.events.append(('domain_registered',tls))
            else:
                domain=record.domain['value']
                if record.domain['retired'] or record.domain['failure'] is not None:raise PrimarySemanticUnavailable('creator domain retains failed/retired effects')
                # Alias restoration is authorized only while this genuine context is active.
                for name,value in domain['state'].items():
                    if value is _ABSENT:runtime.__dict__.pop(name,None)
                    else:setattr(runtime,name,value)
            record.domain['active']=True
            runtime._crt_thread()
            _associate_ptd(self);record.events.append(('ptd_borrow_verified',))
            _activate_creator_module_tls(runtime,self,domain);record.events.append(('receipt_published',))
            record.events.append(('consumer_enter',))
            yield
        except BaseException as error:
            if not record.failures:record.failures.append(error)
            if record.domain is not None and record.domain['failure'] is None:record.domain['failure']=error
            raise
        finally:
            _invalidate_module_tls(runtime)
            if record.domain is not None:
                record.domain['value']['state']=self._save_domain();record.domain['active']=False
            elif published:
                record.pending_unpublished=(tls,services,record.failures[0] if record.failures else None)
            elif not entered and getattr(record,'service_phase',None)=='entering':
                record.pending_unpublished=(tls,services,record.failures[0] if record.failures else None)
                record.service_phase='enter_failed_unknown'
            elif entered:
                try:services.__exit__(None,None,None);record.service_phase='exit_confirmed'
                except BaseException as error:
                    record.service_phase='exit_failed'
                    if not record.failures:record.failures.append(error)
                    record.pending_unpublished=(tls,services,error)
                    raise
            try:self._restore_domain(saved)
            except BaseException as error:
                if not record.failures:record.failures.append(error)
                record.pending_unpublished=(tls,services,error)
                raise
            if record.domain is None and not published and tls is not None and getattr(record,'service_phase',None)=='exit_confirmed':
                runtime._free_allocation(tls)

    @contextmanager
    def _native_crt_context(self):
        from .primary_creator_domain import _for_service
        creator=_for_service(self)
        if creator is not None and creator.thread[2]==threading.get_native_id():
            with self._creator_crt_context():yield
            return
        runtime = self._runtime
        tid = threading.get_native_id()
        saved = self._save_domain()
        services = self._observer_factory()
        entered = False
        try:
            self._enter_worker_domain()
            values = services.__enter__()
            entered = True
            runtime.worker_observations = values['observations']
            runtime._filetimes = values['filetime']
            runtime.crt_thread_address = None
            if hasattr(runtime, '_crt_dispatch_active'):
                del runtime._crt_dispatch_active
            tls = runtime._allocate(0xD78, True)
            runtime.tls_base_address, runtime.tls_epoch_address = tls, tls + 0xA8
            runtime.memory.store(tls + 0xA8, 0x80000001, 4, source='native_worker.initial_TLS_epoch')
            self._crt_domains[tid] = {'services': services, 'values': values, 'tls': tls, 'state': self._save_domain(), 'owner_state': saved,
                                      'services_closed': False, 'source_fls_completed': False}
            from .primary_shared_locale import _activate_native_module_tls
            if getattr(runtime,'_shared_locale_source',None) is not None:
                _activate_native_module_tls(runtime,self,self._crt_domains[tid])
            yield
        finally:
            try:
                if tid in self._crt_domains:
                    self._crt_domains[tid]['state'] = self._save_domain()
                    from .primary_client_configuration_scope import retain_domain
                    if not self._pending_fls(tid) and not retain_domain(self, tid):
                        self._release_crt_domain(tid)
                        for row in self._threads:
                            if row['thread_id'] == tid:
                                row['crt_fls_cleanup'] = 'no_thread_value'
                elif entered:
                    services.__exit__(None, None, None)
            finally:
                self._restore_retained_domain(saved, tid)

    @contextmanager
    def _context(self):
        runtime = self._runtime
        if getattr(runtime, 'crt_startup_observations', None) is not None:
            with self._native_crt_context():
                yield
            return
        saved = self._save_domain()
        try:
            self._enter_worker_domain()
            with self._observer_factory() as services:
                runtime.worker_observations = services['observations']
                runtime._filetimes = services['filetime']
                runtime.crt_thread_address = None
                if hasattr(runtime, '_crt_dispatch_active'):
                    del runtime._crt_dispatch_active
                tls = runtime._allocate(0xD78, True)
                runtime.tls_base_address, runtime.tls_epoch_address = tls, tls + 0xA8
                runtime.memory.store(tls + 0xA8, 0x80000001, 4, source='native_worker.initial_TLS_epoch')
                from .primary_thread_dispatch import require_current
                runtime.crt_thread_address = require_current(runtime)
                yield
                from .primary_crt_thread import cleanup
                cleanup(runtime)
                runtime._free_allocation(tls)
        finally:
            self._restore_domain(saved)

    def _entry(self, row, parameter):
        try:
            row['callback_thread_id'] = self._kernel.GetCurrentThreadId()
            self._gate.wait()
            with self._execution_scope():
                with self._registrar.operation():
                    self._execution_tid = threading.get_native_id()
                    row['state'] = 'running'
                    try:
                        domain = self._context()
                        with domain:
                            from .primary_sign_lifecycle import sdk_worker_call
                            with sdk_worker_call(self, row, parameter, domain):
                                vm = SimpleNamespace(cells=SimpleNamespace(value=lambda index: 0))
                                result = self._runtime.invoke(vm, 0x1C1BB80, (0,))
                                if type(result) is not int or result != 0:
                                    raise PrimarySemanticUnavailable('SDK bootstrap did not return source DWORD zero')
                    finally:
                        if self._sync_quiescent():
                            self._execution_tid = None
                    row['source_completed'] = True
                    row['state'] = 'returned'
                    return 0
        except BaseException as error:
            self._remember_failure(error, row)
            row['host_failure'] = type(error).__name__
            row['state'] = 'host_failed'
            return _HOST_FAILURE

    def _notification_entry(self, row, parameter):
        try:
            row['callback_thread_id'] = self._kernel.GetCurrentThreadId()
            self._gate.wait()
            with self._execution_scope():
                with self._registrar.operation():
                    self._execution_tid = threading.get_native_id()
                    row['state'] = 'running'
                    try:
                        if row.get('_kind') == 'client_startup':
                            from .primary_client_configuration_scope import entry_preflight
                            entry_preflight(self, row, parameter)
                        domain = self._context()
                        with domain:
                            argument = int(parameter or 0)
                            row['callback_matches_declared'] = argument == row.get('declared_parameter')
                            client = row.get('_kind') == 'client_startup'
                            if (type(row.get('declared_parameter')) is not int or
                                    row['declared_parameter'] != (0 if client else 3000) or argument != row['declared_parameter']):
                                error = InputError('notification callback parameter differs from its retained source declaration')
                                error.callback_matches_declared = row['callback_matches_declared']
                                raise error
                            from .primary_sign_lifecycle import notification_worker_call
                            from .primary_client_configuration_scope import worker_call as client_call
                            with (client_call(self, row, domain) if client else notification_worker_call(self, row, parameter, domain)):
                                vm = SimpleNamespace(cells=SimpleNamespace(value=lambda index: argument))
                                result = self._runtime.invoke(vm, 0x1C22D90 if client else 0x1C29910, (0,))
                                if type(result) is not int or result != 1:
                                    raise PrimarySemanticUnavailable('notification callback did not return source DWORD one')
                    finally:
                        if self._sync_quiescent():
                            self._execution_tid = None
                    row['source_completed'], row['state'] = True, 'returned'
                    return 1
        except BaseException as error:
            self._remember_failure(error, row)
            row['host_failure'], row['state'] = type(error).__name__, 'host_failed'
            return _HOST_FAILURE

    def _publish_failure(self, error, row):
        from .primary_device_request import _cancel_drain, _revoke_drain
        if self._failure is None:
            self._failure = error
            for secondary in self._secondary:
                ticket = secondary.get('_ticket')
                if ticket is not None:
                    _cancel_drain(self, secondary, ticket)
                    secondary['_cancelled_ticket'] = (ticket, self._failure)
                    secondary.pop('_ticket')
                    secondary['_resume'].set()
                else:
                    _revoke_drain(secondary)
        row['_host_exception'] = error

    def _remember_failure(self, error, row):
        tid = threading.get_native_id()
        if self._execution_tid == tid and self._execution.locked():
            self._publish_failure(error, row)
            return
        if any(port.held == tid for port in self.__dict__.get('_caller_mode1_ports', {}).values()):
            raise InputError('failure publication cannot acquire execution while retaining native SRW') from error
        with self._execution:
            previous = self._execution_tid
            self._execution_tid = tid
            try:
                self._publish_failure(error, row)
            finally:
                self._execution_tid = previous

    def _claim_continuation(self, row, domain):
        tid = threading.get_native_id()
        if (self._execution_tid != tid or not self._execution.locked() or
                not any(item is row for item in self._secondary) or
                row.get('thread_id') != tid or self._crt_domains.get(tid) is not domain):
            raise InputError('continuation claim requires its serialized original worker domain')
        cancelled = row.get('_cancelled_ticket')
        if cancelled is not None:
            ticket, failure = cancelled
            if (self._failure is not failure or ticket[1] != tid or
                    ticket[0] <= row.get('consumed_ticket', 0) or row.get('_ticket') is not None):
                raise InputError('continuation cancellation lost its original failure association')
            raise failure
        ticket = row.get('_ticket')
        if (ticket is None or ticket[1] != tid or ticket[2] not in ('drain', 'close', 'request') or
                ticket[0] <= row.get('consumed_ticket', 0)):
            raise InputError('resident continuation requires one fresh identity-bound service ticket')
        if self._failure is not None:
            raise self._failure
        if ticket[2] == 'drain' and row['task'] == self._runtime.image_base + 0x6751C58:
            from .primary_device_request import _activate_drain
            _activate_drain(self, row, ticket)
        row.pop('_ticket')
        row['consumed_ticket'], row['continuation_kind'] = ticket[0], ticket[2]
        return ticket

    def _failure_for_raise(self):
        errors = [self._failure]
        for row in self._threads[:31]:
            error = row.get('_host_exception')
            if error is not None and not any(error is existing for existing in errors):
                errors.append(error)
        if len(errors) == 1:
            result = self._failure
        else:
            result = BaseExceptionGroup('SDK worker execution failures', errors)
        try:
            result.sdkFailureRowsTruncated = len(self._threads) > 31
        except BaseException:
            pass
        return result

    def pump_device_request(self):
        from .primary_device_request import pump
        return pump(self)

    def validate_device_request_callback(self):
        from .primary_device_request import callback_witness
        return callback_witness(self)

    def validate_device_request_park(self):
        from .primary_device_request import parked_witness
        return parked_witness(self)

    def before_public_operation(self):
        self._check_owner()
        if self._failure is not None:
            raise self._failure_for_raise()
        if self._closed or self._closing or self._draining or self._active_owner:
            raise InputError('SDK execution ownership is unavailable')
        if not self._execution.acquire(blocking=False):
            raise InputError('SDK native worker owns runtime execution')
        self._active_owner = True
        self._execution_tid = threading.get_native_id()

    def after_public_operation(self):
        self._check_owner()
        if not self._active_owner:
            raise InputError('SDK owner operation was not entered')
        if not self._sync_quiescent():
            return
        self._active_owner = False
        self._execution_tid = None
        self._execution.release()

    def drain(self, *, timeout_ms=None):
        if self._closing:
            raise InputError('explicit SDK drain is unavailable after close preparation')
        return self._quiesce(consume=True, timeout_ms=timeout_ms)

    def _drain_timeout(self, timeout_ms):
        if timeout_ms is None:
            return self._timeout_ms
        if type(timeout_ms) is not int or not 0 <= timeout_ms < 0xFFFFFFFF:
            raise InputError('SDK thread join requires a bounded DWORD timeout')
        return timeout_ms

    def _quiesce(self, *, consume, timeout_ms=None):
        timeout_ms = self._drain_timeout(timeout_ms)
        self._check_owner()
        if self._active_owner:
            raise InputError('SDK owner cannot join while holding execution ownership')
        self._draining = True
        self._gate.set()
        for row in self._secondary:
            row.get('_start_gate', self._gate).set()
        for ordinal, row in enumerate(self._threads):
            if row.get('_kind') == 'heartbeat':
                if not consume:
                    self._join_secondary(row, report_failure=False, timeout_ms=timeout_ms)
                    if row.get('source_handle') and not row.get('source_handle_closed'):
                        if not self._kernel.CloseHandle(row['source_handle']):
                            raise PrimarySemanticUnavailable('heartbeat retained source handle close failed')
                        row['source_handle_closed'] = True
                continue
            if row.get('_kind') in ('secondary', 'client_loop'):
                self._drain_secondary(row, consume=consume, timeout_ms=timeout_ms)
                continue
            if not row['handle'] or row['handle_closed']:
                continue
            result = self._kernel.WaitForSingleObject(row['handle'], timeout_ms)
            error = ctypes.get_last_error()
            if result != 0:
                row['wait_result'], row['wait_error'] = result, error
                if self._wait_failure_details is None:
                    self._wait_failure_details = self._safe_wait_failure(ordinal, row, timeout_ms=timeout_ms)
                raise PrimarySemanticUnavailable('SDK native worker termination is unproved: ' + str(result))
            row['signaled'] = row['joined'] = True
            code = ctypes.c_uint32()
            if not self._kernel.GetExitCodeThread(row['handle'], ctypes.byref(code)):
                raise PrimarySemanticUnavailable('SDK native worker exit-code observation failed: ' + str(ctypes.get_last_error()))
            row['exit_code'] = code.value
            if not self._kernel.CloseHandle(row['handle']):
                raise PrimarySemanticUnavailable('SDK native thread handle close failed: ' + str(ctypes.get_last_error()))
            row['handle_closed'] = True
            if row.get('_kind') in ('notification', 'client_startup') and not row['source_handle_closed']:
                if row['source_handle'] == row['handle']:
                    row['source_handle_closed'] = True
                elif row['source_handle']:
                    if not self._kernel.CloseHandle(row['source_handle']):
                        raise PrimarySemanticUnavailable('notification retained source handle cleanup failed')
                    row['source_handle_closed'] = True
        crt = getattr(self._runtime, 'crt_startup_observations', None)
        self._retire_joined_domains()
        resident_ids = {row['thread_id'] for row in self._secondary if row['state'] in ('parked_at_BD4B60', 'caller_mode1_waiting')}
        if consume:
            resident_ids.update(row['thread_id'] for row in self._secondary
                                if row.get('_kind') == 'heartbeat' and not row['joined'])
        from .primary_creator_domain import _closing_ids, _open_ids
        creator_ids=_closing_ids(self) if self._closing else _open_ids(self)
        if crt is not None and (crt.snapshot()['callback_failure'] is not None or
                                crt.snapshot()['callbacks_active'] or set(self._crt_domains) - resident_ids - creator_ids):
            if self._failure is None:
                self._failure = PrimarySemanticUnavailable('native SDK CRT FLS destruction is incomplete; thread domains retained')
            raise self._failure_for_raise()
        if consume and not resident_ids:
            _LIVE_SERVICES.discard(self)
        for row in self._secondary:
            if row['joined'] and not row['_launch'].retired and self._secondary_quiescent(row):
                if row.get('_reference') is not None:
                    row['_launch'].close_host_failure_reference(row['_reference'])
                row['_launch'].retire_host_resources()
                self._registrar.retire_thread(row['thread_id'], self._close_token)
                row['state'] = 'retired'
        self._draining = False
        if consume and self._failure is not None:
            raise self._failure_for_raise()

    def _drain_secondary(self, row, *, consume, timeout_ms=None):
        timeout_ms = self._drain_timeout(timeout_ms)
        if row['handle_closed'] or not row['handle']:
            return
        row.get('_start_gate', self._gate).set()
        if not row['_checkpoint'].wait(timeout_ms / 1000):
            raise PrimarySemanticUnavailable('secondary has not reached a proved resident checkpoint or native termination')
        # Close preparation retains this proved resident too; destroy_task later
        # clears the Source flags and stop_checkpoint wakes, joins and retires it.
        if row.get('_caller_mode1_port') is not None and (consume or row['state'] == 'caller_mode1_waiting'):
            import time
            deadline = time.monotonic() + timeout_ms / 1000
            while True:
                with self._execution_scope():
                    with self._registrar.operation(token=self._close_token):
                        if row.get('host_failure') is not None:
                            raise PrimarySemanticUnavailable('caller drain retains worker failure') from row.get('_host_exception')
                        if row['state'] in ('returned', 'joined', 'retired'):
                            break
                        progress = row.setdefault('_caller_progress', threading.Event())
                        progress.clear()
                        if row['state'] == 'caller_mode1_waiting':
                            witness = row.get('_caller_wait_source')
                            take = witness[0] if witness else None
                            local = take.f_locals.get('destination') if take is not None else None
                            if local is not None:
                                empty = self._queues_empty(row['task'])
                                pending = self._runtime.memory.load(row['task'] + 0x90, 4)
                                local_empty = not self._runtime.memory.load(local + 16, 8)
                                if not consume and local_empty and (not empty or pending):
                                    self._prove_resident(row)
                                    self._private_online_wait_observation(self._runtime, row)
                                    return
                                if empty and not pending and local_empty:
                                    self._prove_resident(row)
                                    return
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not progress.wait(remaining):
                    raise PrimarySemanticUnavailable('caller drain timed out before original timed consumption completed')
        if row['state'] == 'parked_at_BD4B60':
            with self._execution_scope():
                previous_tid = self._execution_tid
                self._execution_tid = threading.get_native_id()
                try:
                    with self._registrar.operation(token=self._close_token):
                        empty = self._queues_empty(row['task'])
                        if consume and not empty:
                            self._issue_ticket(row, 'drain')
                finally:
                    self._execution_tid = previous_tid
            if not row['_checkpoint'].wait(timeout_ms / 1000):
                raise PrimarySemanticUnavailable('secondary continuation has not returned to its source checkpoint')
        if row['state'] == 'parked_at_BD4B60':
            self._prove_resident(row)
            return
        self._join_secondary(row, report_failure=consume, timeout_ms=timeout_ms)

    def _prove_resident(self, row):
        code = ctypes.c_uint32()
        if not self._kernel.GetExitCodeThread(row['handle'], ctypes.byref(code)) or code.value != 259:
            raise PrimarySemanticUnavailable('resident secondary native STILL_ACTIVE state is unproved')
        row['native_still_active'] = True

    def _issue_ticket(self, row, kind):
        self._check_owner()
        if self._execution_tid != threading.get_native_id() or not self._execution.locked():
            raise InputError('ticket issue requires current serialized execution')
        if self._failure is not None:
            raise self._failure
        if not any(candidate is row for candidate in self._secondary) or not row['thread_id']:
            raise InputError('resident ticket requires its registered native worker identity')
        if row['state'] != 'parked_at_BD4B60' or row.get('_ticket') is not None or kind not in ('drain', 'close', 'request'):
            raise InputError('resident continuation requires its parked worker and one explicit ticket')
        if kind == 'close' and not self._closing or kind == 'drain' and self._closing:
            raise InputError('resident continuation kind differs from its service lifecycle')
        if kind == 'request' and (self._closing or self._draining or self._request_pump_row is not row or
                row['task'] != self._runtime.image_base + 0x6751C58 or row.get('_request_ticket') is not None):
            raise InputError('request ticket requires its unique active device pump')
        ticket = self._ticket_sequence + 1, row['thread_id'], kind
        if kind == 'drain' and row['task'] == self._runtime.image_base + 0x6751C58:
            from .primary_device_request import _issue_drain
            row['_device_drain_grant'] = _issue_drain(self, row, ticket)
        self._ticket_sequence += 1
        row['_ticket'] = ticket
        row['state'] = 'continuation_issued'
        row['_checkpoint'].clear()
        row['_resume'].set()

    def _join_secondary(self, row, *, report_failure=True, timeout_ms=None):
        timeout_ms = self._drain_timeout(timeout_ms)
        launch = row['_launch']
        try:
            launch.join(timeout_ms)
        except PrimarySemanticUnavailable as error:
            kind = row.get('_kind')
            error.add_note('SDK native join worker_kind=' +
                (kind if kind in ('secondary', 'client_loop', 'heartbeat') else 'unknown') +
                f"; caller_waiting={row.get('state') == 'caller_mode1_waiting'}" +
                f"; resident_parked={row.get('state') == 'parked_at_BD4B60'}")
            raise
        row['signaled'], row['joined'], row['handle_closed'], row['exit_code'] = launch.joined, launch.joined, launch.handle_closed, launch.exit_code
        if launch.failure is not None:
            self._remember_failure(launch.failure, row)
            if report_failure:
                raise self._failure_for_raise()
        row['state'] = 'joined'

    def _heartbeat_close_waiter(self, runtime, obj):
        """Host adapter handshake after Source stop, without execution/SRW inversion.

        Source has already cleared runflag. Taking the wait SRW while execution
        and its lease are suspended covers both the pre-Sleep gap and a worker
        that has reacquired the SRW and is waiting to restore its VM domain.
        The additional wake is Host synchronization, not another Source step.
        """
        scheduler, lease = self._heartbeat_context(runtime)
        if (not self._active_owner or threading.get_native_id() != self._owner[1] or
                not scheduler.closing or obj not in (scheduler.manager, scheduler.worker) or
                runtime.memory.load(obj + 8, 1) or scheduler.failures):
            raise InputError('heartbeat Host wake handshake requires completed Source stop')
        acquire = self._heartbeat_import(runtime, 'AcquireSRWLockExclusive')
        release = self._heartbeat_import(runtime, 'ReleaseSRWLockExclusive')
        wake = self._heartbeat_import(runtime, 'WakeConditionVariable')
        port = SimpleNamespace(address=obj, phase='pinning')
        pins, native = [], []
        port.pins, port.native = pins, native
        state, tid = self._save_domain(), threading.get_native_id()
        try:
            for address in (obj + 0x30, obj + 0x28):
                runtime.memory.read(address, 8)
                token, view = runtime.memory._pin_native_span(address, 8, port)
                pins.append((token, view))
                native.append((ctypes.c_ubyte * 8).from_buffer(view))
            try:
                with lease.suspend():
                    self._active_owner, self._execution_tid = False, None
                    self._execution.release()
                    try:
                        port.phase = 'acquire_unknown'
                        if acquire(ctypes.addressof(native[0])) is not None:
                            raise InputError('heartbeat Host SRW acquire must return void')
                        port.phase = 'held'
                        try:
                            if wake(ctypes.addressof(native[1])) is not None:
                                raise InputError('heartbeat Host condition wake must return void')
                        finally:
                            primary = sys.exception()
                            port.phase = 'release_unknown'
                            try:
                                if release(ctypes.addressof(native[0])) is not None:
                                    raise InputError('heartbeat Host SRW release must return void')
                                port.phase = 'released'
                            except BaseException as failure:
                                if primary is None:
                                    raise
                                primary.add_note('heartbeat Host SRW release also failed: ' + type(failure).__name__)
                                scheduler.failures.append(('Host_stop_release', obj, failure, port))
                    finally:
                        self._execution.acquire()
                        self._active_owner, self._execution_tid = True, tid
            finally:
                self._restore_retained_domain(state, tid)
            for token, view in pins:
                runtime.memory._record_native_write(token, port, source='heartbeat.Host_stop_wake_handoff')
        except BaseException as failure:
            scheduler.failures.append(('Host_stop_handoff', obj, port.phase, failure, port))
            raise
        else:
            del port.native
            native.clear()
            for token, view in pins:
                runtime.memory._unpin_native_span(token, port)

    def prepare_heartbeat_close(self):
        self._check_owner()
        if self._active_owner:
            raise InputError('heartbeat close preparation requires released owner execution')
        if getattr(self._runtime, '_feature4_scheduler', None) is None:
            return
        self._execution.acquire()
        self._active_owner, self._execution_tid = True, threading.get_native_id()
        try:
            with self._registrar.operation(token=self._close_token):
                from .primary_feature4_worker import stop_for_close
                stop_for_close(self)
                scheduler = self._runtime._feature4_scheduler
                if not getattr(self, '_heartbeat_stop_synced', False):
                    if scheduler.failures:
                        raise PrimarySemanticUnavailable('heartbeat Host stop retains a prior failure; retry is unavailable')
                    for obj in (scheduler.manager, scheduler.worker):
                        if any(row.get('_kind') == 'heartbeat' and row.get('_heartbeat_object') == obj and
                               row.get('handle') and not row.get('joined') for row in self._secondary):
                            self._heartbeat_close_waiter(self._runtime, obj)
                    self._heartbeat_stop_synced = True
        finally:
            if self._sync_quiescent():
                self._active_owner, self._execution_tid = False, None
                self._execution.release()

    def finish_heartbeat_close(self):
        scheduler = getattr(self._runtime, '_feature4_scheduler', None)
        if scheduler is None:
            return
        with self.closing_context():
            with self._registrar.operation(token=self._close_token):
                from .primary_feature4_worker import finish_for_close
                finish_for_close(self)
                for obj in (scheduler.manager, scheduler.worker):
                    state = self._runtime.memory.load(obj + 0x20, 8)
                    if state and (self._runtime.memory.load(state + 8, 4) != 0 or
                                  not self._runtime.memory.load(state + 0x30, 1) & 4):
                        raise PrimarySemanticUnavailable('heartbeat shared owner is not completed and exclusively retained')
                for obj in (scheduler.manager, scheduler.worker):
                    state = self._runtime.memory.load(obj + 0x20, 8)
                    if state:
                        self._heartbeat_release(self._runtime, state)
                        self._runtime.memory.store(obj + 0x20, 0, 8, source='heartbeat.closed_shared_owner')

    def prepare_close(self):
        self.prepare_heartbeat_close()
        from .primary_client_configuration_scope import preflight_close
        preflight_close(self)
        self._check_owner()
        if self._active_owner:
            raise InputError('secondary close preparation requires released owner execution')
        self._closing = True
        self._close_quiescing = True
        try:
            self._quiesce(consume=False)
        finally:
            self._close_quiescing = False
        self._check_teardown_obligations(allow_resident=True,allow_creator=True)

    @contextmanager
    def closing_context(self):
        self._check_owner()
        if not self._closing or self._active_owner:
            raise InputError('secondary closing context requires completed close preparation')
        self._execution.acquire()
        self._active_owner, self._execution_tid = True, threading.get_native_id()
        try:
            from .primary_creator_domain import _for_service
            if _for_service(self) is not None:
                with self._creator_closing_context():yield
            else:yield
        finally:
            if self._sync_quiescent():
                self._active_owner, self._execution_tid = False, None
                self._execution.release()

    def set_private_online_exit_observer(self, callback):
        """Install an optional private sink; True acknowledges durable capture."""
        self._check_owner()
        if self._closing or self._closed or callback is not None and not callable(callback):
            raise InputError('private online exit observer requires an inactive open owner')
        self._private_online_exit_observer = callback

    def _private_online_wait_observation(self, runtime, row):
        if runtime is not self._runtime or self._registrar._runtime is not runtime:
            raise InputError('private online wait requires its bound owner runtime')
        rows = [item for item in self._secondary if item.get('_caller_mode1_port') is not None]
        memory, base = runtime.memory, runtime.image_base
        manager = memory.load(base + 0x677DC88, 8)
        if runtime.allocations.get(manager) != 208:
            raise InputError('private online manager is not this runtime live allocation')
        task = memory.load(manager + 0xC0, 8)
        if runtime.allocations.get(task) != 256 or len(rows) != 1 or rows[0] is not row or row['task'] != task:
            raise InputError('private online task does not match its sole owned caller row')
        row = rows[0]
        if task in getattr(runtime, 'task_exit_states', {}):
            raise PrimarySemanticUnavailable('private online task exit was already attempted')
        context, start, control, source_task = row['_source_chain']
        port, launch = row['_caller_mode1_port'], row['_launch']
        identity = self._caller_mode1_identity(task, control)
        if (source_task != task or context != row['context'] or launch.context != context or
                identity[0] != manager or port.identity != identity or port.task != task or
                port.control != control or self._caller_mode1_ports.get(task) is not port or
                not any(item is row for item in self._threads) or launch.bridge is not self._worker_bridge or
                self._worker_bridge._launches.get(launch.token) is not launch or
                self._worker_bridge._service_capability is not self._bridge_capability or
                launch.thread_id != row['thread_id'] or launch.handle != row['handle'] or
                launch.retired or launch.joined or launch.failure is not None or launch.request is not None or
                row['joined'] or row.get('host_failure') is not None or port.failures or
                row.get('native_still_active') is not True or row['state'] != 'caller_mode1_waiting'):
            raise InputError('private online task lost its owned source/launch/wait identity')
        from .primary_worker_entry import take_vector_batch
        witness = row.get('_caller_wait_source')
        take = witness[0] if witness else None
        local = take.f_locals if take is not None else {}
        operation = local.get('state')
        destination = local.get('destination')
        if (take is None or take.f_code is not take_vector_batch.__code__ or
                local.get('runtime') is not runtime or local.get('queue') != task + 0x60 or
                operation is None or operation is not getattr(runtime, 'worker_list_operations', {}).get(
                    (0xBD51D0, task + 0x60, destination)) or operation.phase != 'waiting' or
                not operation.lock_acquired or operation.failure is not None or destination is None or
                memory.load(destination + 16, 8)):
            raise PrimarySemanticUnavailable('private online task lacks its real source wait and empty local batch')
        self._queues_empty(task)  # Validate links/counts; Source destruction owns pending nodes.
        stop = getattr(runtime, 'worker_stop_checkpoint', None)
        if getattr(stop, '__self__', None) is not self or getattr(stop, '__func__', None) is not type(self).stop_checkpoint:
            raise InputError('private online task stop checkpoint belongs to another owner')
        return dict(status='validated', manager=manager,
            task=task, consumer=identity[1], context=context, start=start, control=control,
            row_ordinal=next(i for i, item in enumerate(self._threads) if item is row))

    def finish_private_online_task(self, runtime):
        """End the dynamic reporter owned by this private Windows Owner.

        The original manager singleton has process lifetime. This is a host
        terminal obligation, after guest callbacks but before registrar unbind;
        it is deliberately not an invented guest atexit registration.
        """
        self._check_owner()
        lease = self._registrar.current_lease()
        if (runtime is not self._runtime or self._registrar._runtime is not runtime or
                not lease.closing or not self._closing or not self._active_owner or
                self._execution_tid != self._owner[1] or not self._execution.locked()):
            raise InputError('private online stop requires its bound owner closing lease')
        rows = [row for row in self._secondary if row.get('_caller_mode1_port') is not None]
        if not rows:
            return
        row = rows[0]
        observation = self._online_task_exit_observation = self._private_online_wait_observation(runtime, row)
        task, launch = observation['task'], row['_launch']
        if self.__dict__.get('_private_online_stop') is not None:
            raise InputError('private online close interval cannot be reused')
        from .primary_creator_domain import _for_service
        creator = _for_service(self)
        memory, port = runtime.memory, row['_caller_mode1_port']
        regions = []
        for address, size in ((observation['manager'], 208), (task, 256), (observation['consumer'], 24)):
            region, offset = memory._span(address, size)
            regions.append((address, size, region, offset, region.data))
        terminal = self._private_online_stop = SimpleNamespace(active=True, frame=sys._getframe(),
            runtime=runtime, memory=memory, base=runtime.image_base, registrar=self._registrar, lease=lease, owner=self._owner,
            row=row, launch=launch, chain=row['_source_chain'], port=port, identity=port.identity,
            bridge=self._worker_bridge, capability=self._bridge_capability, launch_token=launch.token,
            thread_id=row['thread_id'], handle=row['handle'], regions=regions,
            pins=tuple(tuple(pin) for pin in port.pins),
            close=runtime.__dict__.get('_primary_close_direct_owner'), creator=creator,
            creator_lease=None if creator is None else getattr(creator, 'close_lease', None))
        observer = getattr(self, '_private_online_exit_observer', None)
        capture_error = None
        def observe(stage):
            if observer is not None and observer(stage, dict(observation)) is not True:
                raise InputError('private online exit capture was not acknowledged')
        try:
            observe('before_destroy')
        except BaseException as error:
            capture_error = error
        try:
            from .primary_task_exit import destroy_task
            destroy_task(runtime, task)
            # A fully destroyed object can still have failed its worker exit.
            # Preserve that distinction after safe cleanup, for this task only.
            failures = []
            for error in (row.get('_host_exception'), launch.failure):
                if error is not None and not any(error is existing for existing in failures):
                    failures.append(error)
            if len(failures) == 1:
                raise failures[0]
            if failures:
                raise BaseExceptionGroup('private online task worker failures', failures)
        except BaseException as error:
            observation.update(status='failed', error_type=type(error).__name__)
            try:
                observe('after_destroy')
            except BaseException as after_error:
                error.add_note('private online exit result capture failed: ' + type(after_error).__name__)
                if capture_error is None:
                    capture_error = after_error
            if capture_error is not None:
                error.private_online_capture_failure = capture_error
                error.add_note('private online exit capture failed: ' + type(capture_error).__name__)
            raise
        finally:
            self._private_online_exit_observer = None
            terminal.active = False
            terminal.frame = None
        observation.update(status='completed', joined=row['joined'], handle_closed=row['handle_closed'],
            source_completed=row['source_completed'], launch_retired=launch.retired)
        try:
            observe('after_destroy')
        except BaseException as error:
            if capture_error is None:
                capture_error = error
            else:
                capture_error.add_note('private online exit result capture failed: ' + type(error).__name__)
        if capture_error is not None:
            raise capture_error

    def stop_checkpoint(self, runtime, task):
        rows = [row for row in self._secondary if row['task'] == task and not row['joined']]
        if not rows:
            return
        self._check_owner()
        if runtime is not self._runtime or not self._closing or not self._active_owner or self._execution_tid != self._owner[1]:
            raise InputError('source task stop requires its current owner closing execution lease')
        if runtime.locks.get(task + 0xE0, 0) or getattr(runtime, '_logger_locks', {}).get(task + 0xE0, False):
            raise PrimarySemanticUnavailable('source task stop checkpoint precedes its genuine mutex unlock')
        if any(runtime.memory.load(task + offset, 1) for offset in (0x20, 0x55, 0x8D)):
            raise PrimarySemanticUnavailable('source task stop checkpoint precedes genuine source flag writes')
        caller_ports = [row.get('_caller_mode1_port') for row in rows]
        caller = all(port is not None for port in caller_ports)
        if caller:
            if any(port is not caller_ports[0] for port in caller_ports):
                raise InputError('caller stop rows do not share the original pinned SRW')
            port = caller_ports[0]
            self.caller_mode1_srw_acquire(runtime, port)
            try:
                self._heartbeat_import(runtime, 'WakeConditionVariable')(ctypes.addressof(port.pins[1][2]))
                runtime.memory._record_native_write(port.pins[1][0], port, source='caller.stop_wake')
            finally:
                self.caller_mode1_srw_release(runtime, port)
        if not caller and any(row['state'] != 'parked_at_BD4B60' for row in rows):
            raise PrimarySemanticUnavailable('source task stop requires its retained resident source stack')
        self._queues_empty(task)
        saved = self._save_domain()
        lease = self._registrar.current_lease()
        try:
            if not caller:
                for row in rows:
                    self._issue_ticket(row, 'close')
            with lease.suspend():
                self._active_owner, self._execution_tid = False, None
                self._execution.release()
                try:
                    for row in rows:
                        if not caller and not row['_checkpoint'].wait(self._timeout_ms / 1000):
                            raise PrimarySemanticUnavailable('source task shutdown has not returned through its native epilogue')
                        self._join_secondary(row, report_failure=False)
                finally:
                    self._execution.acquire()
                    self._active_owner, self._execution_tid = True, self._owner[1]
        finally:
            self._restore_domain(saved)
        self._retire_joined_domains()
        for row in rows:
            if not self._secondary_quiescent(row):
                raise PrimarySemanticUnavailable('source task shutdown retains CRT or holder FLS obligations')
            if row.get('_reference') is not None:
                row['_launch'].close_host_failure_reference(row['_reference'])
            row['_launch'].retire_host_resources()
            self._registrar.retire_thread(row['thread_id'], self._close_token)
            row['state'] = 'retired'
        if caller:
            if port.held is not None or port.state != 'idle':
                raise PrimarySemanticUnavailable('joined caller retains unknown native SRW ownership')
            while port.pins:
                token, view, native = port.pins[-1]
                del native
                port.pins[-1][2] = None
                runtime.memory._unpin_native_span(token, port)
                port.pins.pop()
            del self._caller_mode1_ports[task]
    def _retire_joined_domains(self):
        crt = getattr(self._runtime, 'crt_startup_observations', None)
        if crt is None:
            return
        snapshot = crt.snapshot()
        from .primary_client_configuration_scope import retain_domain
        for tid, domain in tuple(self._crt_domains.items()):
            if retain_domain(self, tid):
                continue
            joined = any(row['thread_id'] == tid and row['joined'] for row in self._threads)
            if (joined and domain['services_closed'] and not self._pending_fls(tid) and
                    not snapshot['callbacks_active'] and snapshot['callback_failure'] is None and
                    self._holder_failure is None and not self._holder_active):
                self._runtime._free_allocation(domain['tls'])
                del self._crt_domains[tid]
                for row in self._threads:
                    if row['thread_id'] == tid:
                        row['crt_fls_cleanup'] = 'completed_after_join'
                        row['holder_fls_cleanup'] = 'completed_after_join' if domain.get('holder_fls_completed') else 'no_thread_value'

    def _check_teardown_obligations(self, *, allow_resident,allow_creator=False):
        resident_ids = {row['thread_id'] for row in self._secondary
                        if allow_resident and row['state'] in ('parked_at_BD4B60', 'caller_mode1_waiting')}
        crt = getattr(self._runtime, 'crt_startup_observations', None)
        snapshot = None if crt is None else crt.snapshot()
        from .primary_windows_crt import WindowsCRTObservations
        creator_ids = {self._owner[1]} if (type(crt) is WindowsCRTObservations and
            crt._owner == self._owner and crt._runtime is self._runtime and not crt._closed) else set()
        if allow_creator:
            from .primary_creator_domain import _closing_ids
            creator_ids=_closing_ids(self)
        if (self._active_owner or self._execution.locked() or self._draining or
                any(row['handle'] and row['thread_id'] not in resident_ids and
                    (not row['joined'] or not row['handle_closed']) for row in self._threads) or
                any(row.get('_kind') in ('notification', 'client_startup') and row['source_handle'] and
                    not row['source_handle_closed'] for row in self._threads) or
                any(row['thread_id'] not in resident_ids and not row['_launch'].retired for row in self._secondary) or
                set(self._crt_domains) - resident_ids - (creator_ids if allow_creator else set()) or self._module_pending or
                set(self._holder_values) - resident_ids or self._holder_active or self._holder_failure is not None or
                snapshot is not None and (snapshot['callback_failure'] is not None or snapshot['callbacks_active'] or
                                          set(snapshot['pending_thread_ids']) - resident_ids - creator_ids)):
            error = PrimarySemanticUnavailable('secondary shutdown retains live, failed or unknown source/native obligations')
            try:
                def failure_type(failure):
                    if failure is None:
                        return None
                    # Exception messages can contain credentials or native identities.
                    return type(failure).__name__ if isinstance(failure, BaseException) else 'unknown'
                domains = set(self._crt_domains) - resident_ids - (creator_ids if allow_creator else set())
                holders = set(self._holder_values) - resident_ids
                pending = set() if snapshot is None else set(snapshot['pending_thread_ids']) - resident_ids - creator_ids
                rows = []
                for ordinal, row in enumerate(self._threads):
                    tid = row['thread_id']
                    secondary = any(row is item for item in self._secondary)
                    launch = row.get('_launch')
                    retired = getattr(launch, 'retired', 'unknown')
                    debts = []
                    if row['handle'] and tid not in resident_ids and (not row['joined'] or not row['handle_closed']):
                        debts.append('thread_handle')
                    if row.get('_kind') in ('notification', 'client_startup') and row['source_handle'] and not row['source_handle_closed']:
                        debts.append('source_handle')
                    if secondary and tid not in resident_ids and retired is not True:
                        debts.append('launch_retirement')
                    debts += [name for name, ids in (('crt_domain', domains), ('holder_value', holders),
                        ('holder_callback', self._holder_active), ('crt_pending', pending)) if tid in ids]
                    kind = row.get('_kind', row.get('_diagnostic_role'))
                    state, host_failure = row.get('state'), row.get('host_failure', _ABSENT)
                    item = {'ordinal': ordinal, 'debts': debts, 'kind': kind if type(kind) is str else 'unknown',
                        'state': state if type(state) is str else 'unknown', 'resident_exempt': tid in resident_ids,
                        'creator_domain_exempt': allow_creator and tid in creator_ids,
                        'creator_pending_exempt': tid in creator_ids,
                        'host_failure': host_failure if type(host_failure) in (str, type(None)) else 'unknown',
                        'host_error': failure_type(row.get('_host_exception', _ABSENT)),
                        'launch_error': failure_type(getattr(launch, 'failure', _ABSENT))}
                    for name in ('joined', 'handle_closed', 'source_completed', 'source_handle_closed',
                                 'crt_fls_cleanup', 'holder_fls_cleanup'):
                        value = row.get(name, 'unknown')
                        item[name] = value if type(value) in (str, bool) else 'unknown'
                    item['launch_retired'] = retired if type(retired) is bool else 'unknown'
                    rows.append(item)
                error.add_note(str({'allow_resident': allow_resident, 'allow_creator': allow_creator,
                    'owner_active': self._active_owner, 'execution_locked': self._execution.locked(),
                    'draining': self._draining, 'rows': rows, 'crt_domains': len(domains),
                    'module_lookups': len(self._module_pending), 'holder_values': len(holders),
                    'holder_callbacks': len(self._holder_active), 'holder_failure': failure_type(self._holder_failure),
                    'worker_failure': failure_type(self._failure), 'crt_observed': snapshot is not None,
                    'crt_callback_failure': 'unknown' if snapshot is None else
                        snapshot['callback_failure'] if type(snapshot['callback_failure']) in (str, type(None)) else 'unknown',
                    'crt_callbacks': 'unknown' if snapshot is None else snapshot['callbacks_active'],
                    'crt_pending': 'unknown' if snapshot is None else len(pending)}))
            except BaseException as diagnostic_error:
                # Observation must never replace the original teardown failure.
                error.add_note('teardown debt details unavailable: ' + type(diagnostic_error).__name__)
            raise error

    def finish_workers(self):
        self._check_owner()
        self._check_teardown_obligations(allow_resident=False,allow_creator=True)
        scheduler = getattr(self._runtime, '_feature4_scheduler', None)
        if scheduler is not None and (scheduler.failures or getattr(self, '_heartbeat_locks', {})):
            raise PrimarySemanticUnavailable('heartbeat shutdown retains native synchronization debt')

    def finish_close(self):
        self._check_owner()
        self._check_teardown_obligations(allow_resident=False)
        if self._holder_slot is not None:
            result = self._kernel.FlsFree(self._holder_slot)
            error = ctypes.get_last_error()
            self._holder_records.append({'api': 'FlsFree', 'ownership': 'host_after_join', 'result': result, 'error': error})
            if not result:
                raise PrimarySemanticUnavailable('host holder FLS slot release failed: ' + str(error))
            self._holder_slot = None
        if self._worker_bridge is not None:
            self._worker_bridge.close()
        self._closed = True
        _LIVE_SERVICES.discard(self)

    def quiesce_for_close(self):
        self.prepare_close()
        if any(row['state'] == 'parked_at_BD4B60' for row in self._secondary):
            raise PrimarySemanticUnavailable('resident workers require source destructor shutdown before finish_close')
        self.finish_close()

    def _safe_wait_failure(self, ordinal, row, *, timeout_ms=None):
        timeout_ms = self._drain_timeout(timeout_ms)
        roles = ('bootstrap', 'notification', 'secondary', 'heartbeat')
        states = ('creating', 'create_failed', 'duplicate_failed', 'created_pending',
                  'create_failed_source_cleanup_missing', 'running', 'returned', 'host_failed',
                  'source_terminated', 'parked_at_BD4B60', 'heartbeat_waiting', 'continuation_issued', 'joined', 'retired')
        failures = ('PrimarySemanticUnavailable', 'InputError', 'RuntimeError', 'ValueError',
                    'TypeError', 'AssertionError', 'KeyboardInterrupt', 'SystemExit', 'Exception',
                    'OSError', 'TimeoutError')
        role = row.get('_kind') if row.get('_kind') in ('notification', 'secondary', 'heartbeat') else row.get('_diagnostic_role')
        state, failure = row.get('state'), row.get('host_failure')
        result = {'ordinal': ordinal, 'role': role if role in roles else 'unknown',
                  'state': state if state in states else 'unknown', 'timeout_ms': timeout_ms,
                  'execution_locked': self._execution.locked(), 'owner_active': self._active_owner,
                  'closing': self._closing, 'draining': self._draining,
                  'retained_crt_domains': len(self._crt_domains),
                  'holder_pending_count': len(self._holder_values),
                  'holder_callbacks_active': len(self._holder_active),
                  'pending_source_module_lookups': len(self._module_pending),
                  'host_failure': failure if failure in failures else None if failure is None else 'unknown',
                  'wait_error_status': 'diagnostic-only-stale-or-undefined-for-timeout' if row.get('wait_result') == 258 else 'diagnostic-only'}
        for name in ('source_completed', 'joined', 'signaled', 'handle_closed', 'source_handle_closed'):
            value = row.get(name)
            result[name] = value if type(value) is bool else None
        for name in ('wait_result', 'wait_error'):
            value = row.get(name)
            result[name] = value if type(value) is int and 0 <= value < 1 << 32 else None
        return tuple(result.items())

    def snapshot(self):
        self._check_owner()
        return {'closed': self._closed, 'owner_active': self._active_owner, 'draining': self._draining,
                'threads': [dict({key: value for key, value in row.items() if not key.startswith('_')},
                                 ordinal=index, role=row.get('_kind') if row.get('_kind') in ('notification', 'secondary', 'heartbeat') else 'bootstrap' if row.get('_diagnostic_role') == 'bootstrap' else 'unknown')
                            for index, row in enumerate(self._threads)],
                'timeout_ms': self._timeout_ms, 'execution_locked': self._execution.locked(),
                'wait_failure': None if self._wait_failure_details is None else dict(self._wait_failure_details),
                'failure_type': None if self._failure is None else type(self._failure).__name__,
                'retained_crt_domains': len(self._crt_domains), 'closing': self._closing,
                'holder_fls': {'slot_allocated': self._holder_slot is not None,
                    'pending_thread_ids': tuple(sorted(set(self._holder_values) | self._holder_active)),
                    'callbacks_active': len(self._holder_active),
                    'failure_type': None if self._holder_failure is None else type(self._holder_failure).__name__,
                    'records': tuple(self._holder_records)},
                'pending_source_module_lookups': len(self._module_pending),
                'condition_wakes': tuple(getattr(self, '_wake_records', ())),
                'worker_bridge': None if self._worker_bridge is None else {'close_status': self._worker_bridge.close_status}}
