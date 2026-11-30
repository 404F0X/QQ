"""Source WIO MODEL: fake OS boundaries only, no native Windows file APIs."""
import ctypes
import hashlib
import inspect
from pathlib import Path
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch, Mock

import test_provider_cache_upper_delete as allocator_fixture
from qq_nt_replica import primary_device_cache as cache
from qq_nt_replica import primary_windows_signer as windows
from qq_nt_replica.errors import InputError
from qq_nt_replica.primary_custom_allocator import dispose_model_allocator
from qq_nt_replica.primary_logger import _String
from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
from qq_nt_replica.primary_windows_device_files import WindowsDeviceFileObservations
from qq_nt_replica.primary_windows_worker_observations import WindowsWorkerObservations
from qq_nt_replica.primary_windows_threads import WindowsSDKThreadService
from qq_nt_replica.primary_worker import WorkerObservations
from qq_nt_replica.primary_worker_consumer import _invoke


def wide(text):
    return text.encode('utf-16-le', 'surrogatepass')


def pointer_wide(pointer):
    address = ctypes.cast(pointer, ctypes.c_void_p).value
    output = b''
    for offset in range(0, 1040, 2):
        unit = ctypes.string_at(address + offset, 2)
        output += unit
        if unit == bytes(2):
            return output
    raise AssertionError('MODEL WCHAR buffer has no terminator')


class FakeCacheOS:
    """Independent same-shape kernel/shlwapi boundary, deliberately no real IO."""
    def __init__(self):
        self.calls = []
        self.validated = []
        self.exists = [1, 1, 1]
        self.handle = 0x1234567887654321
        self.error = 5
        self.size = 16
        self.read = (1, b'', 0)
        self.write_result = 1
        self.write_count = None
        self.close_result = 1
        self.close_raises = False
        self.flush_result = 1
        self.reject_links = False
        self.conversion = b'MODEL-ACP-filename\0'
        self.conversion_failure = False
        self.conversion_output_failure = False

    def validate_cache_path(self, raw):
        self.validated.append(raw)
        if self.reject_links:
            raise PrimarySemanticUnavailable('MODEL reparse point')

    def last_error(self):
        return self.error

    def PathFileExistsW(self, path):
        self.calls.append(('PathFileExistsW', pointer_wide(path)))
        return self.exists.pop(0)

    def CreateDirectoryW(self, path, attributes):
        self.calls.append(('CreateDirectoryW', pointer_wide(path), attributes))
        return 1

    def CreateFileW(self, path, access, share, attributes, disposition, flags, template):
        self.calls.append(('CreateFileW', pointer_wide(path), access, share, attributes, disposition, flags, template))
        return self.handle

    def GetFileSize(self, handle, high):
        self.calls.append(('GetFileSize', handle, high))
        return self.size

    def ReadFile(self, handle, output, count, actual, overlap):
        self.calls.append(('ReadFile', handle, count, overlap))
        result, data, number = self.read
        ctypes.memmove(output, data, min(count, len(data)))
        ctypes.cast(actual, ctypes.POINTER(ctypes.c_uint32))[0] = number
        return result

    def WriteFile(self, handle, buffer, count, actual, overlap):
        self.calls.append(('WriteFile', handle, ctypes.string_at(buffer, count), overlap))
        ctypes.cast(actual, ctypes.POINTER(ctypes.c_uint32))[0] = count if self.write_count is None else self.write_count
        return self.write_result

    def FlushFileBuffers(self, handle):
        self.calls.append(('FlushFileBuffers', handle))
        return self.flush_result

    def CloseHandle(self, handle):
        self.calls.append(('CloseHandle', handle))
        if self.close_raises:
            raise OSError('MODEL close completion unknown')
        return self.close_result

    def WideCharToMultiByte(self, cp, flags, source, count, output, capacity, default, used):
        self.calls.append(('WideCharToMultiByte', cp, flags, pointer_wide(source), count, bool(output), capacity, default, used))
        if self.conversion_failure or output is not None and self.conversion_output_failure:
            return 0
        if output is not None:
            ctypes.memmove(output, self.conversion, min(capacity, len(self.conversion)))
        return len(self.conversion)


class SourceCacheWIO(unittest.TestCase):
    def fixture(self, allow=False, folder='C:\\Users\\目录😀\ud800'):
        runtime, registrar = allocator_fixture.CacheUpperDelete().fixture()
        self.addCleanup(dispose_model_allocator, runtime)
        runtime.memory.store(runtime.image_base + 0x6749CC0, 0x24, 8, source='MODEL options')
        runtime.memory.store(runtime.image_base + 0x6D8E630, 0, 4, source='MODEL locale')
        backend = FakeCacheOS()
        observed = []
        def fallback(name, args):
            observed.append((name, args))
            if name == 'SHGetFolderPathW':
                return name, args, 0, wide(folder) + bytes(2)
            if name == 'Sleep':
                raise AssertionError('MODEL Sleep must use actual worker wrapper')
            raise AssertionError('MODEL unexpected fallback ' + name)
        files = WindowsDeviceFileObservations(Path(__file__).parent, fallback,
            cache_backend=backend, allow_source_cache_write=allow)
        class WorkerOS:
            last_error = 0
            def request(self, name, args):
                if name != 'Sleep':
                    raise AssertionError('MODEL unexpected worker OS ' + name)
                observed.append((name, args))
                return None, None
        worker = WindowsWorkerObservations(WorkerObservations(fallback), backend=WorkerOS())
        files._fallback = worker
        self.addCleanup(worker.close)
        self.addCleanup(files.close)
        # Actual outer service routing with a dormant client owner: cache Sleep
        # must reach the worker rather than enter client CRT/lease handling.
        service = object.__new__(WindowsSDKThreadService)
        service._runtime = runtime
        service._threads, service._secondary, service._holder_errors = [], [], {}
        runtime._primary_client_configuration_owner = object()
        runtime.worker_observations = service.observations(files)
        destination = runtime._operator_new(24)
        runtime.memory.write(destination, bytes(24), source='MODEL destination')
        def free():
            cache._WideString.read(runtime, destination).destroy()
            runtime._free_allocation(destination)
        self.addCleanup(free)
        return runtime, backend, files, destination, observed, wide(folder + '\\Tencent\\libsdk\\')

    def filename(self, runtime, destination):
        return _invoke(runtime, 0x35F7FE0, 0, destination)

    def test_same_query_full_utf16_and_separate_w_handle(self):
        r, os_model, files, dest, observed, directory = self.fixture()
        self.assertEqual(self.filename(r, dest), 1)
        filename = directory + wide('Seconfig.dat') + bytes(2)
        self.assertEqual(cache._WideString.read(r, dest).value() + bytes(2), filename)
        self.assertEqual(observed, [('SHGetFolderPathW', (0, 26, 0, 0, 260))])
        self.assertEqual(os_model.calls, [('PathFileExistsW', directory + bytes(2)), ('PathFileExistsW', filename)])
        self.assertEqual(files.pending_handles, ())

    def test_ordinary_query_does_not_create_scope_and_direct_w_calls_rejected(self):
        r, backend, files, dest, observed, directory = self.fixture()
        files.take(r, 'SHGetFolderPathW', (0, 26, 0, 0, 260))
        self.assertIsNone(files._cache_scope)
        for name, args in (('PathFileExistsW', (directory + bytes(2),)),
                           ('CreateFileW', (directory + wide('Seconfig.dat') + bytes(2), 0x80000000, 1, 0, 3, 0x80, 0))):
            with self.assertRaisesRegex(InputError, 'original runtime/callee/import'):
                files.take(r, name, args)
        self.assertEqual(backend.calls, [])

    def test_failed_or_nonprefix_folder_effects_cannot_reuse_old_scope(self):
        for result, raw in ((0x80004005, b''), (0, wide('C:\\MODEL') + bytes(4)),
                            (1, wide('C:\\MODEL') + bytes(2))):
            r, backend, files, dest, observed, directory = self.fixture()
            self.filename(r, dest)
            prior = list(backend.calls)
            files._fallback = WorkerObservations(lambda name, args: (name, args, result, raw))
            if result & 0x80000000:
                self.assertEqual(self.filename(r, dest), 0)
            else:
                with self.assertRaisesRegex(InputError, 'first terminated provider prefix'):
                    self.filename(r, dest)
            self.assertIsNone(files._cache_scope)
            self.assertEqual(backend.calls, prior)

    def test_default_deny_mkdir_and_create_always_before_mutating_os_call(self):
        for exists in ([0], [1, 0]):
            with self.subTest(exists=exists):
                r, backend, files, dest, observed, directory = self.fixture()
                backend.exists = list(exists)
                def serialize(runtime, manager, pointer):
                    _String.construct(runtime, b'<root />\n').write_to(pointer)
                    return 1
                with patch.object(cache, 'serialize', side_effect=serialize):
                    with self.assertRaisesRegex(InputError, 'allow_source_cache_write=True'):
                        self.filename(r, dest)
                self.assertTrue(all(row[0] == 'PathFileExistsW' for row in backend.calls))
                self.assertEqual(files.pending_handles, ())

    def test_source_missing_file_serializes_md5_ciphertext_then_flush_close(self):
        r, backend, files, dest, observed, directory = self.fixture(allow=True)
        backend.exists = [0, 0]
        def serialize(runtime, manager, pointer):
            _String.construct(runtime, b'<root />\n').write_to(pointer)
            return 1
        with patch.object(cache, 'serialize', side_effect=serialize), patch.object(cache, '_log'):
            self.assertEqual(self.filename(r, dest), 1)
        calls = backend.calls
        self.assertEqual([row[0] for row in calls], ['PathFileExistsW', 'CreateDirectoryW', 'PathFileExistsW',
            'CreateFileW', 'WriteFile', 'WriteFile', 'FlushFileBuffers', 'CloseHandle'])
        self.assertEqual(calls[3][2:], (0x40000000, 2, None, 2, 0x80, None))
        self.assertEqual(calls[4][2], hashlib.md5(calls[5][2]).digest())
        self.assertNotEqual(calls[5][2], b'<root />\n')
        self.assertEqual(files.pending_handles, ())

    def test_short_write_and_failure_not_padded_or_reported_success(self):
        for result, count in ((1, 7), (0, 0)):
            with self.subTest(result=result, count=count):
                r, backend, files, dest, observed, directory = self.fixture(allow=True)
                self.filename(r, dest)
                value = _String.construct(r, b'explicit MODEL XML')
                pointer = r._operator_new(24)
                value.write_to(pointer)
                backend.write_result, backend.write_count = result, count
                try:
                    with patch.object(cache, '_log'):
                        self.assertEqual(_invoke(r, 0x35F8E10, 0, dest, pointer), 0)
                    rows = [row for row in files.records if row['api'] == 'WriteFile']
                    self.assertEqual([(row['result'], row['count']) for row in rows], [(result, count)])
                    self.assertNotIn('FlushFileBuffers', [row[0] for row in backend.calls])
                    self.assertEqual(files.pending_handles, ())
                finally:
                    value.destroy();r._free_allocation(pointer)

    def test_read_short_eof_and_failure_counts_preserved_and_closed(self):
        for result, data, number in ((1, b'12345678', 8), (1, b'', 0), (0, b'', 0)):
            with self.subTest(result=result, count=number):
                r, backend, files, dest, observed, directory = self.fixture()
                backend.read = (result, data, number)
                with patch.object(cache, '_log'):
                    self.assertEqual(_invoke(r, 0x35F55D0, 0, dest), 0)
                row = next(row for row in files.records if row['api'] == 'ReadFile')
                self.assertEqual((row['result'], row['count']), (result, number))
                self.assertEqual(files.pending_handles, ())
                self.assertEqual([row[0] for row in backend.calls][-1], 'CloseHandle')

    def test_failed_or_oversized_read_output_remains_unsupported_and_cleanup_closes(self):
        for result, number in ((0, 2), (1, 17)):
            r, backend, files, dest, observed, directory = self.fixture()
            backend.read = (result, b'xx', number)
            with patch.object(cache, '_log'), self.assertRaisesRegex(PrimarySemanticUnavailable, 'no proven valid'):
                _invoke(r, 0x35F55D0, 0, dest)
            self.assertEqual(files.pending_handles, (('cache-file', backend.handle),))
            files.close()
            self.assertEqual(files.pending_handles, ())
            self.assertEqual(sum(row[0] == 'CloseHandle' for row in backend.calls), 1)

    def test_failed_close_retains_debt_and_is_never_retried(self):
        for raises in (False, True):
            r, backend, files, dest, observed, directory = self.fixture()
            backend.close_result, backend.close_raises = 0, raises
            with patch.object(cache, '_log'):
                if raises:
                    with self.assertRaisesRegex(OSError, 'MODEL close'):
                        _invoke(r, 0x35F55D0, 0, dest)
                else:
                    self.assertEqual(_invoke(r, 0x35F55D0, 0, dest), 0)
            files.close();files.close()
            self.assertEqual(files.pending_handles, (('cache-file', backend.handle),))
            self.assertEqual(sum(row[0] == 'CloseHandle' for row in backend.calls), 1)
            self.assertTrue(any(row.get('status') == 'unresolved_prior_release' for row in files.cleanup_records))

    def test_foreign_path_handle_context_and_link_rejection(self):
        r, backend, files, dest, observed, directory = self.fixture()
        self.filename(r, dest)
        for raw in (wide('D:\\foreign\\Seconfig.dat') + bytes(2), directory + b'X\0\0\0'):
            with self.assertRaisesRegex(InputError, 'exact queried'):
                files._cache_path(r, raw)
        with self.assertRaisesRegex(InputError, 'own acquired'):
            files._handle('cache-file', 777)
        backend.reject_links = True
        with self.assertRaisesRegex(PrimarySemanticUnavailable, 'reparse'):
            files._cache_path(r, directory + bytes(2))
        r.memory.store(r.image_base + 0x6749CC0, 4, 8, source='MODEL changed context')
        with self.assertRaisesRegex(InputError, 'unchanged same-query'):
            files._cache_path(r, directory + bytes(2))

    def test_ansi_record_abi_and_cache_handle_separation(self):
        r, backend, files, dest, observed, directory = self.fixture()
        class ANSI:
            def ReadFile(self, handle, buffer, count, actual, overlap):
                ctypes.memmove(buffer, b'A' * count, count)
                ctypes.cast(actual, ctypes.POINTER(ctypes.c_uint32))[0] = count
                return 1
            def last_error(self):return 0
            def CloseHandle(self, handle):return 1
        files._backend = ANSI()
        r._device_core_active = True
        for handle, role, count in ((1, 'profile', 50), (2, 'checkpoint', 1028)):
            files._acquired('file', handle, role, 0x80000000)
            self.assertEqual(files.take(r, 'ReadFile', (handle, count)), (1, (b'A' * count, count)))
        with self.assertRaisesRegex(InputError, 'own acquired'):
            files._handle('cache-file', 1)
        self.assertEqual(backend.calls, [])

    def test_signer_permission_public_default_and_constructor_state(self):
        self.assertIs(inspect.signature(windows.open_windows_signer).parameters['allow_source_cache_write'].default, False)
        owner = object.__new__(windows.WindowsSigner)
        owner._initialize(Path(__file__).parent, b'MODEL', None)
        self.assertIs(owner._allow_source_cache_write, False)
        with self.assertRaisesRegex(InputError, 'SOURCE_CACHE_WRITE_OPT_IN_BOOL'):
            windows.open_windows_signer(bridge_path='unused', storage_root='unused',
                host_profile_string=b'MODEL', allow_source_cache_write=1)

    def test_invalid_open_retries_real_failure_and_sleep_without_acquisition(self):
        r, backend, files, dest, observed, directory = self.fixture()
        backend.handle = (1 << 64) - 1
        with patch.object(cache, '_log'):
            self.assertEqual(_invoke(r, 0x35F55D0, 0, dest), 0)
        self.assertEqual(sum(row[0] == 'CreateFileW' for row in backend.calls), 10)
        self.assertEqual([args for name, args in observed if name == 'Sleep'], [(1,)] * 10)
        self.assertEqual(files.pending_handles, ())
        self.assertNotIn('CloseHandle', [row[0] for row in backend.calls])
        errors = [row['result'] for row in files.records if row['api'] == 'GetLastError']
        self.assertEqual(errors, [5] * 10)
        self.assertEqual([(row['result']) for row in files.records if row['api'] == 'Sleep'], [None] * 10)

    def test_acp_two_phase_exact_filename_count_nul_and_failed_outputs(self):
        r, backend, files, dest, observed, directory = self.fixture()
        with patch.object(cache, '_log'):
            self.assertEqual(_invoke(r, 0x35F55D0, 0, dest), 0)
        converted = [row for row in backend.calls if row[0] == 'WideCharToMultiByte']
        filename = directory + wide('Seconfig.dat') + bytes(2)
        self.assertEqual(converted, [('WideCharToMultiByte', 0, 0, filename, -1, False, 0, None, None),
            ('WideCharToMultiByte', 0, 0, filename, -1, True, len(backend.conversion), None, None)])
        for failure in ('size', 'output', 'nul'):
            with self.subTest(failure=failure):
                r, backend, files, dest, observed, directory = self.fixture()
                if failure == 'size':backend.conversion_failure = True
                elif failure == 'output':backend.conversion_output_failure = True
                else:backend.conversion = b'no terminator'
                with patch.object(cache, '_log'):
                    if failure == 'size':
                        self.assertEqual(_invoke(r, 0x35F55D0, 0, dest), 0)
                        self.assertEqual(next(row['result'] for row in files.records if row['api'] == 'WideCharToMultiByte'), 0)
                    else:
                        with self.assertRaisesRegex(PrimarySemanticUnavailable, 'proven successful terminated'):
                            _invoke(r, 0x35F55D0, 0, dest)
                        self.assertNotIn('CreateFileW', [row[0] for row in backend.calls])

    def test_client_sleep_caller_is_still_routed_and_missing_owner_rejected(self):
        from qq_nt_replica.primary_client_configuration import _host
        r, backend, files, dest, observed, directory = self.fixture()
        service = r.worker_observations.service
        import os
        service._owner = (os.getpid(), 0)
        # Real _host frame selects _client_sleep even for a broken owner. It
        # must fail validation instead of borrowing the worker's Sleep port.
        r._primary_client_configuration_owner = None
        for argument in (1, -1):
            with self.assertRaises((InputError, PrimarySemanticUnavailable)):
                _host(r, 'Sleep', argument)
        self.assertFalse(any(name == 'Sleep' for name, args in observed))

    def test_actual_client_sleep_uses_its_lease_and_rejects_bad_argument(self):
        from contextlib import contextmanager
        import os
        import threading
        from qq_nt_replica.primary_client_configuration import _host
        r, backend, files, dest, observed, directory = self.fixture()
        service = r.worker_observations.service
        tid = threading.get_native_id()
        service._owner = (os.getpid(), tid)
        service._crt_domains = {tid: {'owner_state': {'MODEL': 'owner'}}}
        service._execution = threading.Lock()
        service._execution.acquire()
        self.addCleanup(lambda: service._execution.release() if service._execution.locked() else None)
        service._execution_tid = tid
        owner = NS(service=service, row={'state': 'running'}, image=NS(debts=[]))
        events = []
        @contextmanager
        def suspended():
            events.append('suspend')
            yield
            events.append('resume')
        lease = NS(suspend=suspended)
        service._registrar = NS(current_lease=lambda: lease)
        # Explicit CRT/lease/OS inputs, while _host, routing, argument checks,
        # execution lock release/reacquire and _client_sleep are actual bodies.
        service._save_domain = lambda: {'MODEL': 'client'}
        service._restore_domain = lambda state: None
        service._validate_execution_domain = lambda: None
        def sleep(milliseconds):
            self.assertFalse(service._execution.locked())
            self.assertIsNone(service._execution_tid)
            events.append(milliseconds)
        service._kernel = NS(Sleep=sleep)
        with patch('qq_nt_replica.primary_client_configuration_scope.require_owner', return_value=owner):
            for argument in (-1, True):
                with self.assertRaisesRegex(InputError, 'DWORD duration'):
                    _host(r, 'Sleep', argument)
            self.assertEqual(events, [])
            self.assertIsNone(_host(r, 'Sleep', 1))
        self.assertEqual(events, ['suspend', 1, 'resume'])
        self.assertEqual(owner.row['state'], 'running')
        self.assertEqual(service._execution_tid, tid)
        self.assertTrue(service._execution.locked())
        self.assertFalse(any(name == 'Sleep' for name, args in observed))

    def test_size_and_flush_native_failure_remain_visible(self):
        r, backend, files, dest, observed, directory = self.fixture(allow=True)
        backend.size = 0xFFFFFFFF
        with patch.object(cache, '_log'):
            self.assertEqual(_invoke(r, 0x35F55D0, 0, dest), 0)
        self.assertEqual(next(row['result'] for row in files.records if row['api'] == 'GetFileSize'), 0xFFFFFFFF)
        self.assertNotIn('ReadFile', [row[0] for row in backend.calls])
        backend.exists = [1, 1]
        self.filename(r, dest)
        backend.flush_result = 0
        value = _String.construct(r, b'explicit MODEL XML')
        pointer = r._operator_new(24)
        value.write_to(pointer)
        try:
            # Source ignores FlushFileBuffers' BOOL. The OS observation preserves it.
            with patch.object(cache, '_log'):
                self.assertEqual(_invoke(r, 0x35F8E10, 0, dest, pointer), 1)
            self.assertEqual(next(row['result'] for row in files.records if row['api'] == 'FlushFileBuffers'), 0)
        finally:
            value.destroy();r._free_allocation(pointer)

    def test_runtime_and_thread_fences_and_backend_close_debt(self):
        r, backend, files, dest, observed, directory = self.fixture()
        self.filename(r, dest)
        with self.assertRaisesRegex(InputError, 'owning runtime'):
            files.take(NS(), 'SHGetFolderPathW', (0, 26, 0, 0, 260))
        with patch('qq_nt_replica.primary_windows_device_files.threading.get_native_id', return_value=-1):
            with self.assertRaisesRegex(InputError, 'owning process and thread'):
                files.take(r, 'SHGetFolderPathW', (0, 26, 0, 0, 260))
        backend.close = Mock(side_effect=OSError('MODEL DLL release failure'))
        with self.assertRaisesRegex(OSError, 'DLL release'):
            files.close()
        files.close()
        backend.close.assert_called_once_with()
        self.assertTrue(any(row.get('api') == 'cache_backend.close' and row.get('completion') == 'unknown'
                            for row in files.cleanup_records))

    def test_worker_permission_and_failed_file_domain_retained_with_first_cause(self):
        owner = object.__new__(windows.WindowsSigner)
        owner._initialize(Path(__file__).parent, b'MODEL', None)
        owner._allow_source_cache_write = True
        owner._threads = NS(observations=lambda value: value)
        owner._factory = NS(source=object())
        owner._signer = NS(runtime=object())
        names = ('WindowsCallerObservations', 'WindowsProviderObservations', 'WindowsWorkerObservations',
                 'WindowsDeviceFileObservations', 'WindowsDeviceProcessRecordObservations',
                 'WindowsDeviceHardwareObservations', 'WindowsSystemRecordObservations', 'WindowsWMIObservations')
        from contextlib import ExitStack
        with ExitStack() as stack:
            mocks = {name: stack.enter_context(patch.object(windows, name)) for name in names}
            files = mocks['WindowsDeviceFileObservations'].return_value
            files.pending_handles = (('cache-file', 42),)
            files.cleanup_records = []
            first = ValueError('MODEL first cause')
            with self.assertRaises(BaseExceptionGroup) as caught:
                with owner._worker_services():
                    raise first
            self.assertIs(caught.exception.exceptions[0], first)
            self.assertIs(owner._worker_files_pending[0][0], files)
            self.assertIs(mocks['WindowsDeviceFileObservations'].call_args.kwargs['allow_source_cache_write'], True)
            files.close.assert_called_once_with()


if __name__ == '__main__':
    unittest.main()
