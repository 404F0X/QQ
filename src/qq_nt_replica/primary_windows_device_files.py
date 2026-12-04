import ctypes
import _ctypes
import os
from pathlib import Path
import threading
import sys

from .errors import CapabilityUnavailable, InputError
from .primary_vm import PrimarySemanticUnavailable
from .primary_worker import WorkerObservations


_MASK = (1 << 64) - 1
_CACHE_COUNTS = {'PathFileExistsW': 1, 'CreateDirectoryW': 2, 'CreateFileW': 7,
                 'GetFileSize': 2, 'ReadFile': 3, 'WriteFile': 4,
                 'FlushFileBuffers': 1, 'CloseHandle': 1, 'GetLastError': 0,
                 'WideCharToMultiByte': 8, 'Sleep': 1}


class _WindowsCacheAPIs:
    """Separate WCHAR port; never changes the ANSI observation ABI."""
    def __init__(self):
        if os.name != 'nt' or ctypes.sizeof(ctypes.c_void_p) != 8:
            raise CapabilityUnavailable('source cache files require Windows x64')
        self.libraries = ()
        self._close_attempted = False
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        self.libraries = (kernel,)
        try:
            shell = ctypes.WinDLL('shlwapi', use_last_error=True)
        except BaseException:
            self.close()
            raise
        self.libraries += (shell,)
        p, u, b = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int32
        w, pu = ctypes.POINTER(ctypes.c_uint16), ctypes.POINTER(u)
        for library, name, result, arguments in (
                (shell, 'PathFileExistsW', b, (w,)),
                (kernel, 'CreateDirectoryW', b, (w, p)),
                (kernel, 'CreateFileW', p, (w, u, u, p, u, u, p)),
                (kernel, 'GetFileSize', u, (p, pu)),
                (kernel, 'ReadFile', b, (p, p, u, pu, p)),
                (kernel, 'WriteFile', b, (p, p, u, pu, p)),
                (kernel, 'FlushFileBuffers', b, (p,)),
                (kernel, 'WideCharToMultiByte', b, (u, u, w, b, p, b, p, p)),
                (kernel, 'CloseHandle', b, (p,))):
            function = getattr(library, name)
            function.restype, function.argtypes = result, arguments
            setattr(self, name, function)

    def close(self):
        if self._close_attempted:
            return
        self._close_attempted = True
        while self.libraries:
            _ctypes.FreeLibrary(self.libraries[-1]._handle)
            self.libraries = self.libraries[:-1]

    def last_error(self):
        return ctypes.get_last_error()

    def validate_cache_path(self, raw):
        text = raw[:-2].decode('utf-16-le', 'surrogatepass')
        candidate = Path(text)
        if (not candidate.is_absolute() or '..' in candidate.parts or
                text.startswith('\\\\') or ':' in text[2:]):
            raise PrimarySemanticUnavailable('source cache path is outside the supported local absolute path domain')
        # Match the existing physical port convention. Concurrent replacement of
        # ancestors is outside this path-based API's supported execution domain.
        for part in (candidate, *candidate.parents):
            try:
                status = part.lstat()
            except FileNotFoundError:
                continue
            if part.is_symlink() or getattr(status, 'st_file_attributes', 0) & 0x400:
                raise PrimarySemanticUnavailable('source cache paths cannot traverse reparse points')
_COUNTS = {'GetFileAttributesA': 1, 'CreateDirectoryA': 1, 'CreateFileA': 5,
           'GetFileSize': 1, 'ReadFile': 2, 'WriteFile': 2, 'CloseHandle': 1,
           'GetLastError': 0, 'CryptAcquireContextW': 4, 'CryptGenRandom': 2,
           'CryptReleaseContext': 2}


class _WindowsAPIs:
    def __init__(self):
        if os.name != 'nt' or ctypes.sizeof(ctypes.c_void_p) != 8:
            raise CapabilityUnavailable('device file observations require Windows x64')
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        advapi = ctypes.WinDLL('advapi32', use_last_error=True)
        p, u, b = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int32
        pu, pp = ctypes.POINTER(u), ctypes.POINTER(p)
        signatures = (
            (kernel, 'GetFileAttributesA', u, (ctypes.c_char_p,)),
            (kernel, 'CreateDirectoryA', b, (ctypes.c_char_p, p)),
            (kernel, 'CreateFileA', p, (ctypes.c_char_p, u, u, p, u, u, p)),
            (kernel, 'GetFileSize', u, (p, pu)),
            (kernel, 'ReadFile', b, (p, p, u, pu, p)),
            (kernel, 'WriteFile', b, (p, p, u, pu, p)),
            (kernel, 'CloseHandle', b, (p,)),
            (advapi, 'CryptAcquireContextW', b, (pp, ctypes.c_wchar_p, ctypes.c_wchar_p, u, u)),
            (advapi, 'CryptGenRandom', b, (p, u, p)),
            (advapi, 'CryptReleaseContext', b, (p, u)),
        )
        self.libraries = kernel, advapi
        for library, name, result, arguments in signatures:
            function = getattr(library, name)
            function.restype, function.argtypes = result, arguments
            setattr(self, name, function)

    def last_error(self):
        return ctypes.get_last_error()

    def decode_ansi(self, raw):
        text = raw.decode('mbcs', 'strict')
        if text.encode('mbcs', 'strict') != raw:
            raise InputError('device path is not an exact Windows ACP roundtrip')
        return text


def _integer(value, width=32):
    value = getattr(value, 'value', value)
    if type(value) is not int:
        raise InputError('device API requires an integer native result')
    return value & ((1 << width) - 1)


class WindowsDeviceFileObservations(WorkerObservations):
    def __init__(self, storage_root, fallback, *, backend=None, cache_backend=None,
                 allow_source_cache_write=False):
        if type(allow_source_cache_write) is not bool:
            raise InputError('source cache write permission requires an explicit boolean')
        root = Path(storage_root)
        if not root.is_absolute() or not root.is_dir():
            raise InputError('device storage requires an existing absolute owned parent')
        if root.is_symlink() or getattr(root.lstat(), 'st_file_attributes', 0) & 0x400:
            raise InputError('device storage parent cannot be a reparse point')
        self.root = root.resolve(strict=True)
        self.directory = self.root / 'xfolder'
        self._paths = {self.directory: 'directory', self.directory / 'checkpoint.dat': 'checkpoint',
                       self.directory / 'profile.dat2': 'profile'}
        self._backend = backend
        self._cache_backend = cache_backend
        self._allow_source_cache_write = allow_source_cache_write
        self._cache_scope = None
        self._fallback = WorkerObservations(fallback) if callable(fallback) else fallback
        if self._fallback is not None and not isinstance(self._fallback, WorkerObservations):
            raise InputError('device fallback requires WorkerObservations')
        self._runtime = None
        self._identity = (os.getpid(), threading.get_native_id())
        self._closed = False
        self._request_active = False
        self._close_requested = False
        self._handles = {}
        self._last_error = None
        self.records = []
        self.cleanup_records = []

    @property
    def pending_handles(self):
        return tuple(self._handles)

    def _check(self, runtime):
        if self._closed or self._identity != (os.getpid(), threading.get_native_id()):
            raise InputError('device observations require their live owning process and thread')
        if self._runtime is None:
            self._runtime = runtime
        elif self._runtime is not runtime:
            raise InputError('device observations require their owning runtime')

    def _api(self):
        if self._backend is None:
            self._backend = _WindowsAPIs()
        return self._backend

    def _call(self, name, *args, width=32):
        api = self._api()
        try:
            value = getattr(api, name)(*args)
            error = api.last_error()
            self._last_error = _integer(error)
            return _integer(value, width)
        except BaseException as error:
            if name in ('CreateFileA', 'CryptAcquireContextW'):
                self.cleanup_records.append({'api': name, 'completion': 'unknown', 'error': type(error).__name__})
            raise

    def _cache_api(self):
        if self._cache_backend is None:
            self._cache_backend = _WindowsCacheAPIs()
        return self._cache_backend

    def _cache_call(self, name, *args, width=32):
        api = self._cache_api()
        if name in ('PathFileExistsW', 'CreateDirectoryW', 'CreateFileW'):
            buffer = ctypes.create_string_buffer(args[0], len(args[0]))
            args = (ctypes.cast(buffer, ctypes.POINTER(ctypes.c_uint16)), *args[1:])
        try:
            value = getattr(api, name)(*args)
            self._last_error = _integer(api.last_error())
            # ctypes maps a native NULL HANDLE to None, not integer zero.
            if name == 'CreateFileW' and value is None:
                value = 0
            return _integer(value, width)
        except BaseException as error:
            if name == 'CreateFileW':
                self.cleanup_records.append({'api': name, 'completion': 'unknown', 'error': type(error).__name__})
            raise

    def _cache_origin(self, runtime, name, arguments):
        from . import primary_device_cache as cache
        from .primary_sign import PrimaryRuntime
        frame = sys._getframe(1)
        observed = source = entry = False
        callers = ((cache._folder,) if name == 'SHGetFolderPathW' else
                   (cache._wide_to_ansi,) if name == 'WideCharToMultiByte' else
                   (cache.cache_filename, cache.read_file, cache.write_file))
        try:
            while frame is not None:
                if frame.f_code is cache._observe.__code__:
                    observed = (frame.f_locals.get('runtime') is runtime and
                                frame.f_locals.get('name') == name and
                                frame.f_locals.get('arguments') == arguments)
                if frame.f_code in tuple(function.__code__ for function in callers):
                    source = frame.f_locals.get('runtime') is runtime
                if frame.f_code is PrimaryRuntime.invoke.__code__:
                    entry = frame.f_locals.get('self') is runtime
                    break
                frame = frame.f_back
        finally:
            del frame
        if not (observed and source and entry):
            return False
        from .primary_device_collector import _IMPORTS as conversion_imports
        expected = runtime.worker_imports.get(name)
        if expected is None or runtime.memory.load(runtime.image_base + (cache._IMPORTS | conversion_imports)[name], 8) != expected:
            raise InputError('source cache API lost its actual import binding')
        return True

    def _capture_cache_folder(self, runtime, arguments):
        from .primary_device_cache import _cache_format_context, _project_cache_folder
        from .primary_device_collector import _terminated
        self._cache_scope = None
        if type(arguments) is not tuple or arguments != (0, 26, 0, 0, 260) or any(type(x) is not int for x in arguments):
            raise InputError('source cache folder requires its exact APPDATA query')
        if self._fallback is None:
            raise PrimarySemanticUnavailable('source cache folder requires its actual provider fallback')
        result, raw = self._fallback.take(runtime, 'SHGetFolderPathW', arguments)
        if type(result) is not int or not 0 <= result <= 0xFFFFFFFF:
            raise InputError('source cache folder requires an HRESULT32')
        if type(raw) is not bytes or len(raw) > 520 or len(raw) & 1:
            raise InputError('source cache folder requires bounded UTF16 provider effects')
        end = next((offset for offset in range(0, len(raw), 2) if raw[offset:offset + 2] == b'\0\0'), None)
        if (raw if result & 0x80000000 else end is None or end != len(raw) - 2 or result == 1 and end != 0):
            raise InputError('source cache folder requires the actual first terminated provider prefix')
        context = None if result & 0x80000000 else _cache_format_context(runtime)
        folder, success = _project_cache_folder(result, raw, context)
        if success:
            suffix = _terminated(runtime, runtime.image_base + 0x4903FEC, 2)
            if suffix != 'Seconfig.dat\0'.encode('utf-16-le'):
                raise PrimarySemanticUnavailable('source cache filename differs from its fixed image')
            self._cache_scope = (context, folder + b'\0\0', folder + suffix)
        return result, raw

    def _cache_path(self, runtime, raw):
        from .primary_device_cache import _cache_format_context
        from .primary_device_collector import _terminated
        scope = self._cache_scope
        if scope is None or _cache_format_context(runtime) != scope[0] or _terminated(
                runtime, runtime.image_base + 0x4903FEC, 2) != 'Seconfig.dat\0'.encode('utf-16-le'):
            raise InputError('source cache path lacks its unchanged same-query formatting scope')
        if type(raw) is not bytes or raw not in scope[1:]:
            raise InputError('source cache path differs from its exact queried directory/file')
        self._cache_api().validate_cache_path(raw)
        return 'cache-directory' if raw == scope[1] else 'cache-file'

    def _cache_write_permission(self):
        if not self._allow_source_cache_write:
            raise InputError('source AppData cache mkdir/create/truncate/write requires allow_source_cache_write=True authorization')

    def _take_cache(self, runtime, name, args):
        if type(args) is not tuple or len(args) != _CACHE_COUNTS[name]:
            raise InputError('source cache API requires its canonical W argument tuple: ' + name)
        if name == 'Sleep':
            if args != (1,) or type(args[0]) is not int or self._fallback is None:
                raise InputError('source cache sleep requires its original one millisecond worker service')
            result, effects = self._fallback.take(runtime, name, args)
            if result is not None or effects is not None:
                raise InputError('source cache sleep requires the worker void result and no output effects')
            return self._record(runtime, name, result, b'')
        if name == 'WideCharToMultiByte':
            cp, flags, raw, count, destination, capacity, default, used = args
            if (any(type(x) is not int for x in (cp, flags, count, capacity, default, used)) or
                    (cp, flags, count, default, used) != (0, 0, -1, 0, 0) or
                    type(destination) is not bool or not 0 <= capacity <= 1 << 20 or destination != bool(capacity)):
                raise InputError('source cache conversion requires its exact ACP filename ABI')
            if self._cache_path(runtime, raw) != 'cache-file':
                raise InputError('source cache conversion requires its exact filename')
            source = ctypes.create_string_buffer(raw, len(raw))
            output = ctypes.create_string_buffer(capacity) if destination else None
            result = self._cache_call(name, 0, 0, ctypes.cast(source, ctypes.POINTER(ctypes.c_uint16)),
                                      -1, output, capacity, None, None)
            if result > (capacity if destination else 1 << 20) or result & 0x80000000:
                raise PrimarySemanticUnavailable('source cache conversion result exceeds its output capacity')
            if destination and (not result or output.raw[result - 1:result] != b'\0' or b'\0' in output.raw[:result - 1]):
                self._record(runtime, name, result, None)
                raise PrimarySemanticUnavailable('source cache conversion lacks proven successful terminated output')
            return self._record(runtime, name, result, output.raw[:result] if destination else b'')
        if name == 'GetLastError':
            if self._last_error is None:
                raise PrimarySemanticUnavailable('source cache has no immediate last-error observation')
            return self._record(runtime, name, self._last_error, b'')
        if name in ('PathFileExistsW', 'CreateDirectoryW', 'CreateFileW'):
            if name == 'CreateDirectoryW' or name == 'CreateFileW' and args[1] == 0x40000000:
                self._cache_write_permission()
            role = self._cache_path(runtime, args[0])
            if name == 'PathFileExistsW':
                return self._record(runtime, name, self._cache_call(name, args[0]), b'', role=role)
            if name == 'CreateDirectoryW':
                if role != 'cache-directory' or type(args[1]) is not int or args[1] != 0:
                    raise InputError('source cache mkdir requires its exact directory and NULL attributes')
                return self._record(runtime, name, self._cache_call(name, args[0], None), b'', role=role)
            if role != 'cache-file' or any(type(x) is not int for x in args[1:]) or args[1:] not in (
                    (0x80000000, 1, 0, 3, 0x80, 0), (0x40000000, 2, 0, 2, 0x80, 0)):
                raise InputError('source cache open differs from its exact W file modes')
            value = self._cache_call(name, args[0], args[1], args[2], None, args[4], args[5], None, width=64)
            if value != _MASK:
                self._acquired('cache-file', value, role, args[1])
            return self._record(runtime, name, value, b'', role=role)
        state = self._handle('cache-file', args[0])
        if name == 'CloseHandle':
            return self._release(runtime, name, 'cache-file', args[0])
        if name == 'GetFileSize':
            if type(args[1]) is not int or args[1] != 0:
                raise InputError('source cache size requires a NULL high DWORD output')
            return self._record(runtime, name, self._cache_call(name, args[0], None), b'', role=state['role'])
        if name == 'FlushFileBuffers':
            self._cache_write_permission()
            if state['access'] != 0x40000000:
                raise InputError('source cache flush requires its write handle')
            return self._record(runtime, name, self._cache_call(name, args[0]), b'', role=state['role'])
        if name == 'ReadFile':
            count = args[1]
            if (type(count) is not int or not 0 <= count <= 1 << 20 or
                    type(args[2]) is not int or args[2] != 0 or state['access'] != 0x80000000):
                raise InputError('source cache read requires bounded count, NULL overlap and its read handle')
            buffer = ctypes.create_string_buffer(count)
        else:
            self._cache_write_permission()
            count = args[2]
            if (type(args[1]) is not bytes or type(count) is not int or count != len(args[1]) or
                    not 0 <= count <= 1 << 20 or type(args[3]) is not int or args[3] != 0 or state['access'] != 0x40000000):
                raise InputError('source cache write requires exact payload/count, NULL overlap and its write handle')
            buffer = ctypes.create_string_buffer(args[1], count)
        actual = ctypes.c_uint32()
        result = self._cache_call(name, args[0], buffer, count, ctypes.byref(actual), None)
        if actual.value > count or not result and actual.value:
            self._record(runtime, name, result, None, count=actual.value, role=state['role'])
            raise PrimarySemanticUnavailable('source cache IO has no proven valid partial output span/count')
        effects = (buffer.raw[:actual.value], actual.value) if name == 'ReadFile' else actual.value.to_bytes(4, 'little')
        return self._record(runtime, name, result, effects, count=actual.value, role=state['role'])

    def _record(self, runtime, name, result, effects, *, count=0, role=None):
        row = {'api': name, 'result': result, 'last_error': self._last_error, 'count': count}
        if role is not None:
            row['role'] = role
        self.records.append(row)
        runtime.events.append(('windows.device_files', name, result, count, self._last_error))
        return result, effects

    def _path(self, raw):
        if not isinstance(raw, bytes) or not raw.endswith(b'\0') or b'\0' in raw[:-1]:
            raise InputError('device path requires one terminated ANSI string')
        try:
            text = self._api().decode_ansi(raw[:-1])
        except (UnicodeError, ValueError) as error:
            raise InputError('device path is not valid Windows ACP') from error
        candidate = Path(text)
        if (not candidate.is_absolute() or '..' in candidate.parts or
                text.startswith(('\\\\', '\\\\?')) or ':' in text[2:]):
            raise InputError('device path must stay inside its owned storage')
        canonical = candidate.resolve(strict=False)
        if canonical not in self._paths or candidate != canonical:
            raise InputError('device path is outside its exact owned file set')
        for part in (self.root, self.directory, canonical):
            try:
                status = part.lstat()
            except FileNotFoundError:
                continue
            if part.is_symlink() or getattr(status, 'st_file_attributes', 0) & 0x400:
                raise InputError('device paths cannot traverse reparse points')
        return self._paths[canonical]

    def _handle(self, kind, handle):
        if type(handle) is not int or (kind, handle) not in self._handles:
            raise InputError('device API requires its own acquired handle')
        state = self._handles[kind, handle]
        if state['release_attempted']:
            raise InputError('device handle has an unresolved release attempt')
        return state

    def _acquired(self, kind, handle, role=None, access=None):
        if not handle or handle == _MASK or (kind, handle) in self._handles:
            raise PrimarySemanticUnavailable('device API returned a null or duplicate successful handle')
        self._handles[kind, handle] = {'role': role, 'access': access, 'release_attempted': False}

    def take(self, runtime, name, arguments):
        if self._request_active:
            raise InputError('device observations cannot serve a reentrant request')
        self._request_active = True
        failed = False
        try:
            return self._take_request(runtime, name, arguments)
        except BaseException:
            failed = True
            raise
        finally:
            self._request_active = False
            if self._close_requested:
                self.close()
                if not failed:
                    raise InputError('device observations closed during an active request')

    def _take_request(self, runtime, name, arguments):
        self._check(runtime)
        if name == 'SHGetFolderPathW' and self._cache_origin(runtime, name, arguments):
            return self._capture_cache_folder(runtime, arguments)
        if name in _CACHE_COUNTS and self._cache_origin(runtime, name, arguments):
            return self._take_cache(runtime, name, arguments)
        if name in ('PathFileExistsW', 'CreateDirectoryW', 'CreateFileW', 'FlushFileBuffers'):
            raise InputError('source cache W API requires its original runtime/callee/import chain')
        active = bool(getattr(runtime, '_device_core_active', False))
        if name not in _COUNTS or name == 'GetLastError' and not active:
            if self._fallback is None:
                raise PrimarySemanticUnavailable('device observations have no fallback for ' + name)
            return self._fallback.take(runtime, name, arguments)
        if not active:
            raise InputError('device APIs require the active native device domain')
        if not isinstance(arguments, tuple) or len(arguments) != _COUNTS[name]:
            raise InputError('device API requires its canonical argument tuple: ' + name)
        args = arguments
        if name == 'GetLastError':
            if self._last_error is None:
                raise PrimarySemanticUnavailable('device domain has no immediate last-error observation')
            return self._record(runtime, name, self._last_error, b'')
        if name in ('GetFileAttributesA', 'CreateDirectoryA', 'CreateFileA'):
            role = self._path(args[0])
            if name == 'GetFileAttributesA':
                return self._record(runtime, name, self._call(name, args[0]), b'', role=role)
            if name == 'CreateDirectoryA':
                if role != 'directory':
                    raise InputError('device directory creation requires xfolder')
                return self._record(runtime, name, self._call(name, args[0], None), b'', role=role)
            expected = {(0x80000000, 1, 3, 2)}
            expected.add((0x40000000, 0, 1 if role == 'profile' else 2, 2))
            if role == 'directory' or args[1:] not in expected or any(type(value) is not int for value in args[1:]):
                raise InputError('device open arguments differ from source-owned file modes')
            value = self._call(name, args[0], args[1], args[2], None, args[3], args[4], None, width=64)
            if value != _MASK:
                self._acquired('file', value, role, args[1])
            return self._record(runtime, name, value, b'', role=role)
        if name in ('GetFileSize', 'ReadFile', 'WriteFile', 'CloseHandle'):
            state = self._handle('file', args[0])
            role = state['role']
            capacity = 50 if role == 'profile' else 1028
            if name == 'GetFileSize':
                return self._record(runtime, name, self._call(name, args[0], None), b'', role=role)
            if name == 'CloseHandle':
                return self._release(runtime, name, 'file', args[0])
            count = ctypes.c_uint32()
            if name == 'ReadFile':
                if type(args[1]) is not int or args[1] != capacity or state['access'] != 0x80000000:
                    raise InputError('device read requires its source record capacity and read handle')
                buffer = ctypes.create_string_buffer(capacity)
                result = self._call(name, args[0], buffer, capacity, ctypes.byref(count), None)
                if count.value > capacity:
                    self._record(runtime, name, result, None, count=count.value, role=role)
                    raise PrimarySemanticUnavailable('device ReadFile count exceeds its host buffer')
                if not result and count.value:
                    self._record(runtime, name, result, None, count=count.value, role=role)
                    raise PrimarySemanticUnavailable('failed device ReadFile has no proven valid partial output span')
                return self._record(runtime, name, result, (buffer.raw[:count.value], count.value), count=count.value, role=role)
            if not isinstance(args[1], bytes) or len(args[1]) != capacity or state['access'] != 0x40000000:
                raise InputError('device write requires its exact source record and write handle')
            buffer = ctypes.create_string_buffer(args[1], capacity)
            result = self._call(name, args[0], buffer, capacity, ctypes.byref(count), None)
            if count.value > capacity:
                self._record(runtime, name, result, None, count=count.value, role=role)
                raise PrimarySemanticUnavailable('device WriteFile count exceeds its input length')
            return self._record(runtime, name, result, count.value, count=count.value, role=role)
        if name == 'CryptAcquireContextW':
            if args != (0, 0, 1, 0xF0000040) or any(type(value) is not int for value in args):
                raise InputError('device entropy requires ephemeral verify-context silent acquisition')
            handle = ctypes.c_void_p()
            result = self._call(name, ctypes.byref(handle), None, None, 1, 0xF0000040)
            if result:
                self._acquired('provider', handle.value)
            effects = handle.value.to_bytes(8, 'little') if result else b''
            return self._record(runtime, name, result, effects)
        if name == 'CryptGenRandom':
            self._handle('provider', args[0])
            if type(args[1]) is not int or args[1] != 16:
                raise InputError('device entropy requests exactly sixteen bytes')
            buffer = ctypes.create_string_buffer(16)
            result = self._call(name, args[0], 16, buffer)
            return self._record(runtime, name, result, buffer.raw if result else b'', count=16 if result else 0)
        if name == 'CryptReleaseContext':
            if type(args[1]) is not int or args[1] != 0:
                raise InputError('device entropy release requires flags zero')
            self._handle('provider', args[0])
            return self._release(runtime, name, 'provider', args[0])
        raise InputError('unsupported owned device API')

    def _release(self, runtime, name, kind, handle):
        state = self._handles[kind, handle]
        state['release_attempted'] = True
        result = (self._cache_call(name, handle) if kind == 'cache-file' else
                  self._call(name, handle, 0) if kind == 'provider' else self._call(name, handle))
        if result:
            del self._handles[kind, handle]
        return self._record(runtime, name, result, b'')

    def close(self):
        if self._identity != (os.getpid(), threading.get_native_id()):
            raise InputError('device cleanup requires its owning process and thread')
        if self._request_active:
            self._close_requested = True
            return
        if self._closed:
            return
        self._closed = True
        for (kind, handle), state in tuple(self._handles.items()):
            if state['release_attempted']:
                self.cleanup_records.append({'kind': kind, 'status': 'unresolved_prior_release'})
                continue
            state['release_attempted'] = True
            name = 'CryptReleaseContext' if kind == 'provider' else 'CloseHandle'
            try:
                result = (self._cache_call(name, handle) if kind == 'cache-file' else
                          self._call(name, handle, 0) if kind == 'provider' else self._call(name, handle))
            except BaseException as error:
                self.cleanup_records.append({'kind': kind, 'error': type(error).__name__})
            else:
                self.cleanup_records.append({'kind': kind, 'result': result, 'last_error': self._last_error})
                if result:
                    del self._handles[kind, handle]
        if (not self._handles and not any(row.get('completion') == 'unknown' for row in self.cleanup_records)
                and self._cache_backend is not None):
            close = getattr(self._cache_backend, 'close', None)
            if close is not None:
                try:
                    close()
                except BaseException as error:
                    self.cleanup_records.append({'api': 'cache_backend.close', 'completion': 'unknown',
                                                 'error': type(error).__name__})
                    raise
