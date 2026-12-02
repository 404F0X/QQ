"""Finite native process-handle APIs; caller authority is supplied by source observer."""
import ctypes as C
import os
from .errors import InputError
from .primary_vm import PrimarySemanticUnavailable
from .primary_notification_process_handles import HandleAPIResult, ProcessQueryResult, ObjectQueryResult


class WindowsNotificationProcessHandlesBackend:
    def __init__(self):
        if os.name != 'nt' or C.sizeof(C.c_void_p) != 8:
            raise PrimarySemanticUnavailable('process handles require Windows AMD64')
        self.library = C.WinDLL('kernel32', use_last_error=True)
        self.functions = {}
        for name, restype, args in (
                ('GetModuleHandleW', C.c_void_p, (C.c_wchar_p,)),
                ('GetProcAddress', C.c_void_p, (C.c_void_p, C.c_char_p)),
                ('GetCurrentProcess', C.c_void_p, ())):
            fn = getattr(self.library, name)
            fn.restype, fn.argtypes = restype, args
            self.functions[name] = fn
        self.module = self.process_export = self.object_export = self.current_process = 0
        self.handles = set()
        self.name_handles = set()

    def api(self, request):
        name, args = request.name, request.arguments
        if name == 'GetModuleHandleW' and args == ('ntdll.dll',):
            self.process_export = self.object_export = self.current_process = 0
            self.handles.clear()
            self.name_handles.clear()
            self.module = int(self.functions[name](*args) or 0)
            return HandleAPIResult(self.module)
        if name == 'GetProcAddress' and self.module and len(args) == 2 and args[0] == self.module:
            if args[1] == 'NtQueryInformationProcess':
                self.process_export = int(self.functions[name](self.module, args[1].encode('ascii')) or 0)
                return HandleAPIResult(self.process_export)
            if args[1] == 'NtQueryObject':
                self.object_export = int(self.functions[name](self.module, args[1].encode('ascii')) or 0)
                return HandleAPIResult(self.object_export)
        if name == 'GetCurrentProcess' and not args and self.process_export and self.object_export:
            self.current_process = int(self.functions[name]() or 0) & ((1 << 64) - 1)
            return HandleAPIResult(self.current_process)
        raise InputError('process handles API differs from fixed source initialization')

    def _query(self, target, handle, information_class, request):
        if (type(request.size) is not int or not 0 <= request.size <= 0xFFFFFFFF or
                type(request.preimage) is not bytes or len(request.preimage) != request.size or
                type(request.returned_length) is not int or not 0 <= request.returned_length <= 0xFFFFFFFF):
            raise InputError('native query requires ULONG size/length and complete preimage')
        backing = C.create_string_buffer(request.preimage, max(1, request.size))
        returned = C.c_uint32(request.returned_length)
        status = self._call_query(target, handle, information_class, backing, request.size, C.byref(returned)) & 0xFFFFFFFF
        return status, returned.value, bytes(backing.raw[:request.size]), C.addressof(backing)

    def _call_query(self, target, handle, information_class, backing, size, returned):
        function = C.WINFUNCTYPE(C.c_int32, C.c_void_p, C.c_uint32, C.c_void_p,
                                C.c_uint32, C.POINTER(C.c_uint32))(target)
        return int(function(handle, information_class, backing, size, returned))

    def query_process(self, request):
        if (not self.process_export or request.target != self.process_export or
                not self.current_process or request.process != self.current_process or request.information_class != 0x33):
            raise InputError('process snapshot query is outside this resolved current process')
        status, returned, raw, address = self._query(self.process_export, self.current_process, 0x33, request)
        self.handles.clear()
        self.name_handles.clear()
        if status < 0x80000000:
            if len(raw) < 16:
                raise PrimarySemanticUnavailable('native process snapshot header is incomplete')
            count = int.from_bytes(raw[:8], 'little')
            if count > (len(raw) - 16) // 40:
                raise PrimarySemanticUnavailable('native process snapshot records are incomplete')
            self.handles.update(int.from_bytes(raw[16+i*40:24+i*40], 'little') for i in range(count))
        return ProcessQueryResult(status, returned, raw), raw, ()

    def query_object(self, request):
        if (not self.object_export or request.target != self.object_export or
                request.handle not in self.handles or request.information_class not in (1, 2)):
            raise InputError('object query requires a handle from this current process snapshot')
        if request.information_class == 1 and request.handle not in self.name_handles:
            raise InputError('object name query requires its consumed File or Directory type')
        status, returned, raw, address = self._query(self.object_export, request.handle, request.information_class, request)
        mapped = bytearray(raw)
        relocation = ()
        if status < 0x80000000:
            if len(raw) < 16:
                raise PrimarySemanticUnavailable('native object header is incomplete')
            length = (int.from_bytes(raw[:2], 'little') >> 1) * 2
            pointer = int.from_bytes(raw[8:16], 'little')
            if pointer:
                if length and not address <= pointer <= pointer + length <= address + request.size:
                    raise PrimarySemanticUnavailable('native object payload is outside query backing')
                if address <= pointer <= address + request.size:
                    guest = request.buffer + pointer - address
                    mapped[8:16] = guest.to_bytes(8, 'little')
                    relocation = (pointer, guest, length)
                else:
                    raise PrimarySemanticUnavailable('native object pointer cannot be relocated')
        if request.information_class == 2 and status < 0x80000000:
            self.name_handles.discard(request.handle)
            if relocation:
                offset = relocation[1] - request.buffer
                payload = bytes(mapped[offset:offset + relocation[2]])
                if payload in (b'F\0i\0l\0e\0', b'D\0i\0r\0e\0c\0t\0o\0r\0y\0'):
                    self.name_handles.add(request.handle)
        return ObjectQueryResult(status, returned, bytes(mapped)), raw, relocation


class WindowsNotificationProcessHandlesObserver:
    def __init__(self, runtime, claim, backend=None, capture_sink=None):
        self.runtime, self.claim = runtime, claim
        self.backend = backend if backend is not None else WindowsNotificationProcessHandlesBackend()
        self.capture_sink = capture_sink
        self.session, self.binding = claim.parent._session, claim.parent._binding
        self.closed = False

    def _check(self, runtime):
        if (self.closed or runtime is not self.runtime or not self.claim.valid() or
                self.claim.parent._session != self.session or self.claim.parent._binding != self.binding):
            raise PrimarySemanticUnavailable('process handles observation source is stale')
        self.claim.parent._process_handles_check(runtime, self.claim)

    def api(self, runtime, request):
        self._check(runtime)
        return self.backend.api(request)

    def _capture(self, name, request, result, raw, relocation):
        if self.capture_sink is not None:
            self.capture_sink(dict(api=name, request=request, status=result.status,
                                   returned_length=result.returned_length, raw_native_bytes=raw,
                                   guest_afterbytes=result.afterbytes, relocation=relocation))

    def query_process(self, runtime, request):
        self._check(runtime)
        result, raw, relocation = self.backend.query_process(request)
        self._capture('NtQueryInformationProcess', request, result, raw, relocation)
        return result

    def query_object(self, runtime, request):
        self._check(runtime)
        result, raw, relocation = self.backend.query_object(request)
        self._capture('NtQueryObject', request, result, raw, relocation)
        return result

    def close(self):
        self.closed = True

    @property
    def resource_count(self):
        return 0
