"""2E0BFD0 module enumeration and its original upper-owned whitelist."""
from dataclasses import dataclass
from .errors import InputError
from .primary_vm import PrimarySemanticUnavailable
from .primary_logger import _String, _cstring, log
from .primary_worker_consumer import _invoke
from .primary_worker_response import _frame
from .primary_notification_process_handles import _cleanup_scope

_WHITELIST = (b'version.dll', b'user32.dll', b'shell32.dll', b'advapi32.dll', b'ole32.dll',
              b'oleaut32.dll', b'comctl32.dll', b'comdlg32.dll', b'gdi32.dll', b'kernel32.dll',
              b'ntdll.dll', b'ws2_32.dll', b'dbghelp.dll', b'mscms.dll', b'KBDUS.dll', b'mfplat.dll')


@dataclass(frozen=True)
class ModuleAPIRequest:
    name: str
    arguments: tuple
    buffer: int = 0
    preimage: bytes = b''
    capacity: int = 0


@dataclass(frozen=True)
class ModuleAPIResult:
    value: int
    afterbytes: bytes = b''
    needed: int = 0


def _api(runtime, name, arguments, buffer=0, size=0):
    observer = getattr(runtime, 'notification_module_enumeration_observations', None)
    if observer is None:
        raise PrimarySemanticUnavailable('module enumeration raw API observations are missing')
    output_only = name in ('K32EnumProcessModules','GetSystemDirectoryA')
    request = ModuleAPIRequest(name, arguments, buffer, runtime.memory.read(buffer, size) if size and not output_only else b'', size)
    result = observer.api(runtime, request)
    if (type(result) is not ModuleAPIResult or type(result.value) is not int or
            not 0 <= result.value < 1 << 64 or type(result.afterbytes) is not bytes or
            (len(result.afterbytes) > size if output_only else len(result.afterbytes) != size) or type(result.needed) is not int or not 0 <= result.needed <= 0xFFFFFFFF):
        raise InputError('module API requires exact raw result, ULONG needed and complete buffer')
    if name not in ('GetCurrentProcess','PathFindFileNameA') and result.value>0xFFFFFFFF:
        raise InputError('module API result exceeds DWORD width')
    bound=130 if name=='K32GetModuleFileNameExA' else 259 if name=='GetModuleFileNameA' else None
    if bound is not None and (result.value>bound or result.afterbytes[bound:]!=request.preimage[bound:]):
        raise InputError('module filename API exceeds its actual output capacity')
    if name=='PathFindFileNameA' and result.afterbytes!=request.preimage:
        raise InputError('basename lookup cannot mutate its borrowed path')
    if name=='GetSystemDirectoryA' and 0<result.value<size and len(result.afterbytes)<result.value+1:
        raise InputError('system directory reply does not cover returned path and terminator')
    if name=='K32EnumProcessModules' and result.value and len(result.afterbytes)<min(size,(result.needed>>3)*8):
        raise InputError('module enumeration did not produce all covered HMODULE bytes')
    if result.afterbytes:runtime.memory.write(buffer, result.afterbytes, source=name+'.raw_afterbytes')
    return result


def initialize_whitelist(runtime):
    if getattr(runtime, 'notification_module_whitelist_initialized', False):
        raise InputError('module whitelist initializer is not fresh')
    memory = runtime.memory
    marker=runtime.image_base+0x6D86952
    if not any(r.address<=marker and marker+14<=r.address+len(r.data) for r in memory._region_snapshot()):
        memory.map(marker,bytearray(14),name='module event name global',initialized=True)
    memory.write(marker,bytes.fromhex('0139575f46685250405e594d0000'),source='2E0D25C.module_event_name_initializer')
    address = runtime.image_base + 0x6D869B0
    if not any(r.address <= address and address + 24 <= r.address + len(r.data) for r in memory._region_snapshot()):
        memory.map(address, bytearray(24), name='module whitelist source global', initialized=True)
    memory.write(address, bytes(24), source='2E0ECF5.empty_whitelist_vector')
    storage = _invoke(runtime, 0xB75000, 0x180)
    memory.store(address, storage, 8, source='2E0ED07.whitelist_begin')
    memory.store(address + 16, storage + 0x180, 8, source='2E0ED07.whitelist_capacity')
    for index, value in enumerate(_WHITELIST):
        _String.construct(runtime, value).write_to(storage + index * 24)
        memory.store(address + 8, storage + (index + 1) * 24, 8, source='2E0EE96.whitelist_end')
    runtime.notification_module_whitelist_initialized = True
    _invoke(runtime, 0x3E680B4, runtime.image_base + 0x2E0B170)


def destroy_whitelist(runtime):
    memory = runtime.memory
    address = runtime.image_base + 0x6D869B0
    begin, end = memory.load(address, 8), memory.load(address + 8, 8)
    if begin:
        for item in range(end - 24, begin - 1, -24):
            _String.read(runtime, item).destroy()
        memory.store(address + 8, begin, 8, source='2E0B170.whitelist_end')
        _invoke(runtime, 0xB75029, begin)


def _whitelisted(runtime, basename):
    if not basename:return False
    if not getattr(runtime, 'notification_module_whitelist_initialized', False):
        raise PrimarySemanticUnavailable('module whitelist source constructor has not run')
    memory = runtime.memory
    address = runtime.image_base + 0x6D869B0
    begin, end = memory.load(address, 8), memory.load(address + 8, 8)
    for item in range(begin, end, 24):
        pointer = memory.load(item + 16, 8) if memory.load(item, 1) & 1 else item + 1
        if _invoke(runtime, 0x3E8C550, basename, pointer) == 0:return True
    return False


def destroy_vector(runtime, address):
    memory = runtime.memory
    begin, end = memory.load(address, 8), memory.load(address + 8, 8)
    for item in range(end - 24, begin - 1, -24):_String.read(runtime, item).destroy()
    if begin:_invoke(runtime, 0xB75029, begin)


def _enumerate_modules(runtime, vector):
    memory = runtime.memory
    frame, _ = _frame(runtime, 9280, '2E0BFD0.module_enumeration_frame')
    with _cleanup_scope() as cleanup:
        cleanup.callback(memory.unmap, frame)
        executable, modules, path, directory, system, temporary = frame, frame+260, frame+8452, frame+8712, frame+8972, frame+9232
        memory.write(executable, bytes(260), source='2E0BFD0.exe_zero')
        if not _api(runtime,'GetModuleFileNameA',(0,0x103),executable,260).value:
            error=_api(runtime,'GetLastError',()).value
            _log(runtime,0x26,b'Failed to get module file name. Error: %d',error)
            return vector
        if not _api(runtime,'PathRemoveFileSpecA',(),executable,260).value:
            _log(runtime,0x21,b'Failed to remove file spec.')
            return vector
        if not memory.load(executable,1):return vector
        process = _api(runtime,'GetCurrentProcess',()).value
        result = _api(runtime,'K32EnumProcessModules',(process,8192),modules,8192)
        if not result.value or result.needed < 8:return vector
        count = result.needed >> 3
        if count > 1024:raise PrimarySemanticUnavailable('module array does not cover returned needed bytes')
        for index in range(count):
            module = memory.load(modules + index*8,8)
            memory.write(path,bytes(260),source='2E0BFD0.path_zero')
            if not _api(runtime,'K32GetModuleFileNameExA',(process,module,130),path,260).value or not memory.load(path,1):continue
            basename = _api(runtime,'PathFindFileNameA',(),path,260).value
            if basename and not path <= basename < path+260:raise InputError('module basename pointer is outside original path')
            memory.write(directory,bytes(260),source='2E0BFD0.directory_zero')
            value=_cstring(runtime,path)[:259]
            memory.write(directory,value+bytes(1),source='2E0BFD0.bounded_directory_copy')
            _api(runtime,'PathRemoveFileSpecA',(),directory,260)
            if _invoke(runtime,0x3E8C550,directory,executable):continue
            if not _whitelisted(runtime,basename):continue
            memory.store(system,0,1,source='2E0BFD0.system_first_zero')
            _api(runtime,'GetSystemDirectoryA',(260,),system,260)
            if not _invoke(runtime,0x3E8C550,directory,system):continue
            with _cleanup_scope() as temporary_cleanup:
                _String.construct(runtime,_cstring(runtime,path)).write_to(temporary)
                temporary_cleanup.callback(lambda: _String.read(runtime,temporary).destroy())
                begin,end,capacity=(memory.load(vector+offset,8) for offset in (0,8,16))
                if end==capacity:_invoke(runtime,0xC8924,vector,temporary)
                else:
                    _String.read(runtime,temporary).write_to(end)
                    memory.write(temporary,bytes(24),source='2E0BFD0.moved_module_path')
                    memory.store(vector+8,end+24,8,source='2E0BFD0.vector_end')
    return vector


def _event_name(runtime):
    if not getattr(runtime,'notification_module_whitelist_initialized',False):
        raise PrimarySemanticUnavailable('module name constructor has not run')
    memory=runtime.memory;address=runtime.image_base+0x6D86952
    if memory.load(address,1)&1:
        for index in range(10):
            memory.store(address+2+index,memory.load(address+2+index,1)^(index+1)^memory.load(address+1,1)^10,1,source='2E0C480.module_name_decode')
        memory.write(address+12,bytes(2),source='2E0C4B8.module_name_terminators')
        memory.store(address,0,1,source='2E0C4CD.module_name_decoded')
    return _cstring(runtime,address+2)


def _report_modules(runtime):
    memory=runtime.memory
    frame,_=_frame(runtime,536,'2E0C3F0.module_report_frame')
    with _cleanup_scope() as cleanup:
        cleanup.callback(memory.unmap,frame)
        vector, rendered, event, pair, first, second = frame,frame+24,frame+48,frame+440,frame+488,frame+512
        memory.write(vector,bytes(24),source='2E0C40E.empty_output_vector')
        cleanup.callback(destroy_vector,runtime,vector)
        enumerate_modules(runtime,vector)
        _invoke(runtime,0x2E09B80,rendered,vector)
        cleanup.callback(lambda:_String.read(runtime,rendered).destroy())
        if memory.load(vector,8)==memory.load(vector+8,8):
            _log(runtime,0x70,b'result: %d',memory.load(vector+8,8))
            return
        _String.construct(runtime,_event_name(runtime)).write_to(event+8)
        for offset in range(32,200,24):memory.store(event+offset,0,2,source='2E0C586.empty_base_field')
        memory.write(event+200,bytes(192),source='2E0C5D3.empty_columns')
        memory.store(event,runtime.image_base+0x41498D8,8,source='2E0C5C8.event_vtable')
        cleanup.callback(_invoke,runtime,0x1C2D0F0,event)
        _String.construct(runtime,b'1018').write_to(event+224)
        _String.read(runtime,rendered).clone().write_to(event+248)
        from .primary_worker_response import _owner,_image
        _owner(runtime,_image())
        for address in (first,second):_String.construct(runtime,b'').write_to(address)
        cleanup.callback(lambda:_String.read(runtime,second).destroy())
        cleanup.callback(lambda:_String.read(runtime,first).destroy())
        _String.read(runtime,first).clone().write_to(pair)
        cleanup.callback(lambda:_String.read(runtime,pair).destroy())
        _String.read(runtime,second).clone().write_to(pair+24)
        cleanup.callback(lambda:_String.read(runtime,pair+24).destroy())
        _invoke(runtime,0x1BEFC10,runtime.image_base+0x67519B8,event,pair,1,10,0)


def invoke(runtime,rva,values):
    functions={0x2E0BFD0:(enumerate_modules,1),0x2E0C3F0:(report_modules,0),
               0x2E0CE70:(initialize_whitelist,0),0x2E0B170:(destroy_whitelist,0),0x2E0BD60:(_whitelisted,1)}
    function,count=functions[rva]
    if len(values)!=count:raise InputError('module source argument count mismatch')
    return function(runtime,*values)


from contextlib import contextmanager
import sys
from threading import get_ident


class _ModuleEnumerationClaim:
    def __init__(self,runtime,scope,source):
        self.runtime,self.scope,self.source=runtime,scope,source
        self.owner=scope.notification_owner
        self.thread,self.serial,self.lease=get_ident(),self.owner.serial,self.owner.lease
        self.active=True
        self.parent=runtime.notification_environment_observations
        self.session,self.binding=self.parent._session,self.parent._binding
        self.observer=None

    def valid(self):
        frame=sys._getframe(1)
        while frame is not None and frame is not self.source:frame=frame.f_back
        return (self.active and frame is self.source and self.source.f_code in (enumerate_modules.__code__,report_modules.__code__) and
                self.source.f_locals.get('runtime') is self.runtime and get_ident()==self.thread and
                self.runtime.__dict__.get('_primary_direct_scope') is self.scope and self.scope._valid_notification() and
                self.scope.notification_owner is self.owner and self.owner.serial==self.serial and self.owner.lease is self.lease and
                self.runtime.__dict__.get('_notification_module_enumeration_claim') is self and
                self.parent._session==self.session and self.parent._binding==self.binding)


@contextmanager
def _window(runtime):
    if runtime.primary_backend!='direct':yield;return
    prior=runtime.__dict__.get('_notification_module_enumeration_claim')
    if prior is not None:
        if type(prior) is not _ModuleEnumerationClaim or not prior.valid():raise PrimarySemanticUnavailable('module enumeration claim is stale')
        yield;return
    scope=runtime.__dict__.get('_primary_direct_scope')
    if scope is None or not scope._valid_notification():raise PrimarySemanticUnavailable('module enumeration requires genuine notification owner')
    source=sys._getframe(2)
    from .primary_device_notification_worker import _first_prefix
    frame=source.f_back
    while frame is not None and frame.f_code is not _first_prefix.__code__:frame=frame.f_back
    if frame is None or frame.f_locals.get('runtime') is not runtime:raise PrimarySemanticUnavailable('module enumeration lacks original first-prefix caller')
    claim=_ModuleEnumerationClaim(runtime,scope,source)
    if runtime.__dict__.get('notification_module_enumeration_observations') is not None:raise InputError('module enumeration observation slot is occupied')
    runtime._notification_module_enumeration_claim=claim
    try:
        if not claim.valid():raise PrimarySemanticUnavailable('module enumeration source is stale')
        observer=claim.parent.module_enumeration_environment(runtime,claim)
        claim.observer=observer
        runtime.notification_module_enumeration_observations=observer
        yield
    finally:
        primary=sys.exception()
        try:
            if claim.observer is not None:
                claim.parent.release_module_enumeration_environment(claim.observer)
                if runtime.__dict__.get('notification_module_enumeration_observations') is not claim.observer:
                    raise InputError('module enumeration observation slot was substituted')
                del runtime.notification_module_enumeration_observations
        except BaseException as cleanup:
            if primary is None:raise
            raise primary from cleanup
        finally:
            claim.active=False
            if runtime.__dict__.get('_notification_module_enumeration_claim') is claim:del runtime._notification_module_enumeration_claim
            elif primary is None:raise InputError('module enumeration claim was substituted')
            else:primary.add_note('module enumeration claim was substituted during cleanup')


def enumerate_modules(runtime,vector):
    with _window(runtime):return _enumerate_modules(runtime,vector)


def report_modules(runtime):
    with _window(runtime):return _report_modules(runtime)


def _log(runtime,line,template,*arguments):
    log(runtime,b'R:\\devops\\workspace\\p-824b74756ad64e12838601ccde6ecefb\\platforms\\Windows\\libsecxx\\envinfo\\detectdllhijack.cpp',
        line,template,b'[FGESDK]',1,*arguments)
