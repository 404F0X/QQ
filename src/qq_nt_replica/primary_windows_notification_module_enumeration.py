"""Finite current-process module enumeration APIs for 2E0BFD0."""
import ctypes as C
import os
from .errors import InputError
from .primary_vm import PrimarySemanticUnavailable
from .primary_notification_module_enumeration import ModuleAPIResult


class WindowsModuleEnumerationBackend:
    def __init__(self):
        if os.name != 'nt' or C.sizeof(C.c_void_p)!=8:
            raise PrimarySemanticUnavailable('module enumeration requires Windows AMD64')
        kernel, shell = C.WinDLL('kernel32',use_last_error=True), C.WinDLL('shlwapi',use_last_error=True)
        self.functions = {}
        for name, library, result, args in (
            ('GetModuleFileNameA',kernel,C.c_uint32,(C.c_void_p,C.c_void_p,C.c_uint32)),
            ('GetCurrentProcess',kernel,C.c_void_p,()),
            ('GetLastError',kernel,C.c_uint32,()),
            ('K32EnumProcessModules',kernel,C.c_int32,(C.c_void_p,C.c_void_p,C.c_uint32,C.c_void_p)),
            ('K32GetModuleFileNameExA',kernel,C.c_uint32,(C.c_void_p,C.c_void_p,C.c_void_p,C.c_uint32)),
            ('GetSystemDirectoryA',kernel,C.c_uint32,(C.c_void_p,C.c_uint32)),
            ('PathRemoveFileSpecA',shell,C.c_int32,(C.c_void_p,)),
            ('PathFindFileNameA',shell,C.c_void_p,(C.c_void_p,))):
            function=getattr(library,name);function.restype,function.argtypes=result,args
            self.functions[name]=function
        self.process=0
        self.modules=set()

    def _call(self,name,*args):
        return int(self.functions[name](*args) or 0)

    def _result(self,request,value,backing,afterbytes=None,needed=0,native_value=None):
        raw=bytes(backing.raw[:request.capacity])
        guest=raw if afterbytes is None else afterbytes
        function=getattr(self,'functions',{}).get(request.name)
        target=int(C.cast(function,C.c_void_p).value) if isinstance(function,C._CFuncPtr) else None
        self.last_native=dict(api=request.name,native_target=target,native_buffer=C.addressof(backing) if request.capacity else None,
                              native_result=value if native_value is None else native_value,
                              raw_native_afterbytes=raw,guest_afterbytes=guest,needed=needed,
                              source_preimage_known=bool(request.preimage),capacity=request.capacity)
        return ModuleAPIResult(value,guest,needed)

    def api(self,runtime,request):
        name,args=request.name,request.arguments
        size=request.capacity
        if not 0<=size<=8192:raise InputError('module API buffer exceeds finite source domain')
        backing=C.create_string_buffer(request.preimage if request.preimage else bytes(size),max(1,size))
        needed=0
        if name=='GetModuleFileNameA' and args==(0,0x103) and size==260:
            value=self._call(name,0,backing,0x103)
        elif name=='GetLastError' and not args and not size:
            return self._result(request,self._call(name)&0xffffffff,backing,b'')
        elif name=='GetCurrentProcess' and not args and not size:
            self.process=self._call(name)&((1<<64)-1)
            return self._result(request,self.process,backing,b'')
        elif name=='K32EnumProcessModules' and args==(self.process,8192) and self.process and size==8192:
            length=C.c_uint32()
            value=self._call(name,self.process,backing,8192,C.byref(length));needed=length.value
            raw=bytes(backing.raw[:min(8192,(needed>>3)*8)]) if value else b''
            self.modules={int.from_bytes(raw[i:i+8],'little') for i in range(0,len(raw),8)}
            return self._result(request,value&0xffffffff,backing,raw,needed)
        elif (name=='K32GetModuleFileNameExA' and len(args)==3 and args[0]==self.process and
              args[1] in self.modules and args[2]==130 and size==260):
            value=self._call(name,self.process,args[1],backing,130)
        elif name=='PathRemoveFileSpecA' and not args and size==260:
            value=self._call(name,backing)
        elif name=='PathFindFileNameA' and not args and size==260:
            pointer=self._call(name,backing)
            if pointer and not C.addressof(backing)<=pointer<C.addressof(backing)+size:
                raise PrimarySemanticUnavailable('native basename points outside path backing')
            value=request.buffer+pointer-C.addressof(backing) if pointer else 0
            return self._result(request,value,backing,native_value=pointer)
        elif name=='GetSystemDirectoryA' and args==(260,) and size==260:
            value=self._call(name,backing,260)
            raw=bytes(backing.raw[:value+1]) if 0<value<260 else b''
            return self._result(request,value&0xffffffff,backing,raw)
        else:raise InputError('module API differs from original finite current-process call')
        return self._result(request,value&0xffffffff,backing)


class WindowsModuleEnumerationObserver:
    def __init__(self,parent,runtime,claim,backend=None,capture_sink=None):
        self.parent,self.runtime,self.claim=parent,runtime,claim
        self.backend=WindowsModuleEnumerationBackend() if backend is None else backend
        self.session,self.binding=parent._session,parent._binding
        self.closed=False
        self.capture_sink=capture_sink

    def api(self,runtime,request):
        from .primary_notification_module_enumeration import _api
        import sys
        frame=sys._getframe(1)
        if (self.closed or runtime is not self.runtime or not self.claim.valid() or
                self.parent._session!=self.session or self.parent._binding!=self.binding or
                frame.f_code is not _api.__code__ or frame.f_locals.get('request') is not request):
            raise PrimarySemanticUnavailable('module enumeration delegate lost source frame or parent')
        result=self.backend.api(runtime,request)
        _capture(self.capture_sink,request,result,getattr(self.backend,'last_native',None))
        return result

    def close(self):self.closed=True


def _capture(sink,request,result,native):
    if sink is not None:
        sink(dict(api=request.name,request=request,result=result,native=native))
