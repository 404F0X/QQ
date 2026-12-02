"""MODEL OS calls; production observation routing and scalar consumers."""
import unittest
from types import SimpleNamespace
from qq_nt_replica.primary_caller import _scalar
from qq_nt_replica.errors import InputError
from qq_nt_replica.primary_windows_caller import WindowsCallerObservations, WindowsCallerAPIBackend
from qq_nt_replica.primary_windows_device_process_records import WindowsDeviceProcessRecordObservations, WindowsDeviceProcessRecordAPIBackend

class CallerOS(WindowsCallerAPIBackend):
    def __init__(self): self.kernel=object();self.calls=[]
    def _call(self, library, name, result, types, values):
        self.calls.append(name)
        if name != 'GetProcAddress': raise AssertionError(name)
        return 0x2345,0
    def close(self): pass

class ProcessOS(WindowsDeviceProcessRecordAPIBackend):
    def __init__(self):
        self._initialize_domain();self.calls=[]
    def _call(self, library, name, result, types, values):
        self.calls.append(name)
        return {'GetModuleHandleA':0x1234,'GetProcAddress':0x3456,'GetCurrentProcessId':54321}[name],0
    def close(self): pass

class ScalarRoutes(unittest.TestCase):
    def test_finite_scalar_contract(self):
        for name,bits in [('GetModuleHandleA',64),('GetProcAddress',64),('GetLastError',32),('GetForegroundWindow',64),('IsWindowVisible',32),('GetCurrentProcessId',32)]:
            for effect in (None,b''):
                self.assertEqual(_scalar(name,(1<<bits)-1,effect),(1<<bits)-1)
            for value,effect in [(True,None),(-1,None),(1<<bits,None),(0,b'x'),(0,bytearray()),(0,object())]:
                with self.assertRaises(InputError): _scalar(name,value,effect)

    def test_named_module_handoff_and_export_ownership(self):
        r=SimpleNamespace(events=[]);cos=CallerOS();pos=ProcessOS()
        caller=WindowsCallerObservations(backend=cos)
        process=WindowsDeviceProcessRecordObservations(caller,backend=pos,caller=caller)
        self.assertEqual(process.take(r,'GetModuleHandleA',(b'ntdll.dll',))[0],0x1234)
        self.assertEqual(process.take(r,'GetProcAddress',(0x1234,b'RtlCaptureStackBackTrace'))[0],0x2345)
        self.assertEqual(process.take(r,'GetProcAddress',(0x1234,b'NtQueryInformationProcess'))[0],0x3456)
        self.assertEqual(pos.calls,['GetModuleHandleA','GetProcAddress'])
        self.assertEqual(cos.calls,['GetProcAddress'])
        self.assertEqual(caller._exports,{0x2345});self.assertEqual(process._targets,{0x3456})
        caller._modules.add(0x9999)
        for handle,name in [(0x9999,b'RtlCaptureStackBackTrace'),(0,b'RtlCaptureStackBackTrace'),(0x1234,b'Other')]:
            with self.assertRaises(InputError): caller.take(r,'GetProcAddress',(handle,name))
        for name,handle in [(b'other',0x7777),(b'ntdll.dll',0),(b'ntdll.dll',True)]:
            with self.assertRaises(InputError): caller._observe_ntdll_module(r,name,handle)
        self.assertEqual(caller._ntdll_modules,{0x1234})
        self.assertEqual(cos.calls,['GetProcAddress'])

class WindowOS(WindowsCallerAPIBackend):
    def __init__(self, window): self.kernel=object();self.user=object();self.window=window;self.calls=[]
    def _call(self, library, name, result, types, values):
        import ctypes
        self.calls.append(name)
        if name=='GetForegroundWindow': return self.window,0
        if name=='IsWindowVisible': return 1,0
        if name=='GetCurrentProcessId': return 42,0
        if name=='GetCursorPos': ctypes.memmove(values[0],bytes(8),8);return 1,0
        if name in ('GetWindowTextA','GetClassNameA'): return 0,0
        if name=='GetWindowRect': ctypes.memmove(values[1],bytes(16),16);return 1,0
        if name=='GetWindowThreadProcessId': ctypes.cast(values[1],ctypes.POINTER(ctypes.c_uint32))[0]=42;return 77,0
        raise AssertionError(name)
    def close(self): pass

class WindowRoutes(unittest.TestCase):
    def test_real_window_and_outbuf_branches(self):
        import test_provider_cache_upper_delete as allocator_fixture
        from qq_nt_replica.primary_custom_allocator import dispose_model_allocator
        from qq_nt_replica.primary_caller import _api
        from qq_nt_replica.primary_caller_diagnostics import _window
        for handle in (0,0x1234):
            r,reg=allocator_fixture.CacheUpperDelete().fixture()
            os_api=WindowOS(handle);caller=WindowsCallerObservations(backend=os_api)
            process_os=ProcessOS()
            process=WindowsDeviceProcessRecordObservations(caller,backend=process_os,caller=caller)
            storage=r._operator_new(4096);rbp=storage+512
            r.memory.write(storage,bytes(4096),source='MODEL initialized diagnostic stack')
            try:
                value=_window(r,process,_api,rbp)
                self.assertIn(b',54321,0,0]',value.value())
                self.assertEqual(process_os.calls,['GetCurrentProcessId'])
                self.assertNotIn('GetCurrentProcessId',os_api.calls)
                pid_events=[e for e in r.events if e[:2]==('worker.API','GetCurrentProcessId')]
                self.assertEqual(len(pid_events),1)
                self.assertEqual(pid_events[0][3:],(54321,b''))
                self.assertEqual(r.memory.load(rbp+0x5EC,4),42 if handle else 0)
                self.assertIn('GetCursorPos',os_api.calls)
                value.destroy()
                self.assertEqual('GetWindowThreadProcessId' in os_api.calls,bool(handle))
            finally:
                process.close()
                caller.close()
                dispose_model_allocator(r)
                for pointer in tuple(r.allocations):r._free_allocation(pointer)
