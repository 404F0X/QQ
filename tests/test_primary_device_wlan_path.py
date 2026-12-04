"""Fixed Source WLAN formatting against MODEL directory/loader API calls."""
import ctypes
import os
import threading
import unittest
from unittest.mock import patch

from test_primary_client_configuration_request import signer
from qq_nt_replica import primary_device_refresh as refresh
from qq_nt_replica.primary_windows_system_records import WindowsSystemRecordAPIBackend, WindowsSystemRecordObservations
from qq_nt_replica.primary_memory import UnknownMemory
from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
from qq_nt_replica.errors import InputError


def utf16(text):
    return text.encode('utf-16-le',errors='surrogatepass')


class ModelWlan(WindowsSystemRecordAPIBackend):
    def __init__(self,directory='C:\\Windows\\System32'):
        self._owner=(os.getpid(),threading.get_native_id());self._closed=False
        self._keys=set();self._sids=set();self._power=set();self._libraries={}
        self._wlan_directory=None;self._wlan_modules={};self._wlan_seen=set();self._wlan_exports={}
        self.cleanup_records=[];self.calls=[]
        self.directory=directory;self.query_result=None;self.query_error=None
        self.load_result=91;self.missing_export=None

    def _call(self,library,name,result,types,values):
        self._check();self.calls.append((name,values))
        if name=='GetSystemDirectoryW':
            if self.query_error is not None:raise self.query_error
            raw=utf16(self.directory)+bytes(2)
            count=len(raw)//2-1 if self.query_result is None else self.query_result
            if 0<count<values[1]:ctypes.memmove(values[0],raw,min(len(raw),2*values[1]))
            return count,0
        if name=='LoadLibraryExW':return self.load_result,0
        if name=='GetProcAddress':return (0 if values[1]==self.missing_export else 92),0
        if name=='FreeLibrary':return 1,0
        raise AssertionError(name)


class WlanPath(unittest.TestCase):
    def fixture(self,directory='C:\\Windows\\System32',options=0x24,locale=0):
        s=signer();r=s.runtime
        r.memory.store(r.image_base+0x6749CC0,options,8,source='MODEL actual printf options')
        r.memory.store(r.image_base+0x6D8E630,locale,4,source='MODEL actual locale selector')
        backend=ModelWlan(directory);observer=WindowsSystemRecordObservations(backend=backend)
        r.worker_observations=observer
        self.addCleanup(observer.close)
        return r,observer,backend

    def load(self,r):
        with patch.object(refresh,'_log'):
            return refresh._load_wlan(r,False)

    def test_actual_context_wide_path_shared_by_source_and_backend(self):
        for options,locale in ((4,0),(0x24,0),(4,7),(0x24,0xFFFFFFFF)):
            with self.subTest(options=options,locale=locale):
                directory='C:\\目录\\😀'
                r,observer,backend=self.fixture(directory,options,locale)
                context=refresh._wlan_format_context(r)
                self.assertEqual(context[:2],(options,locale))
                self.assertEqual(self.load(r)[0],91)
                loaded=[args for name,args in backend.calls if name=='LoadLibraryExW']
                self.assertEqual(loaded,[(directory+'\\Wlanapi.dll',None,0x808)])
                cap,n,raw=backend._wlan_directory
                count,path=refresh._project_wlan_path(n,raw,cap,context)
                self.assertEqual(path,utf16(directory+'\\Wlanapi.dll')+bytes(2))
                self.assertEqual(count,len(utf16(directory))//2+12)
                self.assertEqual(backend._wlan_modules,{91:1})

    def test_zero_options_remain_narrow_and_other_modes_do_not_become_wide(self):
        r,observer,backend=self.fixture(options=0)
        self.assertEqual(self.load(r)[0],91)
        self.assertEqual([args[0] for name,args in backend.calls if name=='LoadLibraryExW'],['C\\Wlanapi.dll'])
        for options,locale in ((0,1),(1,0),(2,0),(0x20,0),(0x100000004,0)):
            with self.subTest(options=options,locale=locale):
                r,observer,backend=self.fixture(options=options,locale=locale)
                with self.assertRaises(PrimarySemanticUnavailable):self.load(r)
                self.assertFalse(any(name=='LoadLibraryExW' for name,_ in backend.calls))

    def test_wchar_capacity_counts_surrogate_units_259_fit_260_unsupported(self):
        # 3 prefix units + 122 surrogate pairs + 12 suffix units = 259.
        for directory,fit in (('X:\\'+'😀'*122,True),('X:\\'+'😀'*122+'A',False)):
            with self.subTest(fit=fit):
                r,observer,backend=self.fixture(directory)
                if fit:
                    self.assertEqual(self.load(r)[0],91)
                    self.assertEqual(len(utf16([args[0] for name,args in backend.calls if name=='LoadLibraryExW'][0]))//2,259)
                else:
                    with self.assertRaisesRegex(PrimarySemanticUnavailable,'invalid-parameter'):self.load(r)
                    self.assertFalse(any(name=='LoadLibraryExW' for name,_ in backend.calls))
                    context=refresh._wlan_format_context(r)
                    with self.assertRaises(PrimarySemanticUnavailable):
                        backend.request('LoadLibraryExW',(utf16(directory+'\\Wlanapi.dll')+bytes(2),0,0x808),wlan_context=context)

    def test_failed_or_insufficient_query_clears_old_backend_input(self):
        for result in (0,260,261,0xFFFFFFFF):
            with self.subTest(result=result):
                r,observer,backend=self.fixture()
                backend.request('GetSystemDirectoryW',(260,))
                context=refresh._wlan_format_context(r)
                oldpath=refresh._project_wlan_path(19,utf16(backend.directory)+bytes(2),260,context)[1]
                backend.query_result=result
                if result==260:
                    with self.assertRaises(UnknownMemory):self.load(r)
                else:self.assertIsNone(self.load(r))
                self.assertIsNone(backend._wlan_directory)
                with self.assertRaises(InputError):backend.request('LoadLibraryExW',(oldpath,0,0x808),wlan_context=context)
                self.assertFalse(any(name=='LoadLibraryExW' for name,_ in backend.calls))
        r,observer,backend=self.fixture()
        backend.request('GetSystemDirectoryW',(260,))
        fault=RuntimeError('MODEL directory query failed')
        backend.query_error=fault
        with self.assertRaises(RuntimeError) as caught:self.load(r)
        self.assertIs(caught.exception,fault);self.assertIsNone(backend._wlan_directory)

    def test_loader_rejects_missing_input_context_wrong_path_dll_flags_handle(self):
        r,observer,backend=self.fixture();context=refresh._wlan_format_context(r)
        path=utf16(backend.directory+'\\Wlanapi.dll')+bytes(2)
        with self.assertRaises(InputError):backend.request('LoadLibraryExW',(path,0,0x808),wlan_context=context)
        backend.request('GetSystemDirectoryW',(260,))
        with self.assertRaises(InputError):backend.request('LoadLibraryExW',(path,0,0x808))
        for args in ((utf16('C\\Wlanapi.dll')+bytes(2),0,0x808),
                     (utf16(backend.directory+'\\other.dll')+bytes(2),0,0x808),
                     (path,0,0),(path,1,0x808)):
            with self.subTest(args=args):
                with self.assertRaises(InputError):backend.request('LoadLibraryExW',args,wlan_context=context)
        self.assertFalse(any(name=='LoadLibraryExW' for name,_ in backend.calls))

    def test_original_runtime_thread_and_actual_format_are_required(self):
        r,observer,backend=self.fixture()
        observer.take(r,'GetSystemDirectoryW',(260,))
        path=utf16(backend.directory+'\\Wlanapi.dll')+bytes(2)
        foreign=signer().runtime
        with self.assertRaises(InputError):observer.take(foreign,'LoadLibraryExW',(path,0,0x808))
        errors=[]
        def foreign_thread():
            try:observer.take(r,'LoadLibraryExW',(path,0,0x808))
            except BaseException as error:errors.append(error)
        thread=threading.Thread(target=foreign_thread);thread.start();thread.join(2)
        self.assertFalse(thread.is_alive());self.assertEqual(len(errors),1);self.assertIsInstance(errors[0],InputError)
        r.memory.write(r.image_base+0x4904624,utf16('%d'),source='MODEL mutated format')
        with self.assertRaises(PrimarySemanticUnavailable):self.load(r)
        self.assertFalse(any(name=='LoadLibraryExW' for name,_ in backend.calls))

    def test_native_loader_false_and_export_missing_release_keep_source_flow(self):
        r,observer,backend=self.fixture();backend.load_result=0
        self.assertIsNone(self.load(r))
        loads=[args for name,args in backend.calls if name=='LoadLibraryExW']
        self.assertEqual(len(loads),1);self.assertEqual(loads[0][2],0x808)
        self.assertFalse(backend._wlan_modules)
        self.assertFalse(any(name=='GetProcAddress' for name,_ in backend.calls))
        r,observer,backend=self.fixture();backend.missing_export=b'WlanEnumInterfaces'
        self.assertIsNone(self.load(r))
        self.assertEqual(sum(name=='FreeLibrary' for name,_ in backend.calls),1)
        self.assertFalse(backend._wlan_modules);self.assertFalse(backend._wlan_exports)


if __name__=='__main__':unittest.main()
