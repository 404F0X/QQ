"""Finite backend ABI checks run only in a supervised owned Python child."""
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
import tempfile


_CHILD = r"""
import ctypes as C, json, os, sys, tempfile, msvcrt
from signature_core import load_core
core=load_core()
try:
 with core.activate():
  from qq_nt_replica.primary_windows_notification_process_handles import WindowsNotificationProcessHandlesBackend
  from qq_nt_replica.primary_notification_process_handles import HandleAPIRequest,ProcessQueryRequest,ObjectQueryRequest
  backend=WindowsNotificationProcessHandlesBackend()
  module=backend.api(HandleAPIRequest('GetModuleHandleW',('ntdll.dll',))).value
  process_target=backend.api(HandleAPIRequest('GetProcAddress',(module,'NtQueryInformationProcess'))).value
  object_target=backend.api(HandleAPIRequest('GetProcAddress',(module,'NtQueryObject'))).value
  current=backend.api(HandleAPIRequest('GetCurrentProcess',())).value
  creation=C.c_uint64();exit_time=C.c_uint64();kernel=C.c_uint64();user=C.c_uint64()
  gettimes=C.WinDLL('kernel32').GetProcessTimes
  gettimes.argtypes=(C.c_void_p, C.c_void_p,C.c_void_p,C.c_void_p,C.c_void_p)
  assert gettimes(current,C.byref(creation),C.byref(exit_time),C.byref(kernel),C.byref(user))
  fd,path=tempfile.mkstemp(prefix='process-handles-abi-',dir=os.environ['PROCESS_HANDLES_TEMP_DIR'])
  try:
   handle=msvcrt.get_osfhandle(fd)
   size=0x4000;length=0
   for attempt in (1,2):
    result,raw,relocation=backend.query_process(ProcessQueryRequest(process_target,current,0x33,0x7000000000,size,bytes(size),length))
    if result.status != 0xC0000004:break
    length=result.returned_length;size=(length+0x1000)&0xffffffff
   assert result.status<0x80000000 and handle in backend.handles
   values=[]
   for info in (2,1):
    request=ObjectQueryRequest(object_target,handle,info,0x7100000000,4096,bytes(4096),0)
    result,raw,relocation=backend.query_object(request)
    assert result.status<0x80000000
    count=int.from_bytes(result.afterbytes[:2],'little')//2
    pointer=int.from_bytes(result.afterbytes[8:16],'little')
    assert 0x7100000000<=pointer and pointer+2*count<=0x7100001000
    offset=pointer-0x7100000000
    value=result.afterbytes[offset:offset+2*count].decode('utf-16-le')
    values.append(value)
    assert raw!=result.afterbytes and relocation
   assert values[0]=='File' and path.rsplit(chr(92),1)[-1] in values[1]
   # An invalid handle is a real raw NT failure, not a host exception/default.
   status,length,raw,address=backend._query(object_target,0,2,ObjectQueryRequest(object_target,0,2,0x7100000000,4096,bytes(4096),0))
   assert status>=0x80000000 and len(raw)==4096
  finally:
   os.close(fd);os.unlink(path)
  print(json.dumps(dict(pid=os.getpid(),creation_filetime=creation.value,image=sys.executable,values=values,tempfile_removed=not os.path.exists(path),resources=0)))
finally:core.close()
"""


class ProcessHandlesNativeABI(unittest.TestCase):
    @unittest.skipUnless(os.name == 'nt', 'Windows AMD64 native ABI')
    def test_owned_child_backend(self):
        directory = tempfile.TemporaryDirectory(prefix='owned-process-handles-')
        child = subprocess.Popen([sys.executable, '-c', _CHILD], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env={**os.environ, 'PROCESS_HANDLES_TEMP_DIR':directory.name})
        try:
            pid = child.pid
            stdout, stderr = child.communicate(timeout=60)
            self.assertEqual(child.returncode, 0, stderr)
            result = json.loads(stdout)
            self.assertEqual(result['pid'], pid)
            self.assertGreater(result['creation_filetime'], 0)
            self.assertEqual(Path(result['image']).resolve(), Path(sys.executable).resolve())
            self.assertTrue(result['tempfile_removed'])
            self.assertEqual(result['resources'], 0)
            report = os.environ.get('PROCESS_HANDLES_NATIVE_REPORT')
            if report:
                Path(report).write_text(json.dumps({**result, 'returncode': child.returncode, 'supervised_pid': pid}, indent=2))
        finally:
            if child.poll() is None:
                child.kill()
                child.communicate()
            if hasattr(child, '_handle'):
                child._handle.Close()
            directory.cleanup()



class ProcessHandlesModelBoundary(unittest.TestCase):
    def test_direct_routes_reject_missing_owner(self):
        from signature_core import load_core
        core = load_core()
        try:
            with core.activate():
                import importlib
                import test_provider_cache_upper_delete as fixtures
                CacheUpperDelete = importlib.reload(fixtures).CacheUpperDelete
                from qq_nt_replica.primary_worker_consumer import _invoke
                from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
                r, reg = CacheUpperDelete().fixture(False, primary_backend='direct')
                for rva, args in ((0x35D1140,(0,)), (0x2E09FD0,()), (0x35D0E00,(0,1)), (0x35CD280,(0,))):
                    with self.assertRaises(PrimarySemanticUnavailable):
                        _invoke(r,rva,*args)
                self.assertNotIn('_notification_process_claim',r.__dict__)
                self.assertNotIn('notification_process_handle_observations',r.__dict__)
        finally:
            core.close()

    def test_raw_native_mapping_and_rejections(self):
        from signature_core import load_core
        core = load_core()
        try:
            with core.activate():
                import ctypes as C
                from qq_nt_replica.primary_windows_notification_process_handles import WindowsNotificationProcessHandlesBackend
                from qq_nt_replica.primary_notification_process_handles import HandleAPIRequest, ProcessQueryRequest, ObjectQueryRequest
                from qq_nt_replica.errors import InputError
                from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
                class Backend(WindowsNotificationProcessHandlesBackend):
                    def __init__(self):
                        self.functions = {'GetModuleHandleW': lambda name: 10,
                                          'GetProcAddress': lambda module, name: 20 if name == b'NtQueryInformationProcess' else 30,
                                          'GetCurrentProcess': lambda: (1<<64)-1}
                        self.module = self.process_export = self.object_export = self.current_process = 0
                        self.handles = set()
                        self.name_handles = set()
                        self.outside = False
                    def _call_query(self, target, handle, info, backing, size, returned):
                        C.cast(returned, C.POINTER(C.c_uint32))[0] = 64
                        raw = bytearray(size)
                        if target == 20:
                            raw[:8] = (1).to_bytes(8, 'little');raw[16:24] = (99).to_bytes(8, 'little')
                        else:
                            raw[:2] = (5).to_bytes(2, 'little')
                            raw[8:16] = (123 if self.outside else C.addressof(backing)+32).to_bytes(8, 'little')
                            raw[32:36] = b'A\0B\0'
                        C.memmove(backing, bytes(raw), len(raw))
                        return 0
                backend = Backend()
                self.assertEqual(backend.api(HandleAPIRequest('GetModuleHandleW',('ntdll.dll',))).value, 10)
                backend.api(HandleAPIRequest('GetProcAddress',(10,'NtQueryInformationProcess')))
                backend.api(HandleAPIRequest('GetProcAddress',(10,'NtQueryObject')))
                process = backend.api(HandleAPIRequest('GetCurrentProcess',())).value
                result, raw, relocation = backend.query_process(ProcessQueryRequest(20,process,0x33,0x7000,128,bytes(128),0))
                self.assertEqual(result.returned_length,64)
                request = ObjectQueryRequest(30,99,2,0x8000,128,bytes(128),0)
                result, raw, relocation = backend.query_object(request)
                self.assertEqual(int.from_bytes(result.afterbytes[8:16],'little'),0x8020)
                self.assertNotEqual(raw,result.afterbytes)
                self.assertEqual(result.guest_writes,())
                backend.outside = True
                with self.assertRaises(PrimarySemanticUnavailable): backend.query_object(request)
                with self.assertRaises(InputError): backend.query_object(ObjectQueryRequest(30,100,2,0x8000,128,bytes(128),0))
                with self.assertRaises(InputError): backend.query_process(ProcessQueryRequest(20,process,0,0x7000,128,bytes(128),0))
        finally:
            core.close()


if __name__ == '__main__':
    unittest.main()
