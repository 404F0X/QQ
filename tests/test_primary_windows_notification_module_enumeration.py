import ctypes as C
import unittest
from signature_core import load_core


class ModuleEnumerationBackendChecks(unittest.TestCase):
    def test_raw_backend_and_invalid_owner(self):
        core=load_core()
        try:
            with core.activate():
                from qq_nt_replica.primary_windows_notification_module_enumeration import WindowsModuleEnumerationBackend,_capture
                from qq_nt_replica.primary_notification_module_enumeration import ModuleAPIRequest
                from qq_nt_replica.errors import InputError
                from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
                from qq_nt_replica.primary_worker_consumer import _invoke
                import importlib
                import test_provider_cache_upper_delete as fixtures
                fixtures=importlib.reload(fixtures)
                class Backend(WindowsModuleEnumerationBackend):
                    def __init__(self):self.process=0;self.modules=set();self.names=[]
                    def _call(self,name,*args):
                        self.names.append(name)
                        if name=='GetCurrentProcess':return (1<<64)-1
                        if name=='K32EnumProcessModules':
                            C.memmove(args[1],(77).to_bytes(8,'little'),8)
                            C.cast(args[3],C.POINTER(C.c_uint32))[0]=8
                            return 1
                        if name=='K32GetModuleFileNameExA':
                            C.memmove(args[2],b'C:/app/ntdll.dll'+bytes(1),17)
                            return 16
                        if name=='PathFindFileNameA':return C.addressof(args[0])+7
                        raise AssertionError(name)
                backend=Backend()
                process=backend.api(None,ModuleAPIRequest('GetCurrentProcess',())).value
                result=backend.api(None,ModuleAPIRequest('K32EnumProcessModules',(process,8192),0x7000,b'',8192))
                self.assertEqual(result.needed,8);self.assertEqual(result.afterbytes,(77).to_bytes(8,'little'))
                self.assertEqual(backend.modules,{77})
                result=backend.api(None,ModuleAPIRequest('K32GetModuleFileNameExA',(process,77,130),0x8000,bytes(260),260))
                request=ModuleAPIRequest('PathFindFileNameA',(),0x8000,result.afterbytes,260)
                mapped=backend.api(None,request)
                self.assertEqual(mapped.value,0x8007);self.assertEqual(mapped.afterbytes,result.afterbytes)
                self.assertNotEqual(backend.last_native['native_result'],mapped.value)
                self.assertEqual(backend.last_native['guest_afterbytes'],mapped.afterbytes)
                records=[];_capture(records.append,request,mapped,backend.last_native)
                self.assertIs(records[0]['request'],request);self.assertIs(records[0]['result'],mapped)
                primary=RuntimeError('unique capture sink failure')
                def failing_sink(record):raise primary
                try:_capture(failing_sink,request,mapped,backend.last_native)
                except RuntimeError as error:self.assertIs(error,primary)
                else:self.fail('capture error was swallowed')
                with self.assertRaises(InputError):backend.api(None,ModuleAPIRequest('K32GetModuleFileNameExA',(process,88,130),0x8000,bytes(260),260))
                r,reg=fixtures.CacheUpperDelete().fixture(False,primary_backend='direct')
                for rva,args in ((0x2E0C3F0,()),(0x1D2CE60,()),(0x1D2D770,(0,)),(0x2E0F5F0,())):
                    with self.assertRaises(PrimarySemanticUnavailable):_invoke(r,rva,*args)
                self.assertNotIn('_notification_module_enumeration_claim',r.__dict__)
        finally:core.close()


if __name__=='__main__':unittest.main()
