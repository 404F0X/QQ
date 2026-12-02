import unittest
from signature_core import load_core


class ModuleEnumerationChecks(unittest.TestCase):
    def test_real_vector_whitelist_and_report(self):
        core=load_core()
        try:
            with core.activate():
                import importlib
                import test_provider_cache_upper_delete as upper
                import test_primary_notification_parent_complete as fixture
                importlib.reload(upper);fixture=importlib.reload(fixture)
                from qq_nt_replica.primary_notification_module_enumeration import ModuleAPIResult,enumerate_modules,destroy_vector
                from qq_nt_replica.primary_worker_consumer import _invoke
                from qq_nt_replica.primary_logger import _String
                from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
                for crt in (False,True):
                    for mode in ('normal','overflow','api_failure','exe_failure','callback_failure'):
                        with self.subTest(crt=crt,mode=mode):
                            r,reg,frames,command,pointer=fixture.parent_fixture(crt)
                            vector=r._operator_new(24);r.memory.write(vector,bytes(24),source='explicit empty caller vector')
                            records=set(r._custom_allocator_backend.records)
                            regions={region.address for region in r.memory._region_snapshot()}
                            directory=b'C:/application-with-long-directory'
                            calls=[]
                            primary=RuntimeError('unique module API callback failure')
                            class OS:
                                def api(self,rt,req):
                                    calls.append(req)
                                    name,args=req.name,req.arguments
                                    def output(value,raw):return ModuleAPIResult(value,raw+bytes(req.capacity-len(raw)))
                                    if name=='GetModuleFileNameA':return output(0 if mode=='exe_failure' else len(directory+b'/main.exe'),directory+b'/main.exe'+bytes(1))
                                    if name=='GetLastError':return ModuleAPIResult(5)
                                    if name=='PathRemoveFileSpecA':
                                        raw=req.preimage.split(bytes(1),1)[0];trimmed=raw.rsplit(b'/',1)[0]
                                        return output(1,trimmed+bytes(1))
                                    if name=='GetCurrentProcess':return ModuleAPIResult((1<<64)-1)
                                    if name=='K32EnumProcessModules':
                                        if mode=='api_failure':return ModuleAPIResult(0)
                                        needed=8200 if mode=='overflow' else 32
                                        raw=b''.join(i.to_bytes(8,'little') for i in (11,12,13,14))
                                        if mode=='overflow':raw=raw+bytes(8192-len(raw))
                                        return ModuleAPIResult(1,raw,needed)
                                    if name=='K32GetModuleFileNameExA':
                                        if mode=='callback_failure' and args[1]==12:raise primary
                                        paths={11:directory+b'/Version.DLL',12:b'C:/else/user32.dll',13:directory+b'/unknown.dll',14:directory+b'/ntdll.dll'}
                                        return output(len(paths[args[1]]),paths[args[1]]+bytes(1))
                                    if name=='PathFindFileNameA':
                                        value=req.preimage.split(bytes(1),1)[0]
                                        return ModuleAPIResult(req.buffer+value.rfind(b'/')+1,req.preimage)
                                    if name=='GetSystemDirectoryA':return ModuleAPIResult(10,b'C:/Windows'+bytes(1))
                                    raise AssertionError(name)
                            r.notification_module_enumeration_observations=OS()
                            with reg.operation():
                                if mode=='overflow':
                                    with self.assertRaises(PrimarySemanticUnavailable):enumerate_modules(r,vector)
                                elif mode=='callback_failure':
                                    try:enumerate_modules(r,vector)
                                    except RuntimeError as error:self.assertIs(error,primary)
                                    else:self.fail('expected original callback failure')
                                else:enumerate_modules(r,vector)
                            begin,end=(r.memory.load(vector+off,8) for off in (0,8))
                            values=[_String.read(r,p).value() for p in range(begin,end,24)]
                            self.assertEqual(values,[directory+b'/Version.DLL',directory+b'/ntdll.dll'] if mode=='normal' else [directory+b'/Version.DLL'] if mode=='callback_failure' else [])
                            self.assertEqual([c.name for c in calls[:4]],['GetModuleFileNameA','GetLastError'] if mode=='exe_failure' else ['GetModuleFileNameA','PathRemoveFileSpecA','GetCurrentProcess','K32EnumProcessModules'])
                            destroy_vector(r,vector)
                            self.assertEqual(set(r._custom_allocator_backend.records),records)
                            self.assertEqual({region.address for region in r.memory._region_snapshot()},regions)
                            if mode=='normal':
                                with reg.operation():_invoke(r,0x2E0C3F0)
                                self.assertEqual(len([e for e in r.events if e[0]=='request.audit_accepted']),1)
                                cached=r.memory.load(r.image_base+0x67519B8+8,8)
                                self.assertEqual(_String.read(r,cached+8).value(),b'env_detect')
                                columns=r.memory.load(cached+200,8)
                                self.assertEqual(_String.read(r,columns).value(),b'1018')
                                self.assertIn(b'Version.DLL',_String.read(r,columns+24).value())
                                self.assertIn(b'ntdll.dll',_String.read(r,columns+24).value())
                            if mode=='api_failure':
                                address=r.image_base+0x6D869B0
                                begin,end,capacity=(r.memory.load(address+offset,8) for offset in (0,8,16))
                                self.assertEqual([_String.read(r,begin+24*i).value() for i in range(16)],
                                    [b'version.dll',b'user32.dll',b'shell32.dll',b'advapi32.dll',b'ole32.dll',b'oleaut32.dll',b'comctl32.dll',b'comdlg32.dll',b'gdi32.dll',b'kernel32.dll',b'ntdll.dll',b'ws2_32.dll',b'dbghelp.dll',b'mscms.dll',b'KBDUS.dll',b'mfplat.dll'])
                                with reg.operation():_invoke(r,0x2E0B170)
                                self.assertEqual(r.memory.load(address,8),begin)
                                self.assertEqual(r.memory.load(address+8,8),begin)
                                self.assertEqual(r.memory.load(address+16,8),capacity)
                                self.assertNotIn(begin,r._custom_allocator_backend.records)


        finally:core.close()


if __name__=='__main__':unittest.main()
