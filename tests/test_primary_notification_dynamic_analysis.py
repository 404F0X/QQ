import unittest
from types import SimpleNamespace
from signature_core import load_core


class DynamicAndTimezoneChecks(unittest.TestCase):
    def test_dynamic_raw_records_and_fresh_absent(self):
        core=load_core()
        try:
            with core.activate():
                import importlib
                import test_provider_cache_upper_delete as upper
                import test_primary_notification_parent_complete as fixture
                importlib.reload(upper);fixture=importlib.reload(fixture)
                from qq_nt_replica.primary_worker_consumer import _invoke
                from qq_nt_replica.primary_logger import _String
                from qq_nt_replica.primary_notification_dynamic_analysis import DynamicCallbackResult
                from qq_nt_replica.primary_sdk import _material_keys
                for mode in ('absent','zero','records','failure'):
                    with self.subTest(mode=mode):
                        r,reg,frames,command,pointer=fixture.parent_fixture(False)
                        out=r._operator_new(24)
                        self.assertEqual(r.memory.load(r.image_base+0x677E2C8,8),0)
                        if mode!='absent':r.memory.store(r.image_base+0x677E2C8,123,8,source='explicit raw callback MODEL target')
                        primary=RuntimeError('unique callback failure')
                        payloads=[b'LiteLoader',b'LLONE',b'LLTWO',b'NAPCAT',b'LLROBOT',b'QQBOT',b'LLBOT']+[b'neutral|value']*23+[b'raw"'+bytes((92,))+b'long-record-'*4+b'|value']
                        def callback(rt,request):
                            self.assertEqual(request.target,123);self.assertEqual(request.preimage,bytes(0x10002))
                            if mode=='failure':raise primary
                            raw=bytearray(request.preimage)
                            if mode=='records':
                                raw[:2]=(31).to_bytes(2,'little')
                                for i,value in enumerate(payloads):raw[2+i*256:2+i*256+len(value)]=value
                            return DynamicCallbackResult(bytes(raw))
                        r.notification_dynamic_analysis_observations=SimpleNamespace(callback=callback)
                        records=set(r._custom_allocator_backend.records)
                        before_regions={region.address for region in r.memory._region_snapshot()}
                        write_start=len(r.memory.writes)
                        with reg.operation():
                            if mode=='failure':
                                try:_invoke(r,0x1D2D770,out)
                                except RuntimeError as error:self.assertIs(error,primary)
                                else:self.fail('expected original callback failure')
                            else:
                                _invoke(r,0x1D2D770,out)
                                value=_String.read(r,out)
                                expected=b'' if mode=='absent' else b'[]' if mode=='zero' else b'['+b','.join(b'"'+v+b'"' for v in payloads)+b']'
                                self.assertEqual(value.value(),expected.replace(b'|',b'-'))
                                value.destroy()
                                if mode=='absent':_invoke(r,0x1D2CE60)
                        if mode=='records':
                            updates=[w for w in r.memory.writes[write_start:] if w[2]=='2DE8E75.material_control_seed']
                            self.assertEqual(len(updates),8)
                            context=r.image_base+0x6D88430;keys=_material_keys(r.memory.load(context+0x841,1))
                            decoded=bytes(r.memory.load(context+r.memory.load(context+0x820+i,1)*8+3,1)^keys[i] for i in range(32))
                            self.assertTrue(int.from_bytes(decoded,'little')&(1<<18));self.assertTrue(int.from_bytes(decoded,'little')&(1<<16))
                        self.assertEqual(set(r._custom_allocator_backend.records),records)
                        # Material initialization owns its persistent context; callback stack always disappears.
                        self.assertFalse(any(region.name=='1D2D770.callback_buffer' for region in r.memory._region_snapshot()))
                        if mode!='records':self.assertEqual({region.address for region in r.memory._region_snapshot()},before_regions)
        finally:core.close()

    def test_timezone_real_record(self):
        core=load_core()
        try:
            with core.activate():
                import importlib
                import test_provider_cache_upper_delete as upper
                import test_primary_notification_parent_complete as fixture
                importlib.reload(upper);fixture=importlib.reload(fixture)
                from qq_nt_replica.primary_worker_consumer import _invoke
                from qq_nt_replica.primary_logger import _String
                r,reg,frames,command,pointer=fixture.parent_fixture(False)
                calls=[]
                class OS:
                    def take(self,rt,name,args):
                        calls.append((name,args));raw=bytearray(172)
                        raw[4:12]='UTC'.encode('utf-16-le')+bytes(2)
                        raw[88:102]='SUMMER'.encode('utf-16-le')+bytes(2)
                        return 0,bytes(raw)
                r.notification_environment_observations=OS()
                with reg.operation():_invoke(r,0x2E0F5F0)
                self.assertEqual(calls,[('GetTimeZoneInformation',(172,))])
                self.assertEqual(len([e for e in r.events if e[0]=='request.audit_accepted']),1)
                cached=r.memory.load(r.image_base+0x67519B8+8,8);columns=r.memory.load(cached+200,8)
                self.assertEqual([_String.read(r,columns+24*i).value() for i in range(2)],[b'UTC',b'SUMMER'])
        finally:core.close()


    def test_context_real_raw_inputs_and_source_gate(self):
        core=load_core()
        try:
            with core.activate():
                import importlib
                import test_provider_cache_upper_delete as upper
                import test_primary_notification_parent_complete as fixture
                importlib.reload(upper);fixture=importlib.reload(fixture)
                from qq_nt_replica.primary_worker_consumer import _invoke
                from qq_nt_replica.primary_direct_scopes import PrimaryDirectScope
                from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
                from types import SimpleNamespace
                r,reg,frames,command,pointer=fixture.parent_fixture(False)
                calls=[]
                class OS:
                    def take(self,rt,name,args):
                        calls.append(name)
                        if name=='GetCurrentProcess':return (1<<64)-1,None
                        if name=='K32EnumProcessModules':return 0,(0,bytes(8192))
                        if name=='GetCurrentProcessId':return 123,None
                        if name=='EnumWindows':return 1,()
                        if name=='GetModuleHandleW':return 0,None
                        if name=='GetModuleFileNameA':return 0,bytes(260)
                        if name=='GetSystemPowerStatus':return 1,bytes((0,0x80))+bytes(10)
                        raise AssertionError(name)
                r.worker_observations=OS()
                context=_invoke(r,0xB75000,0xF8)
                with reg.operation():
                    _invoke(r,0x2DE94F0,context)
                    r.memory.store(r.image_base+0x677CEF8,context,8,source='explicit original published context')
                    start=len(r.memory.writes)
                    _invoke(r,0x2DE9910,context)
                self.assertEqual(calls,['GetCurrentProcess','K32EnumProcessModules','GetCurrentProcessId','EnumWindows','GetModuleHandleW','GetModuleFileNameA','GetSystemPowerStatus'])
                flags=[w for w in r.memory.writes[start:] if w[2]=='worker.environment_flags']
                self.assertEqual(len(flags),2)
                self.assertEqual(len([w for w in r.memory.writes[start:] if w[2]=='2DE8E75.material_control_seed']),2)
                # A real scope without an installed owner cannot mint a refresh operation.
                scope=PrimaryDirectScope(r)
                with self.assertRaises(PrimarySemanticUnavailable):
                    with scope.refresh_status_operation(SimpleNamespace(cells=SimpleNamespace(value=lambda i:(1,7,1,0)[i])),(1,7,1,0),'flag'):pass
                self.assertIsNone(scope._refresh_operation)
        finally:core.close()


if __name__=='__main__':unittest.main()
