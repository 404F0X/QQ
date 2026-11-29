"""MODEL process heap and API; never calls Windows heap, SDK or owner APIs."""
import ctypes
import os
import threading
import unittest
from types import SimpleNamespace as NS
from unittest.mock import patch

from test_primary_client_configuration_request import signer
from qq_nt_replica import primary_device_adapter_details as details
from qq_nt_replica import primary_windows_device_hardware as hardware
from qq_nt_replica.primary_worker_consumer import _invoke
from qq_nt_replica.primary_memory import UnknownMemory
from qq_nt_replica.errors import InputError
from qq_nt_replica.primary_vm import PrimarySemanticUnavailable, PrimaryProgramLimit


class ModelHeap(hardware.WindowsDeviceHardwareAPIBackend):
    def __init__(self, overflow=False, null=False, free_fail=False):
        # Keep real backend allocation/query/free bodies; replace only OS calls.
        self.adapter_environment='source_sparse'
        self._owner=(os.getpid(),threading.get_native_id())
        self.closed=False;self._adapter_caller=None
        self.cleanup_records=[];self.calls=[];self.buffers={};self.queries=[]
        self._handles=set();self._locales=set();self._libraries={};self._source_libraries={}
        self.overflow=overflow;self.null=null;self.free_fail=free_fail

    def _call(self,library,name,result,types,values):
        self._check()
        self.calls.append((name,values[:1] if name=='GetAdaptersInfo' else values))
        if name=='GetProcessHeap':return 0x1234,0
        if name=='HeapAlloc':
            heap,flags,size=values
            assert heap==0x1234 and flags==0
            if self.null:return 0,8
            raw=ctypes.create_string_buffer(b'Z'*size,size)
            self.buffers[ctypes.addressof(raw)]=raw
            return ctypes.addressof(raw),0
        if name=='HeapFree':
            heap,flags,pointer=values
            assert heap==0x1234 and flags==0 and pointer in self.buffers
            if self.free_fail:return 0,5
            del self.buffers[pointer]
            return 1,0
        if name=='GetAdaptersInfo':
            pointer,count=values
            capacity=ctypes.cast(count,ctypes.POINTER(ctypes.c_uint32)).contents
            self.queries.append((pointer,capacity.value))
            if self.overflow and len(self.queries)==1:
                # 111 can still modify caller memory; its poststate must be read.
                ctypes.memmove(pointer+414,b'XY',2)
                capacity.value=1408
                return 111,0
            raw=bytearray(704)
            raw[12:14]=b'N\0';raw[272:274]=b'D\0'
            raw[404:408]=(6).to_bytes(4,'little')
            raw[408:414]=bytes(range(1,7))
            # Real API-known mask covers 6 address bytes; caller bytes 6/7
            # are independently observed from each poststate of this same block.
            raw[414:416]=b'AB' if len(self.queries)==1 else b'CD'
            raw[432:440]=(pointer+440).to_bytes(8,'little')
            ctypes.memmove(pointer,bytes(raw),len(raw))
            capacity.value=704
            return 0,0
        raise AssertionError(name)


class PhysicalCaller(unittest.TestCase):
    def fixture(self, **options):
        s=signer();r=s.runtime
        backend=ModelHeap(**options)
        observer=hardware.WindowsDeviceHardwareObservations(backend=backend)
        from qq_nt_replica.primary_windows_system_records import WindowsSystemRecordObservations
        from qq_nt_replica.primary_windows_wmi import WindowsWMIObservations
        from qq_nt_replica.primary_windows_threads import _WorkerServiceObservations
        # Match WindowsSigner's real worker-services forwarder chain. Only the
        # SDK service's unrelated handles predicate and the OS backend are MODEL.
        system_records=WindowsSystemRecordObservations(observer)
        wmi=WindowsWMIObservations(system_records)
        wmi.bind(r)
        r.worker_observations=_WorkerServiceObservations(NS(handles=lambda *args:False),wmi)
        self.addCleanup(system_records.close)
        self.addCleanup(wmi.close)
        self.assertIs(hardware._adapter_observer(r),observer)
        return s,r,observer,backend

    def test_real_worker_chain_same_block_two_queries_poststate_tail_and_relocation(self):
        s,r,observer,backend=self.fixture()
        seen=[]
        # Consume all Source eight bytes, but intercept unrelated owner-string assignment.
        invoke=details._invoke
        outputs=[]
        def call(runtime,rva,*args,**kw):
            if rva==0x75CEC0:
                from qq_nt_replica.primary_logger import _String
                outputs.append(_String.read(runtime,args[1]).value());return None
            return invoke(runtime,rva,*args,**kw)
        from qq_nt_replica import primary_device_hardware as effects
        apply=effects.apply_adapter_buffer
        def applied(runtime,buffer,capacity,effect,**kw):
            value=apply(runtime,buffer,capacity,effect,**kw)
            seen.append((buffer,r.memory.read(buffer+414,2),effect.known[414:416],r.memory.load(buffer+432,8)))
            return value
        with patch.object(details,'_invoke',side_effect=call),patch.object(effects,'apply_adapter_buffer',side_effect=applied):
            details.capture(r,0)
        self.assertEqual(len(backend.queries),2)
        self.assertEqual(backend.queries[0],backend.queries[1])
        self.assertEqual([x[1] for x in seen],[b'AB',b'CD'])
        self.assertTrue(all(x[2]==bytes(2) for x in seen))
        self.assertTrue(all(x[3]==x[0]+440 for x in seen))
        self.assertIn(b'0102030405064344',outputs)
        self.assertEqual([x[0] for x in backend.calls],['GetProcessHeap','HeapAlloc','GetAdaptersInfo','GetAdaptersInfo','HeapFree'])
        self.assertFalse(backend.buffers);self.assertFalse(observer.snapshot()['physical_adapter_caller_debt'])
        self.assertIs(hardware._adapter_observer(r),observer)
        self.assertEqual([item['api'] for item in observer.records],
                         ['HeapAlloc.adapter_caller','GetAdaptersInfo','GetAdaptersInfo','HeapFree.adapter_caller'])
        wmi=r.worker_observations.fallback
        self.assertIs(wmi.fallback._fallback,observer)
        self.assertIsNone(wmi.backend)
        self.assertIsNone(wmi.fallback._backend)
        observer.close();self.assertTrue(backend.closed)

    def test_111_frees_then_reallocates_and_reads_each_poststate(self):
        s,r,observer,backend=self.fixture(overflow=True)
        post=[]
        write=r.memory.write
        def written(address,raw,**kw):
            if kw.get('source')=='Own.adapter_caller.GetAdaptersInfo_poststate':post.append(raw[414:416])
            return write(address,raw,**kw)
        invoke=details._invoke
        with patch.object(r.memory,'write',side_effect=written),patch.object(details,'_invoke',side_effect=lambda runtime,rva,*a,**kw: None if rva==0x75CEC0 else invoke(runtime,rva,*a,**kw)):
            details.capture(r,0)
        self.assertEqual(post,[b'XY',b'CD'])
        self.assertEqual([x[0] for x in backend.calls],['GetProcessHeap','HeapAlloc','GetAdaptersInfo','HeapFree','GetProcessHeap','HeapAlloc','GetAdaptersInfo','HeapFree'])
        self.assertEqual([x[1] for x in backend.queries],[704,1408])
        self.assertFalse(backend.buffers);observer.close()

    def test_null_stops_without_query_or_free(self):
        s,r,observer,backend=self.fixture(null=True)
        with self.assertRaisesRegex(PrimarySemanticUnavailable,'NULL'):
            details.capture(r,0)
        self.assertEqual([x[0] for x in backend.calls],['GetProcessHeap','HeapAlloc'])
        self.assertFalse(observer.snapshot()['physical_adapter_caller_debt'])
        observer.close()

    def test_failed_free_retains_debt_without_cleanup_retry(self):
        s,r,observer,backend=self.fixture(free_fail=True)
        invoke=details._invoke
        with patch.object(details,'_invoke',side_effect=lambda runtime,rva,*a,**kw: None if rva==0x75CEC0 else invoke(runtime,rva,*a,**kw)):
            with self.assertRaisesRegex(PrimarySemanticUnavailable,'HeapFree failed'):
                details.capture(r,0)
        self.assertEqual(sum(name=='HeapFree' for name,_ in backend.calls),1)
        self.assertTrue(observer.snapshot()['physical_adapter_caller_debt'])
        self.assertIn(backend._adapter_caller.guest,r.allocations)
        with self.assertRaisesRegex(PrimarySemanticUnavailable,'remains owned'):
            observer.close()
        self.assertFalse(observer.closed)
        # Explicit MODEL resource teardown, never a Source success or hidden retry.
        backend.buffers.clear();backend._adapter_caller=None

    def test_free_exception_windows_never_repeat_native_free(self):
        for window in ('native_outcome_unknown','record_after_success'):
            with self.subTest(window=window):
                s,r,observer,backend=self.fixture()
                fault=RuntimeError('MODEL '+window)
                slots=[]
                native_call=backend._call
                def call(library,name,*args):
                    result=native_call(library,name,*args)
                    if name=='HeapFree' and window=='native_outcome_unknown':
                        slots.append(backend._adapter_caller)
                        # Simulate an effect followed by a call-boundary exception;
                        # the product cannot infer success from this test's model.
                        raise fault
                    return result
                def append(record):
                    slots.append(backend._adapter_caller)
                    raise fault
                if window=='record_after_success':
                    backend.cleanup_records=NS(append=append)
                invoke=details._invoke
                with patch.object(backend,'_call',side_effect=call),patch.object(details,'_invoke',
                        side_effect=lambda runtime,rva,*a,**kw: None if rva==0x75CEC0 else invoke(runtime,rva,*a,**kw)):
                    with self.assertRaises(RuntimeError) as caught:details.capture(r,0)
                self.assertIs(caught.exception,fault)
                self.assertEqual(sum(name=='HeapFree' for name,_ in backend.calls),1)
                self.assertFalse(backend.buffers)
                slot=slots[0]
                self.assertTrue(slot.release_attempted)
                self.assertFalse(slot.release_failed)
                self.assertIn(slot.guest,r.allocations)
                if window=='native_outcome_unknown':
                    self.assertFalse(slot.released)
                    self.assertIs(backend._adapter_caller,slot)
                    self.assertTrue(observer.snapshot()['physical_adapter_caller_debt'])
                    with self.assertRaisesRegex(PrimarySemanticUnavailable,'remains owned'):observer.close()
                    self.assertEqual(sum(name=='HeapFree' for name,_ in backend.calls),1)
                    # MODEL effect is known only to this test. Drop the retained
                    # unknown receipt explicitly, never report a Source success.
                    backend._adapter_caller=None
                else:
                    self.assertTrue(slot.released)
                    self.assertIsNone(backend._adapter_caller)
                    self.assertFalse(observer.snapshot()['physical_adapter_caller_debt'])
                observer.close()
                self.assertTrue(backend.closed)

    def test_business_exception_keeps_first_error_and_host_cleans_only_slot(self):
        for cleanup_fails in (False,True):
            with self.subTest(cleanup_fails=cleanup_fails):
                s,r,observer,backend=self.fixture(free_fail=cleanup_fails)
                fault=InputError('MODEL consume failure')
                with patch.object(details._String,'construct',side_effect=fault):
                    with self.assertRaises(InputError) as caught:details.capture(r,0)
                self.assertIs(caught.exception,fault)
                self.assertEqual(bool(backend.buffers),cleanup_fails)
                self.assertFalse(any(x['api']=='HeapFree.adapter_caller' for x in observer.records))
                self.assertEqual(sum(name=='HeapFree' for name,_ in backend.calls),1)
                if cleanup_fails:
                    self.assertTrue(observer.snapshot()['physical_adapter_caller_debt'])
                    self.assertTrue(any('cleanup failed' in note for note in fault.__notes__))
                    with self.assertRaises(PrimarySemanticUnavailable):observer.close()
                    backend.buffers.clear();backend._adapter_caller=None
                else:
                    self.assertTrue(any(x['api']=='host.HeapFree.adapter_caller' for x in observer.records))
                    observer.close()

    def test_no_physical_observer_preserves_sparse_unknown_tail(self):
        s=signer();r=s.runtime
        raw=bytearray(704)
        raw[404:408]=(6).to_bytes(4,'little')
        raw[408:416]=b'123456XY'
        effect=hardware.adapter_buffer_effect(bytes(raw),0x10000)
        r.worker_observations=NS(take=lambda *args:(0,(effect,704)))
        with self.assertRaises(UnknownMemory):details.capture(r,0)
        self.assertEqual(effect.known[414:416],bytes(2))

    def test_wrong_guest_pointer_rejects_before_source_free(self):
        s,r,observer,backend=self.fixture(overflow=True)
        invoke=details._invoke
        def call(runtime,rva,*args,**kw):
            if rva==0x3E94F90:return invoke(runtime,rva,args[0]+1,**kw)
            return invoke(runtime,rva,*args,**kw)
        with patch.object(details,'_invoke',side_effect=call):
            with self.assertRaisesRegex(PrimaryProgramLimit, 'actual allocation'):details.capture(r,0)
        self.assertFalse(backend.buffers)
        self.assertFalse(any(x['api']=='HeapFree.adapter_caller' for x in observer.records))
        self.assertEqual(sum(name=='HeapFree' for name,_ in backend.calls),1) # host cleanup only
        observer.close()


if __name__=='__main__':unittest.main()
