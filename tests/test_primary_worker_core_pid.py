"""MODEL physical APIs, real device batch/service/lease/scope validators."""
import os
import threading
import unittest
from contextlib import contextmanager
from types import SimpleNamespace as NS
from unittest.mock import patch

from test_primary_client_configuration_request import signer
from qq_nt_replica.primary_windows_core_observations import WindowsCoreObservations
from qq_nt_replica.primary_windows_caller import WindowsCallerObservations, WindowsCallerAPIBackend
from qq_nt_replica.primary_windows_device_process_records import WindowsDeviceProcessRecordObservations, WindowsDeviceProcessRecordAPIBackend
from qq_nt_replica.primary_windows_threads import WindowsSDKThreadService, _WorkerServiceObservations, _LIVE_SERVICES
from qq_nt_replica.primary_host_services import GuestExitRegistrar
from qq_nt_replica.primary_worker_device import invoke as worker_invoke
from qq_nt_replica.primary_worker_batch import run_mode2_batch
from qq_nt_replica.primary_worker_entry import WorkerEntryState
from qq_nt_replica.primary_device_request import _DeviceDrainGrant, _activate_drain
from qq_nt_replica.errors import InputError
from qq_nt_replica.primary_vm import PrimarySemanticUnavailable


class ModelStop(Exception):pass


class CallerOS(WindowsCallerAPIBackend):
    def __init__(self):self.calls=[]
    def _call(self,library,name,result,types,values):
        self.calls.append((name,values));return 12345,0
    def request(self,name,args):
        if name=='GetCurrentProcessId':
            self.calls.append((name,args));return 12345,b'',0
        raise AssertionError(name)
    def close(self):pass


class ProcessOS(WindowsDeviceProcessRecordAPIBackend):
    def __init__(self):
        self._initialize_domain();self.calls=[];self._libraries={};self.cleanup_records=[];self.fault=None
    def _call(self,library,name,result,types,values):
        self.calls.append((name,types,values))
        assert name=='GetCurrentProcessId' and types==() and values==()
        return 54321,0
    def request(self,name,args):
        result,effects,error=super().request(name,args)
        return (1<<32 if self.fault=='width' else result),(b'x' if self.fault=='effects' else effects),error
    def close(self):self.closed=True


class WorkerCorePID(unittest.TestCase):
    def fixture(self):
        r=signer().runtime
        def cleanup_model_storage():
            for pointer in tuple(r.allocations):r._free_allocation(pointer)
        self.addCleanup(cleanup_model_storage)
        # Actual primary signer fixture has no physical CRT. Supply an explicit
        # MODEL preexisting FLS index/result through the original fallback API.
        r.memory.map(r.image_base+0x6D8E968,bytearray(1),name='MODEL CRT fallback selection',initialized=True)
        r.memory.map(r.image_base+0x6744470,bytearray(4),name='MODEL allocated CRT FLS index',initialized=True)
        reg=GuestExitRegistrar();reg.bind(r)
        caller_os=CallerOS();caller=WindowsCallerObservations(backend=caller_os)
        events=[];core=WindowsCoreObservations(tap=events.append);core.bind(r);core.bind_caller(caller)
        r.raw_core_observations=core
        self.addCleanup(core.close)
        self.addCleanup(caller.close)
        service=object.__new__(WindowsSDKThreadService)
        service._runtime=r;service._registrar=reg
        service._owner=(os.getpid(),threading.get_native_id())
        service._execution=threading.Lock();service._execution_tid=None
        service._closed=False;service._closing=False;service._failure=None
        service._close_token=object();service._device_request_serial=0
        service._threads=[];service._secondary=[];service._crt_domains={}
        service._holder_slot=None;service._holder_errors={}
        service._gate=threading.Event();service._gate.set()
        state={'process':None,'called':False}
        @contextmanager
        def services():
            api=ProcessOS();port=WindowsDeviceProcessRecordObservations(backend=api)
            # FLS and last-error are the explicit OS boundary for the existing
            # _context/require_current path, not replacements for validators.
            class Fallback:
                def take(self,runtime,name,args):
                    if name=='GetLastError':return 0,b''
                    if name=='FlsGetValue':return 0x45670000,b''
                    if name=='SetLastError':return None,b''
                    raise AssertionError(name)
            port.fallback=Fallback()
            state['process']=port
            try:yield {'observations':_WorkerServiceObservations(service,port),'filetime':iter(())}
            finally:port.close()
        service._observer_factory=services
        row={'_kind':'secondary','task':r.image_base+0x6751C58,'context':0x98760000,
             'handle':123,'handle_closed':False,'source_completed':False,'host_failure':None,
             '_checkpoint':threading.Event()}
        service._threads.append(row);service._secondary.append(row)
        # Explicit MODEL queued callback and parked drain checkpoint inputs.
        # Queue transfer, device owner factory and all validators execute below.
        task=row['task'];memory=r.memory
        node=r._operator_new(56);active=r._operator_new(16);local=r._operator_new(24)
        memory.write(node,bytes(56),source='MODEL queued function node')
        for address,value in ((task+32,1),(task+0xD8,2),(task+40,node),(task+48,node),(task+56,1),
                              (node,task+40),(node+8,task+40),(node+48,active),
                              (active,r.image_base+0x3FD6FF8),(active+8,r.image_base+0x6751840)):
            memory.store(address,value,1 if address==task+32 else 4 if address==task+0xD8 else 8,source='MODEL callback prestate')
        self.assertEqual(memory.load(r.image_base+0x3FD6FF8+40,8),r.image_base+0xBD6170)
        entry=WorkerEntryState(task,frame=0x77880000,local_list=local,iterations=0,mode=2,local_initialized=True)
        r.worker_entry_states={task:entry}
        row.update(_launch=object(),_source_chain=(row['context'],task),source_frame=entry.frame,
                   continuation_kind='drain',consumed_ticket=7)
        state.update(node=node,active=active,local=local,entry=entry)
        r._temporaries=iter(((0x58,0x77890000,bytes(0x58)),))
        return r,reg,core,caller,caller_os,events,service,row,state

    def run_worker(self,fault=None):
        r,reg,core,caller,caller_os,events,service,row,state=self.fixture()
        output=r._operator_new(8);r.memory.write(output,b'ZZZZYYYY',source='MODEL DWORD destination')
        errors=[];original=r.invoke
        def invoke(vm,rva,cells,**kw):
            if rva==0x3E81800:
                self.assertIsNone(r.__dict__.get('_primary_direct_scope'))
                entry=state['entry'];tid=threading.get_native_id()
                grant=_DeviceDrainGrant((7,tid,'drain'),entry,service._park_signature(entry),r._main_generation,None)
                row['_device_drain_grant']=grant
                _activate_drain(service,row,grant.ticket)
                entry.iterations+=1
                run_mode2_batch(r,row['task'],state['local'])
                raise AssertionError('MODEL BD6170 boundary did not execute')
            if rva!=0xBD6170:return original(vm,rva,cells,**kw)
            state['called']=True
            scope=r._primary_direct_scope;owner=scope.device_owner
            self.assertIs(owner,r._primary_device_request_owner)
            self.assertTrue(owner.valid())
            self.assertEqual(owner.state.task,r.image_base+0x6751C58)
            # This is the BD6170 program boundary for this unit test;
            # _secondary_entry/_context/run_mode2_batch/device_request_call/owner.valid,
            # PrimaryDirectScope._require_live and service validator are real.
            with self.assertRaises(InputError):caller.core_request(r,'GetCurrentProcessId',(),None)
            restore=lambda:None
            lease=reg.current_lease()
            if fault=='no_scope':
                scope=r.__dict__.pop('_primary_direct_scope')
                restore=lambda:r.__dict__.__setitem__('_primary_direct_scope',scope)
            elif fault in ('grant','batch','node','owner'):
                obj,key=({'grant':(owner.grant,'active'),'batch':(owner.state,'call_pending'),
                          'node':(owner.state,'current_node'),'owner':(owner,'active')})[fault]
                prior=getattr(obj,key);setattr(obj,key,False if fault!='node' else 0)
                restore=lambda:setattr(obj,key,prior)
            elif fault=='service_owner':
                service._execution_tid=None
                restore=lambda:setattr(service,'_execution_tid',threading.get_native_id())
            elif fault=='no_lease':
                stack=reg._leases[threading.get_native_id()];stack.pop()
                restore=lambda:stack.append(lease)
            elif fault=='closing':
                lease.closing=True
                restore=lambda:setattr(lease,'closing',False)
            elif fault in ('effects','width'):
                state['process'].backend.fault=fault
            try:
                if fault=='wrong_host':return core.caller_api(r,'GetCurrentProcessId',())
                if fault=='wrong_output':return core.caller_api(r,'GetCurrentProcessId',(),output,4)
                if fault=='wrong_api':return core.caller_api(r,'IsWindowVisible',(1,))
                if fault=='foreign_runtime':return core.caller_api(NS(),'GetCurrentProcessId',())
                if fault=='suspended':
                    with lease.suspend():worker_invoke(r,0x2DE942F,(output,))
                else:worker_invoke(r,0x2DE942F,(output,))
            finally:restore()
            raise ModelStop('MODEL ended after actual PID Source host')
        def thread_main():
            row['thread_id']=threading.get_native_id()
            try:service._secondary_entry(row)
            except BaseException as error:errors.append(error)
        _LIVE_SERVICES.add(service)
        try:
            with patch.object(r,'invoke',side_effect=invoke):
                thread=threading.Thread(target=thread_main);thread.start();thread.join(5)
            self.assertFalse(thread.is_alive())
            return r,core,caller_os,events,state,errors,output
        finally:
            _LIVE_SERVICES.discard(service)
            # ModelStop records a bounded program stop, not a successful Source
            # thread terminal/CRT cleanup. Original domain restoration still runs.

    def test_device_batch_routes_pid_once_and_creator_caller_stays_strict(self):
        r,core,creator,events,state,errors,output=self.run_worker()
        try:
            self.assertTrue(state['called'])
            self.assertEqual(len(errors),1);self.assertIsInstance(errors[0],ModelStop)
            self.assertEqual(state['process'].backend.calls,[('GetCurrentProcessId',(),())])
            self.assertEqual(r.memory.read(output,8),(54321).to_bytes(4,'little')+b'YYYY')
            self.assertEqual(len(events),1)
            self.assertEqual((events[0]['name'],events[0]['arguments'],events[0]['result'],events[0]['thread_role']),
                             ('GetCurrentProcessId',(),54321,'sdk_worker'))
            self.assertFalse(creator.calls)
            self.assertEqual(core.caller_api(r,'GetCurrentProcessId',()),12345)
            self.assertEqual(creator.calls,[('GetCurrentProcessId',())])
        finally:r._free_allocation(output)

    def test_wrong_source_output_and_worker_service_domain_reject(self):
        for fault in ('wrong_host','wrong_output','wrong_api','service_owner','no_scope','no_lease','closing',
                      'suspended','foreign_runtime','effects','width','grant','batch','node','owner'):
            with self.subTest(fault=fault):
                r,core,creator,events,state,errors,output=self.run_worker(fault)
                try:
                    self.assertTrue(errors);self.assertIsInstance(errors[0],(InputError,PrimarySemanticUnavailable))
                    self.assertEqual(r.memory.read(output,8),b'ZZZZYYYY')
                    self.assertEqual(events,[])
                    self.assertFalse(creator.calls)
                    expected=1 if fault in ('effects','width') else 0
                    self.assertEqual(len(state['process'].backend.calls),expected)
                finally:r._free_allocation(output)


if __name__=='__main__':unittest.main()
