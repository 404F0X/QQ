"""Synthetic Windows control boundary, real device batch and pending lifetimes.

Windows host/issuer type and close validity are deliberately synthetic (as in
the record-tree tests), never genuine Windows proof. Allocation, dispatch,
publication, tree erasure, completion, record destructors and both frees run.
"""
from contextlib import ExitStack
from types import SimpleNamespace as NS
import hashlib
import threading
import unittest
from unittest.mock import patch

import test_primary_worker_core_pid as worker
from qq_nt_replica import primary_request_transport as transport, primary_sdk as sdk
from qq_nt_replica import primary_custom_allocator as allocator
from qq_nt_replica.primary_logger import _String
from qq_nt_replica.primary_device_request import _DeviceDrainGrant, _activate_drain
from qq_nt_replica.primary_worker_batch import run_mode2_batch
from qq_nt_replica.primary_windows_threads import _LIVE_SERVICES
from qq_nt_replica.primary_notification_files import FileSelectorMaterial
from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
from qq_nt_replica.errors import InputError
from qq_nt_replica.primary_memory import PrimaryMemoryLimit
from qq_nt_replica.primary_host_services import _ExitRecord


class Host(NS):
    def _check_owner(self):
        if self._thread!=threading.get_native_id():raise InputError('MODEL creator thread required')

    def _worker_services(self):
        return self._model_factory()

    def _operation(self, method, *args, **kwargs):
        # Explicit synthetic Windows operation boundary; the public signer and
        # original registrar lease below are real model implementations.
        with self._registrar.operation():
            return getattr(self._signer, method)(*args, **kwargs)


class PendingPayloadLifetime(unittest.TestCase):
    def fixture(self,crt=False,*,online=False,online_attempts=4):
        r, reg, core, caller, api, events, service, row, state = worker.WorkerCorePID.fixture(self)
        raw=b'MODEL --notcmalloc\0' if crt else b'MODEL pending allocation\0'
        initial=bytes(2);pointer=0x7600000000
        material=FileSelectorMaterial(initial,pointer,raw,'synthetic-test-input','explicit-model',
            hashlib.sha256(initial+pointer.to_bytes(8,'little')+raw).hexdigest())
        allocator.install_model_allocator(r,material,supplier=r._primary_entry_owner.addresses.allocation)
        from qq_nt_replica import primary_windows_allocator_issuer as wi, primary_windows_signer as ws
        from qq_nt_replica import primary_sign_lifecycle as lifecycle, primary_request_audit as audit
        stack=ExitStack();self.addCleanup(stack.close)
        stack.enter_context(patch.object(wi,'WindowsAllocatorIssuer',allocator.ModelAllocatorIssuer))
        stack.enter_context(patch.object(ws,'WindowsSigner',Host))
        stack.enter_context(patch.object(lifecycle,'_CloseDirectOwner',NS))
        host=Host(_signer=r._primary_entry_owner,_registrar=reg,_threads=service,
                  _thread=threading.get_native_id(),_state='open')
        issuer=r._primary_allocator_issuer;issuer.owner=host;issuer.registrar=reg
        def dispose():
            r.__dict__.pop('_primary_close_direct_owner',None)
            stack.close()
            allocator.dispose_model_allocator(r)
        self.addCleanup(dispose)
        # Audit/logging and decoded response/business effects are outside this
        # ownership test. Never mock allocation, free, dispatch or completion.
        for name in ('begin','construct','destroy','annotate','submit','finish_failure','_owner','consume'):
            stack.enter_context(patch.object(audit,name,return_value=None))
        stack.enter_context(patch.object(audit,'construct',side_effect=lambda runtime,event:
            runtime.memory.write(event,bytes(256),source='MODEL initialized audit event')))
        stack.enter_context(patch.object(transport,'feature',return_value=0))
        stack.enter_context(patch.object(transport,'_logger',return_value=0))
        memory=r.memory;base=r.image_base;gate=base+0x6751AB8
        memory.write(gate,bytes(0x7C),source='MODEL initialized receiver prestate')
        memory.store(base+0x6751B30,1,4,source='MODEL receiver constructor completed input')
        control=r._operator_new(40);memory.write(control,bytes(40),source='MODEL receiver control prestate')
        memory.store(control,base+0x41487B8,8,source='MODEL receiver control vtable')
        memory.store(control+24,base+0x41486F8,8,source='MODEL receiver object vtable')
        for address,value in ((gate+8,control+24),(gate+16,control),(gate+24,gate+32),
                              (gate+48,1),(gate+96,gate+104)):
            memory.store(address,value,8,source='MODEL receiver prestate')
        r.locks[gate+56]=0
        reg(base+0xBCEDF0)
        with reg.operation():transport.initialize_commands(r)
        cache=r._operator_new(24);memory.write(cache,bytes(24),source='MODEL empty duplicate cache')
        memory.store(cache,cache+8,8,source='MODEL duplicate cache sentinel')
        stack.enter_context(patch.object(transport,'_cache_manager',return_value=transport._Map(r,cache,True)))
        result={};original=r.invoke
        if online:
            from qq_nt_replica import primary_caller_queue as queue, primary_caller_diagnostics as diagnostics
            from qq_nt_replica.primary_worker_entry import WorkerEntryState
            from qq_nt_replica.primary_configuration_callbacks import install_image
            install_image(r)
            host._busy=False;host._model_factory=service._observer_factory
            service._observer_factory=host._worker_services
            r._shared_locale_source_epoch=object()  # Explicit MODEL image identity.
            task=r._operator_new(0x100);memory.write(task,bytes(0x100),source='MODEL online task')
            memory.store(task+0xD8,1,4,source='MODEL mode1')
            memory.store(task+0xF8,1,1,source='MODEL original worker already started')
            queue._initialize_list(r,task+96)
            memory.store(task+96+40,100,4,source='MODEL retry capacity')
            memory.store(task+96+45,1,1,source='MODEL retry queue enabled')
            row['task']=task;service._secondary_direct_serial=0
            result['task']=task
            r._temporaries=r._primary_entry_owner.addresses.temporary
            state['entry']=WorkerEntryState(task,local_list=state['local'])
            r.worker_entry_states={task:state['entry']}
            # The singleton and encoded inputs are MODEL boundaries. Real
            # secondary/consume/dispatch/capture/clone/destructor guards run.
            stack.enter_context(patch('qq_nt_replica.primary_worker_response._owner',return_value=None))
            def submit(actual,owner,cache,columns,function):
                from qq_nt_replica.primary_worker_handoff import _configured
                producer=queue._online_producer(r)
                producer['audit']=NS(active=False,stage='complete',status_completed=True)
                scratch=r._operator_new(0x178);memory.write(scratch,bytes(0x178),source='MODEL encoded input frame')
                tag=r._operator_new(24);_String.construct(r,b'MODEL long online tag'*2).write_to(tag)
                packet=r._operator_new(4);memory.write(packet,b'body',source='MODEL input body')
                r.request_transport=transport.RequestTransportBinding(memory.load(base+0x41486F8+16,8),
                    memory.load(base+0x41486F8+8,8),lambda _:0,send)
                active=memory.load(function+32,8)
                source_node=memory.load(active+24,8)
                source_vector=memory.load(source_node+24,8)
                result['source_payload']=_String.read(r,source_vector).get(16,8)
                _configured(r,gate,tag,packet,4,function,columns,1,scratch,scratch+0x80)
                transport._destroy_function(r,function+8)
                _String.read(r,tag).destroy();r._free_allocation(tag);r._free_allocation(packet);r._free_allocation(scratch)
            def send(receiver,command,body,sequence):
                before=set(r._custom_allocator_backend.records)
                snapshot=transport.capture_pending_request(r,receiver,command,body,sequence,owner=host)
                self.assertEqual(set(r._custom_allocator_backend.records),before)
                result['snapshot']=snapshot
                record=snapshot._record;callback=snapshot._callback
                captured=memory.load(callback+24,8);vector=memory.load(captured+24,8)
                payloads=[memory.load(a+16,8) for a in (record+24,record+48,record+72,vector)]
                result.update(sent=True,record=record,node=snapshot._node,callback=callback,
                    payloads=payloads,captured=captured,vector=vector)
            stack.enter_context(patch.object(diagnostics,'submit_cached',side_effect=submit))
        def invoke(vm,rva,cells,**kwargs):
            if online and rva==0x1CC6E10:
                values=tuple(vm.cells.value(index) for index in cells)
                _String.construct(r,b'MODEL encoded online request'*3).write_to(values[0])
                _String.construct(r,b's'*32).write_to(values[4])
                memory.store(values[3],0,4,source='MODEL encoding status')
                memory.store(values[5],0,4,source='MODEL encoding mode')
                return None
            if online and rva==0x3E81800:
                manager=r._operator_new(0xD0);memory.write(manager,bytes(0xD0),source='MODEL online manager')
                _String.construct(r,b'MODEL manager prefix long').write_to(manager)
                memory.store(manager+0xC0,row['task'],8,source='MODEL online retry task')
                head=state['local'];queue._initialize_list(r,head)
                source=r._operator_new(40);memory.write(source,bytes(40),source='MODEL online record')
                values=diagnostics._Strings(r);values.push(_String.construct(r,b'MODEL original online retained column'*2))
                queue._write(r,source,values);memory.store(source+32,online_attempts,4,source='MODEL source retry count')
                queue.append_node(r,head,source);queue._destroy(r,source);r._free_allocation(source)
                capture=r._operator_new(24);memory.write(capture,bytes(24),source='MODEL Source consumer capture')
                memory.store(capture+16,manager,8,source='MODEL capture manager')
                memory.store(row['task']+0xB8,capture,8,source='MODEL Source consumer owner')
                entry=state['entry'];entry.active=capture;entry.target=base+0x1D04120;entry.call_pending=True
                queue.consume(r,manager,head)
                entry.call_pending=False
                queue.clear(r,head)
                raise worker.ModelStop('MODEL after real online capture; no Native idle claim')
            if rva==0x3E81800:
                entry=state['entry'];grant=_DeviceDrainGrant((7,threading.get_native_id(),'drain'),entry,
                    service._park_signature(entry),r._main_generation,None)
                row['_device_drain_grant']=grant;_activate_drain(service,row,grant.ticket);entry.iterations+=1
                run_mode2_batch(r,row['task'],state['local'])
            elif rva==0xBD6170:
                self.assertTrue(r._primary_device_request_owner.valid())
                record=r._operator_new(0xB8);memory.write(record,bytes(0xB8),source='MODEL source request input')
                memory.store(record,base+0x414B4C8,8,source='MODEL request control vtable')
                _String.construct(r,b'MODEL long pending tag'*2).write_to(record+24)
                _String.construct(r,b's'*32).write_to(record+72)
                function=r._operator_new(56);memory.write(function,bytes(56),source='MODEL function input')
                active=r._operator_new(48);memory.write(active,bytes(48),source='MODEL callback input')
                memory.store(active,base+0x3FD7188,8,source='MODEL callback vtable')
                memory.store(active+8,base+0x6751840,8,source='MODEL callback device')
                _String.construct(r,b'MODEL long callback name'*2).write_to(active+16)
                memory.store(function+32,active,8,source='MODEL source callback owner')
                scratch=r._operator_new(0x178);memory.write(scratch,bytes(0x178),source='MODEL handoff locals')
                packet=_String.construct(r,b'MODEL outgoing body'*20)
                memory.store(record+120,packet.get(16,8),8,source='MODEL borrowed outgoing packet')
                r.request_transport=transport.RequestTransportBinding(memory.load(base+0x41486F8+16,8),
                    memory.load(base+0x41486F8+8,8),lambda _:0,
                    lambda *args:result.update(sent=True))
                transport.dispatch(r,gate,record,function,scratch,0,packet,scratch,scratch+0x80)
                callback=memory.load(record+168,8);node=transport._Map(r,gate+24).find(1)
                result.update(record=record,node=node,callback=callback,
                    payloads=[memory.load(a+16,8) for a in (record+24,record+48,record+72,callback+16)])
                transport._destroy_function(r,function+8);r._free_allocation(function);r._free_allocation(scratch)
                raise worker.ModelStop('MODEL after actual pending dispatch')
            elif rva==0x3E8ED3C:return 100
            elif rva==0xBDCA30:
                if result.get('callback_failure'):raise result['callback_failure']
                return None
            elif rva==0x1CD3CB0:raise RuntimeError('MODEL response parse failure')
            else:return original(vm,rva,cells,**kwargs)
        stack.enter_context(patch.object(r,'invoke',side_effect=invoke))
        errors=[]
        def run():
            row['thread_id']=threading.get_native_id()
            try:service._secondary_entry(row)
            except BaseException as error:errors.append(error)
        _LIVE_SERVICES.add(service)
        try:
            thread=threading.Thread(target=run);thread.start();thread.join(5)
            self.assertFalse(thread.is_alive())
        finally:_LIVE_SERVICES.discard(service)
        if len(errors)!=1 or not isinstance(errors[0],worker.ModelStop):raise errors[0]
        r._temporaries=r._primary_entry_owner.addresses.temporary
        self.assertTrue(result['sent'])
        backend=r._custom_allocator_backend
        result['originals']={p:backend.records[p] for p in result['payloads']}
        for p in result['payloads']:
            life=backend.records[p][0]._pending_payload_lifetime
            self.assertIs(life.upper_record,backend.records[p])
            self.assertIs(life.storage_record,backend.storage.live.get(p))
        return r,reg,host,result

    def assert_freed(self,r,result):
        backend=r._custom_allocator_backend
        for p in result['payloads']:
            self.assertNotIn(p,backend.records);self.assertNotIn(p,backend.storage.live)
            lower=result['originals'][p][0]._pending_payload_lifetime.storage_record
            if lower is not None:self.assertEqual(sum(item is lower for item in backend.storage.source_free_seen),1)
        self.assertNotIn(result['record'],r.allocations)
        self.assertNotIn(result['node'],r.allocations)
        self.assertNotIn(result['callback'],r.allocations)

    def test_synthetic_close_runs_original_receiver_and_payload_destructors(self):
        r,reg,host,result=self.fixture();host._state='closing'
        r._primary_close_direct_owner=NS(runtime=r,signer=host._signer,windows=host,registrar=reg,valid=lambda:True)
        reg.close();self.assert_freed(r,result)
        self.assertEqual(reg._records[0].status,'completed')

    def test_online_retained_capture_failure_completion_frees_only_its_pending(self):
        for crt in (False,True):
            with self.subTest(crt=crt):
                try:
                    r,reg,host,result=self.fixture(crt,online=True)
                    snapshot=result['snapshot'];backend=r._custom_allocator_backend
                    self.assertNotEqual(result['source_payload'],result['payloads'][-1])
                    self.assertNotIn(result['source_payload'],backend.records)
                    # The MODEL stops its Source worker, so its snapshot must
                    # retain the real idle/failure rejection. No fake idle.
                    with self.assertRaises(PrimarySemanticUnavailable):snapshot.validate(host)
                    with self.assertRaises(InputError):
                        backend.dispatch(0xB75029,(result['payloads'][-1],))
                    self.assertEqual(host._operation('complete_request',snapshot.command,b'',
                        success=0,sequence=snapshot.sdk_sequence,error=1),'dispatched')
                    self.assert_freed(r,result)
                    self.assertNotIn(result['captured'],r.allocations)
                    self.assertNotIn(result['vector'],r.allocations)
                    self.assertEqual(host._operation('complete_request',snapshot.command,b'',
                        success=0,sequence=snapshot.sdk_sequence,error=1),'no_pending')
                finally:self.doCleanups()

    def test_online_retry_copy_and_extra_record_reference_remain_independent(self):
        from qq_nt_replica import primary_caller_queue as queue
        for crt in (False,True):
            for extra in (False,True):
                with self.subTest(crt=crt,extra_reference=extra):
                    try:
                        r,reg,host,result=self.fixture(crt,online=True,online_attempts=0)
                        snapshot=result['snapshot'];m=r.memory;backend=r._custom_allocator_backend
                        if extra:m.store(result['record']+8,1,4,source='MODEL outstanding original extra ref')
                        self.assertEqual(host._operation('complete_request',snapshot.command,b'',
                            success=0,sequence=snapshot.sdk_sequence,error=1),'dispatched')
                        head=result['task']+96
                        self.assertEqual(m.load(head+16,8),1)
                        retry=m.load(head+8,8);vector=m.load(retry+24,8)
                        payload=_String.read(r,vector).get(16,8)
                        self.assertNotEqual(retry,result['captured'])
                        self.assertNotIn(payload,result['payloads'])
                        self.assertIn(payload,backend.records)
                        self.assertEqual(m.load(retry+48,4),1)
                        if extra:
                            self.assertEqual(m.load(result['record']+8,4),0)
                            for pointer,original in result['originals'].items():
                                self.assertIs(backend.records[pointer],original)
                        else:self.assert_freed(r,result)
                        queue.clear(r,head)
                        self.assertNotIn(payload,backend.records)
                    finally:self.doCleanups()

    def test_normal_close_preserves_unfinished_sender_and_snapshot_debt(self):
        from test_primary_normal_sdk_transport import adapter
        from qq_nt_replica.primary_normal_sdk_transport import _Pending
        r,reg,host,result=self.fixture(online=True)
        normal=adapter();host.signer=host._signer;host._threads._active_owner=False
        normal._owner,normal._runtime,normal.binding=host,r,r.request_transport
        item=_Pending(result['snapshot']);normal._queue.append(item)
        with self.assertRaises(ExceptionGroup) as caught:normal.close()
        self.assertIn('idle original worker',str(caught.exception.exceptions[0]))
        self.assertEqual(normal.unsettled_count,1)
        self.assertFalse(item.completion_attempted)
        for pointer,original in result['originals'].items():
            self.assertIs(r._custom_allocator_backend.records[pointer],original)

    def test_online_callback_destructor_cannot_spend_another_pending_record(self):
        from dataclasses import replace
        r,reg,host,result=self.fixture(online=True)
        backend=r._custom_allocator_backend;pointer=result['payloads'][-1]
        region=backend.records[pointer][0];original=region._pending_payload_lifetime
        other=r._operator_new(0xB8)
        r.memory.write(other,bytes(0xB8),source='MODEL unrelated pending record')
        region._pending_payload_lifetime=replace(original,record=allocator._pending_span(r.memory,other,0xB8))
        try:
            with self.assertRaisesRegex(InputError,'original retained callback destructor'):
                host._operation('complete_request',result['snapshot'].command,b'',success=0,
                    sequence=result['snapshot'].sdk_sequence,error=1)
            self.assertIs(backend.records[pointer],original.upper_record)
            self.assertIs(r.memory._span(pointer,original.upper_record[1])[0],region)
            self.assertIn(result['record'],r.allocations)  # Partial Source completion remains debt.
        finally:
            region._pending_payload_lifetime=original  # Restore test corruption, never retry Source completion.

    def test_synthetic_completion_success_and_transport_error_free_after_node(self):
        for crt,success in ((False,0),(False,1),(True,0),(True,1)):
            with self.subTest(success=success,crt=crt):
                try:
                    r,reg,host,result=self.fixture(crt)
                    self.assertEqual(host._operation('complete_request',transport._COMMANDS[1],b'',
                        success=success,sequence=1,error=5),'dispatched')
                    self.assert_freed(r,result)
                finally:self.doCleanups()

    def test_parse_or_business_exception_preserves_original_pending_payloads(self):
        for parse in (False,True):
            with self.subTest(parse=parse):
                try:
                    r,reg,host,result=self.fixture()
                    if not parse:result['callback_failure']=RuntimeError('MODEL business callback failure')
                    with self.assertRaisesRegex(RuntimeError,'MODEL'):
                        host._operation('complete_request',transport._COMMANDS[1],b'bad' if parse else b'',
                                        success=1,sequence=1)
                    self.assertEqual(transport._Map(r,r.image_base+0x6751AD0).find(1),result['node'])
                    # Parse failure releases its temporary completion ref;
                    # a callback exception still retains that unresolved ref.
                    self.assertEqual(r.memory.load(result['record']+8,4),0 if parse else 1)
                    for p,record in result['originals'].items():
                        self.assertIs(r._custom_allocator_backend.records[p],record)
                finally:self.doCleanups()

    def test_changed_publication_identity_or_close_lease_never_frees_payload(self):
        for fault in ('sequence','record','descriptor','record_backing','payload_backing',
                      'owner','exit','lower','native_pin','lease'):
            with self.subTest(fault=fault):
                restore=lambda:None
                try:
                    r,reg,host,result=self.fixture();backend=r._custom_allocator_backend
                    pointer=result['payloads'][-1];upper=backend.records[pointer]
                    before=len(backend.storage.source_free_seen)
                    host._state='closing'
                    r._primary_close_direct_owner=NS(runtime=r,signer=host._signer,windows=host,
                                                     registrar=reg,valid=lambda:True)
                    if fault=='sequence':r.memory.store(result['record']+128,2,8,source='MODEL wrong sequence')
                    elif fault=='record':r.memory.store(result['node']+48,0,8,source='MODEL wrong record alias')
                    elif fault=='descriptor':
                        address=result['callback']+24
                        r.memory.store(address,r.memory.load(address,8)+1,8,source='MODEL changed String length')
                    elif fault in ('record_backing','payload_backing'):
                        region=upper[0] if fault=='payload_backing' else upper[0]._pending_payload_lifetime.record[1]
                        old=region.data;region.data=memoryview(bytearray(old))
                        restore=lambda:setattr(region,'data',old)
                    elif fault=='owner':r._primary_allocator_issuer.owner=Host()
                    elif fault=='exit':reg._records[0]=_ExitRecord(0,r.image_base+0xBCEDF0)
                    elif fault=='lower':
                        old=backend.storage.live[pointer];backend.storage.live[pointer]=old[:-1]+(1,)
                        restore=lambda:backend.storage.live.__setitem__(pointer,old)
                    elif fault=='native_pin':
                        issuer=object();token,view=r.memory._pin_native_span(pointer,upper[1],issuer)
                        def restore():r.memory._unpin_native_span(token,issuer);view.release()
                    original=backend.dispatch
                    def interrupted(rva,values):
                        if fault=='lease' and rva==0xB75029:
                            with patch.object(reg.current_lease(),'closing',False):return original(rva,values)
                        return original(rva,values)
                    with patch.object(backend,'dispatch',side_effect=interrupted):
                        with self.assertRaises((InputError,PrimarySemanticUnavailable,PrimaryMemoryLimit)):
                            if fault=='record':allocator._pending_membership(r,upper[0]._pending_payload_lifetime)
                            else:reg.close()
                    self.assertIs(backend.records[pointer],upper)
                    self.assertEqual(len(backend.storage.source_free_seen),before)
                    self.assertIsNotNone(r.memory._span(pointer,upper[1])[0])
                finally:
                    restore();self.doCleanups()

    def test_public_command_delete_failure_retains_backing_and_primary_error(self):
        for primary in (False,True):
            with self.subTest(primary=primary):
                try:
                    r,reg,host,result=self.fixture();backend=r._custom_allocator_backend
                    original=backend.dispatch;command=[];failure=RuntimeError('MODEL command delete failure')
                    def interrupted(rva,values):
                        if rva==0xB75029 and command and values==(command[0],):raise failure
                        answer=original(rva,values)
                        if rva==0xB75000 and not command:command.append(answer)
                        return answer
                    with patch.object(backend,'dispatch',side_effect=interrupted):
                        with self.assertRaises(RuntimeError) as denied:
                            host._operation('complete_request',transport._COMMANDS[1],b'bad' if primary else b'',
                                            success=int(primary),sequence=1)
                    if primary:
                        self.assertIn('parse failure',str(denied.exception))
                        self.assertTrue(any('cleanup failed' in note for note in denied.exception.__notes__))
                    else:self.assertIs(denied.exception,failure)
                    pointer=command[0];upper=backend.records[pointer]
                    self.assertIn(pointer,backend.storage.live)
                    self.assertIs(r.memory._span(pointer,upper[1])[0],upper[0])
                finally:self.doCleanups()


if __name__=='__main__':unittest.main()
