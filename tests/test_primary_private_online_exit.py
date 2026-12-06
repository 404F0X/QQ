"""MODEL of the host terminal seam; native imports/join/FLS are controlled."""
from contextlib import contextmanager, nullcontext
import ctypes
import os
import threading
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch

from qq_nt_replica.errors import InputError
from qq_nt_replica.primary_vm import PrimarySemanticUnavailable
from qq_nt_replica.primary_caller_online import _VTABLE
from qq_nt_replica.primary_host_services import GuestExitRegistrar
from qq_nt_replica.primary_windows_threads import WindowsSDKThreadService
from qq_nt_replica.primary_worker_entry import take_vector_batch
from qq_nt_replica import primary_task_exit as task_exit


class PrivateOnlineExitModel(unittest.TestCase):
    def fixture(self):
        service = WindowsSDKThreadService.__new__(WindowsSDKThreadService)
        tid = threading.get_native_id()
        task, manager, consumer, control, context, start, destination = (0x1000,0x4000,0x2000,0x3000,0x5000,0x5100,0x6000)
        values = {0x677DC88:manager,manager+0xC0:task,task+0xB8:consumer,
            control+8:0xBD4B00,control+16:task,task+0xD8:1,
            consumer:_VTABLE,consumer+8:0x1D019D0,consumer+16:manager}
        for offset in (0x28,0x60):
            values.update({task+offset:task+offset,task+offset+8:task+offset,task+offset+16:0})
        for offset in (0x20,0x55,0x8D):values[task+offset]=1
        order=[]
        def store(address, value, size, **kw):
            values[address]=value
            if address in (task+0x20,task+0x55,task+0x8D):order.append('clear_flag')
        memory=NS(load=lambda a,n:values.get(a,0),store=store,
            _unpin_native_span=lambda *a:order.append('unpin'),_record_native_write=lambda *a,**k:None)
        regions={address:NS(data=bytearray(size)) for address,size in ((manager,208),(task,256),(consumer,24))}
        memory._span=lambda address,size:(regions[address],0)
        runtime=service._runtime=NS(image_base=0,memory=memory,events=[],locks={},
            allocations={manager:208,task:256},postfetch_task=None)
        service._owner=(os.getpid(),tid)
        service._closing=service._active_owner=True
        service._execution_tid=tid
        service._execution=threading.Lock();service._execution.acquire()
        service._check_owner=lambda:None
        @contextmanager
        def suspend():
            order.append('suspend');yield
        lease=NS(closing=True,suspend=suspend)
        service._registrar=NS(_runtime=runtime,current_lease=lambda:lease,
            retire_thread=lambda *a:order.append('retire_thread'))
        service._close_token=object()
        bridge=service._worker_bridge=NS(_service_capability=object(),_launches={})
        service._bridge_capability=bridge._service_capability
        launch=NS(bridge=bridge,context=context,token=object(),thread_id=tid+1,handle=7,
            retired=False,joined=False,failure=None,request=None)
        def retire():launch.retired=True;order.append('retire_launch')
        launch.retire_host_resources=retire
        bridge._launches[launch.token]=launch
        port=NS(task=task,control=control,identity=(manager,consumer),failures=[],
            held=tid+1,state='held',pins=[[object(),None,(ctypes.c_ubyte*8)()],
                                       [object(),None,(ctypes.c_ubyte*8)()]])
        row=dict(task=task,context=context,_source_chain=(context,start,control,task),
            _caller_mode1_port=port,_launch=launch,thread_id=tid+1,handle=7,
            joined=False,handle_closed=False,source_completed=False,state='caller_mode1_waiting',
            native_still_active=True,_reference=None)
        operation=NS(phase='waiting',lock_acquired=True,failure=None)
        row['_caller_wait_source']=(NS(f_code=take_vector_batch.__code__,f_locals=dict(
            runtime=runtime,queue=task+0x60,state=operation,destination=destination)),)
        runtime.worker_list_operations={(0xBD51D0,task+0x60,destination):operation}
        service._secondary=service._threads=[row]
        service._caller_mode1_ports={task:port}
        runtime.worker_stop_checkpoint=service.stop_checkpoint
        service._save_domain=lambda:None;service._restore_domain=lambda *a:None
        service._retire_joined_domains=lambda:order.append('retire_domains')
        service._secondary_quiescent=lambda actual:actual['joined']
        def acquire(runtime, port):order.append('acquire_srw');port.held=tid
        def release(runtime, port):order.append('release_srw');port.held=None;port.state='idle'
        service.caller_mode1_srw_acquire=acquire
        service.caller_mode1_srw_release=release
        service._heartbeat_import=lambda runtime,name:lambda *a:order.append('wake')
        def join(actual, **kw):
            self.assertFalse(service._execution.locked())
            self.assertEqual(values[task+0x20],0)
            order.append('join')
            actual.update(joined=True,handle_closed=True,source_completed=True)
        service._join_secondary=join
        def srw(runtime,address,acquire):
            runtime.locks[address]=int(acquire)
            order.append('source_lock' if acquire else 'source_unlock')
        return service,runtime,row,values,order,srw

    def test_host_finalizer_runs_after_guest_and_before_runtime_unbind(self):
        registrar=GuestExitRegistrar()
        calls=[]
        runtime=NS(image_base=0,invoke=lambda *a:calls.append('guest'))
        registrar.bind(runtime);registrar(123)
        def finalizer(actual):
            self.assertIs(actual,runtime)
            self.assertIs(registrar._runtime,runtime)
            self.assertTrue(registrar.current_lease().closing)
            self.assertEqual(registrar.snapshot()['records'][0]['status'],'completed')
            calls.append('host')
        with patch('qq_nt_replica.primary_module_sync._quiescent',return_value=True):
            registrar.close(host_finalizer=finalizer)
        self.assertEqual(calls,['guest','host'])
        self.assertEqual(registrar.snapshot()['lifecycle'],'closed')
        self.assertIsNone(registrar._runtime)

    def test_real_destroy_stop_wake_join_retire_chain(self):
        service,runtime,row,values,order,srw=self.fixture()
        # Before the new terminal seam there is no callback for this dynamic task.
        self.assertFalse(row['joined']);self.assertEqual(values[0x1020],1)
        try:
            with patch.object(task_exit,'_srw',side_effect=srw), patch.object(task_exit,'_function'):
                service.finish_private_online_task(runtime)
            self.assertEqual(order.count('clear_flag'),3)
            for before,after in zip(('source_lock','clear_flag','source_unlock','wake','join','retire_domains','retire_launch'),
                                    ('clear_flag','source_unlock','wake','join','retire_domains','retire_launch','unpin')):
                self.assertLess(order.index(before),order.index(after))
            self.assertEqual(runtime.task_exit_states[0x1000],'complete')
            self.assertEqual(row['state'],'retired')
            self.assertTrue(row['joined'] and row['handle_closed'] and row['_launch'].retired)
            self.assertEqual(service._online_task_exit_observation['status'],'completed')
            with self.assertRaisesRegex(PrimarySemanticUnavailable,'already attempted'):
                service.finish_private_online_task(runtime)
            self.assertEqual(order.count('join'),1)
        finally:service._execution.release()

    def pending_fixture(self, queues):
        service,runtime,row,values,order,srw=self.fixture()
        runtime.invoke=lambda vm,rva,indices:order.append(('destructor',rva,vm.cells.value(0)))
        freed=[]
        runtime._free_allocation=lambda address:freed.append(address)
        values[_VTABLE+32]=0x1FE0  # Controlled function-object destructor target.
        if 'vector' in queues:
            head,node,storage=0x1060,0x8000,0x9000
            values.update({head:node,head+8:node,head+16:1,node:head,node+8:head,
                node+24:storage,node+32:storage+24,0x1090:1})
        if 'function' in queues:
            head,node,active,table=0x1028,0x8100,0x7100,0x7200
            values.update({head:node,head+8:node,head+16:1,node:head,node+8:head,
                node+48:active,active:table,table+32:0x1FE0})
        service._timeout_ms=0
        service._sync_quiescent=lambda:True
        service._gate=threading.Event()
        service._registrar.operation=lambda **kwargs:nullcontext()
        checkpoint=row['_checkpoint']=threading.Event();checkpoint.set()
        def alive(handle,pointer):
            ctypes.cast(pointer,ctypes.POINTER(ctypes.c_uint32))[0]=259
            return True
        service._kernel=NS(GetExitCodeThread=alive)
        return service,runtime,row,values,order,srw,freed

    def test_pending_wait_cancel_uses_source_destructors_without_business_consumer(self):
        for queues in (('vector',),('function',),('vector','function')):
            with self.subTest(queues=queues):
                service,runtime,row,values,order,srw,freed=self.pending_fixture(queues)
                before=dict(values)
                service._execution.release()
                service._drain_secondary(row,consume=False)
                self.assertEqual(values,before)  # Prepare neither consumes nor clears work.
                self.assertEqual(order,[])
                service._execution.acquire()
                original=KeyboardInterrupt('MODEL original deadline cancellation')
                try:
                    with patch.object(task_exit,'_srw',side_effect=srw):
                        with self.assertRaises(KeyboardInterrupt) as raised:
                            try:raise original
                            finally:service.finish_private_online_task(runtime)
                    self.assertIs(raised.exception,original)
                    self.assertEqual(runtime.task_exit_states[row['task']],'complete')
                    self.assertTrue(row['joined'] and row['handle_closed'] and row['_launch'].retired)
                    self.assertFalse(row['_caller_mode1_port'].pins)
                    self.assertTrue(service._queues_empty(row['task']))
                    self.assertLess(order.index('wake'),order.index('join'))
                    destructors=[event for event in order if isinstance(event,tuple)]
                    self.assertTrue(destructors)
                    self.assertTrue(all(event[1]==0x1FE0 for event in destructors))
                    self.assertLess(order.index('join'),order.index(destructors[0]))
                    self.assertCountEqual(freed,
                        ([0x9000,0x8000] if 'vector' in queues else [])+
                        ([0x8100] if 'function' in queues else []))
                    self.assertEqual(service._online_task_exit_observation['status'],'completed')
                finally:service._execution.release()

    def test_pending_wait_refuses_foreign_damaged_active_or_failed_rows(self):
        for problem in ('manager','reverse','launch','queue','local_batch','witness',
                        'callback','host_failure','launch_failure'):
            with self.subTest(problem=problem):
                service,runtime,row,values,order,srw,freed=self.pending_fixture(('vector',))
                if problem=='manager':runtime.allocations[0x4000]=207
                elif problem=='reverse':values[0x40C0]=0x1234
                elif problem=='launch':row['_launch'].bridge=object()
                elif problem=='queue':values[0x8008]=0
                elif problem=='local_batch':values[0x6010]=1
                elif problem=='witness':row['_caller_wait_source'][0].f_code=object()
                elif problem=='callback':row['state']='running';row['_checkpoint'].clear()
                elif problem=='host_failure':row['host_failure']='MODEL failure'
                else:row['_launch'].failure=RuntimeError('MODEL prior launch failure')
                before=dict(values)
                service._execution.release()
                with self.assertRaises((InputError,PrimarySemanticUnavailable)):
                    service._drain_secondary(row,consume=False)
                service._execution.acquire()
                try:
                    with patch.object(task_exit,'destroy_task') as destroy:
                        with self.assertRaises((InputError,PrimarySemanticUnavailable)):
                            service.finish_private_online_task(runtime)
                    destroy.assert_not_called()
                    self.assertEqual(values,before)
                    self.assertEqual(order,[])
                    self.assertEqual(freed,[])
                    self.assertFalse(row['joined'] or row['_launch'].retired)
                finally:service._execution.release()

    def test_foreign_or_nonquiescent_mapping_never_clears_source_flags(self):
        for problem in ('manager','reverse','launch','queue','local_batch','witness','checkpoint'):
            with self.subTest(problem=problem):
                service,runtime,row,values,order,srw=self.fixture()
                if problem=='manager':runtime.allocations[0x4000]=207
                elif problem=='reverse':values[0x40C0]=0x1234
                elif problem=='launch':row['_launch'].bridge=object()
                elif problem=='queue':values[0x1028+16]=1
                elif problem=='local_batch':values[0x6000+16]=1
                elif problem=='witness':row['_caller_wait_source']=None
                else:runtime.worker_stop_checkpoint=lambda *a:None
                try:
                    with patch.object(task_exit,'destroy_task') as destroy:
                        with self.assertRaises((InputError,PrimarySemanticUnavailable)):
                            service.finish_private_online_task(runtime)
                    destroy.assert_not_called()
                    self.assertEqual(values[0x1020],1)
                    self.assertFalse(row['joined'])
                finally:service._execution.release()

    def test_finalizer_failure_preserves_bound_failed_registrar(self):
        registrar=GuestExitRegistrar();runtime=NS(image_base=0,invoke=lambda *a:None)
        registrar.bind(runtime)
        original=RuntimeError('MODEL join failed')
        def fail(actual):raise original
        with patch('qq_nt_replica.primary_module_sync._quiescent',return_value=True):
            with self.assertRaises(RuntimeError) as raised:registrar.close(host_finalizer=fail)
        self.assertIs(raised.exception,original)
        self.assertIs(registrar._runtime,runtime)
        self.assertEqual(registrar.snapshot()['lifecycle'],'cleanup_failed')

    def test_observer_saves_mapping_before_destroy_and_capture_failure_does_not_skip_cleanup(self):
        for fail_capture in (False, True):
            with self.subTest(fail_capture=fail_capture):
                service,runtime,row,values,order,srw=self.fixture()
                captured=[]
                failure=RuntimeError('MODEL capture unavailable')
                def observe(stage, mapping):
                    captured.append((stage,mapping))
                    if stage=='before_destroy':
                        self.assertEqual(values[0x1020],1)
                        self.assertFalse(row['joined'])
                        if fail_capture:raise failure
                    return True
                service._private_online_exit_observer=observe
                try:
                    with patch.object(task_exit,'_srw',side_effect=srw),patch.object(task_exit,'_function'):
                        if fail_capture:
                            with self.assertRaises(RuntimeError) as raised:service.finish_private_online_task(runtime)
                            self.assertIs(raised.exception,failure)
                        else:service.finish_private_online_task(runtime)
                    self.assertTrue(row['joined'] and row['_launch'].retired)
                    self.assertEqual([stage for stage,_ in captured],['before_destroy','after_destroy'])
                    self.assertEqual(captured[0][1]['status'],'validated')
                    self.assertEqual(captured[1][1]['status'],'completed')
                    self.assertIsNone(service._private_online_exit_observer)
                finally:service._execution.release()

    def test_join_failure_preserves_source_debt_and_original_error(self):
        service,runtime,row,values,order,srw=self.fixture()
        original=RuntimeError('MODEL actual join failed')
        def fail(*a,**kw):raise original
        service._join_secondary=fail
        captured=[]
        service._private_online_exit_observer=lambda stage,row:captured.append((stage,row)) or True
        try:
            with patch.object(task_exit,'_srw',side_effect=srw),patch.object(task_exit,'_function'):
                with self.assertRaises(RuntimeError) as raised:service.finish_private_online_task(runtime)
            self.assertIs(raised.exception,original)
            self.assertFalse(row['joined'] or row['_launch'].retired)
            self.assertEqual(runtime.task_exit_states[0x1000],'incomplete')
            self.assertEqual(len(row['_caller_mode1_port'].pins),2)
            self.assertEqual(captured[-1][1]['status'],'failed')
        finally:service._execution.release()

    def test_join_returning_worker_failure_is_reported_after_retirement(self):
        for problem in ('worker_failure','worker_failure_and_capture_error','stale_other_task_only'):
            with self.subTest(problem=problem):
                service,runtime,row,values,order,srw=self.fixture()
                stale=RuntimeError('MODEL another task failure')
                original=RuntimeError('MODEL terminating worker failed')
                cause=ValueError('MODEL original source cause')
                original.__cause__=cause
                service._failure=stale
                service._timeout_ms=50
                runtime.invoke=lambda *args:None
                registrar=GuestExitRegistrar()
                registrar.bind(runtime)
                registrar.authorize_thread(row['thread_id'],service._close_token)
                service._registrar=registrar
                launch=row['_launch']
                def join(timeout):
                    self.assertFalse(service._execution.locked())
                    order.append('join')
                    launch.joined=launch.handle_closed=True
                    launch.exit_code=0
                    row['source_completed']=problem=='stale_other_task_only'
                    launch.failure=None if row['source_completed'] else original
                launch.join=join
                service._join_secondary=WindowsSDKThreadService._join_secondary.__get__(service)
                captured=[]
                capture_error=RuntimeError('MODEL unavailable capture')
                def observe(stage,mapping):
                    captured.append((stage,mapping))
                    if stage=='before_destroy' and problem=='worker_failure_and_capture_error':raise capture_error
                    return True
                service._private_online_exit_observer=observe
                try:
                    with patch.object(task_exit,'_srw',side_effect=srw), \
                         patch.object(task_exit,'_function') as consumer_cleanup, \
                         patch('qq_nt_replica.primary_module_sync._quiescent',return_value=True):
                        if problem=='stale_other_task_only':registrar.close(host_finalizer=service.finish_private_online_task)
                        else:
                            with self.assertRaises(RuntimeError) as raised:registrar.close(host_finalizer=service.finish_private_online_task)
                            self.assertIs(raised.exception,original)
                            self.assertIs(raised.exception.__cause__,cause)
                    consumer_cleanup.assert_called_once()
                    self.assertTrue(row['joined'] and row['handle_closed'] and launch.retired)
                    self.assertEqual(row['state'],'retired')
                    self.assertFalse(row['_caller_mode1_port'].pins)
                    self.assertIs(service._failure,stale)
                    if problem=='stale_other_task_only':
                        self.assertEqual(runtime.task_exit_states[0x1000],'complete')
                        self.assertEqual(captured[-1][1]['status'],'completed')
                        self.assertEqual(registrar.snapshot()['lifecycle'],'closed')
                    else:
                        self.assertEqual(runtime.task_exit_states[0x1000],'complete')
                        self.assertEqual(captured[-1][1]['status'],'failed')
                        self.assertEqual(registrar.snapshot()['lifecycle'],'cleanup_failed')
                        self.assertIs(registrar._runtime,runtime)
                        self.assertIs(row['_host_exception'],original)
                        if problem=='worker_failure_and_capture_error':
                            self.assertIs(original.private_online_capture_failure,capture_error)
                finally:service._execution.release()


class ClosePortLifetimeModel(unittest.TestCase):
    """Real Source terminal/SRW guards; only physical calls and join are MODEL."""
    @contextmanager
    def closing(self):
        from qq_nt_replica.primary_memory import PrimaryMemory
        from qq_nt_replica.primary_host_services import _ExecutionLease
        from qq_nt_replica.primary_sign_lifecycle import _CloseDirectOwner
        service,runtime,row,values,order,srw=PrivateOnlineExitModel().fixture()
        memory=runtime.memory=PrimaryMemory()
        for address,size in ((0x1000,256),(0x2000,24),(0x3000,24),(0x4000,208),
                             (0x5000,24),(0x5100,24),(0x6000,24),(0x677DC88,8)):
            memory.map(address,bytearray(size),name='MODEL close allocation',initialized=True)
        widths={0x10D8:4,0x1020:1,0x1055:1,0x108D:1}
        for address,value in values.items():memory.store(address,value,widths.get(address,8),source='MODEL input')
        original_store=memory.store
        def store(address,value,size,**kwargs):
            values[address]=value
            return original_store(address,value,size,**kwargs)
        memory.store=store
        for name in ('caller_mode1_srw_acquire','caller_mode1_srw_release'):
            del service.__dict__[name]
        port=row['_caller_mode1_port']
        port.pins=[]
        for address in (0x1078,0x1080):
            token,view=memory._pin_native_span(address,8,port)
            port.pins.append([token,view,(ctypes.c_ubyte*8).from_buffer(view)])
        tid=service._owner[1]
        service._closed=False
        runtime._main_generation=0
        service._crt_domains={tid:{'owner_state':{}}}
        runtime.invoke=lambda *args:None
        service._restore_retained_domain=lambda *args:None
        registrar=service._registrar=GuestExitRegistrar();registrar.bind(runtime)
        registrar.authorize_thread(row['thread_id'],service._close_token)
        signer=NS(runtime=runtime,_sign_owner=None)
        windows=NS(_thread=tid,_signer=signer,_registrar=registrar,_state='closing',_busy=False)
        close=runtime._primary_close_direct_owner=object.__new__(_CloseDirectOwner)
        close.active=True;close.thread=threading.get_ident();close.runtime=runtime
        close.signer=signer;close.windows=windows;close.registrar=registrar
        runtime._primary_entry_owner=signer;runtime._active_main=None
        def native(name):
            def call(*args):
                order.append(name)
                if name=='AcquireSRWLockExclusive':
                    self.assertFalse(service._execution.locked())
            return call
        service._heartbeat_import=lambda runtime,name:native(name)
        with patch('qq_nt_replica.primary_module_sync._quiescent',return_value=True), \
             patch.object(task_exit,'_srw',side_effect=srw), \
             patch.object(task_exit,'_function',side_effect=lambda *args:order.append('consumer_destroy')), \
             _ExecutionLease(registrar,closing=True):
            try:yield service,runtime,row,order
            finally:
                if service._execution.locked():service._execution.release()

    def test_control_can_return_before_acquire_or_during_native_acquire(self):
        for when in ('before','native'):
            with self.subTest(when=when),self.closing() as (service,runtime,row,order):
                original=service._heartbeat_import
                def returned():
                    runtime.memory.unmap(0x3000)
                    runtime.memory.unmap(0x5100)
                    row['state']='returned'
                    row['native_still_active']=False
                if when=='before':
                    service._private_online_exit_observer=lambda stage,obs:(returned() if stage=='before_destroy' else None) or True
                else:
                    def imports(actual,name):
                        call=original(actual,name)
                        def invoke(*args):
                            call(*args)
                            if name=='AcquireSRWLockExclusive':returned()
                        return invoke
                    service._heartbeat_import=imports
                service.finish_private_online_task(runtime)
                self.assertEqual(runtime.task_exit_states[0x1000],'complete')
                self.assertFalse(row['_caller_mode1_port'].pins)
                self.assertLess(order.index('ReleaseSRWLockExclusive'),order.index('join'))
                self.assertLess(order.index('join'),order.index('retire_launch'))
                self.assertLess(order.index('retire_launch'),order.index('consumer_destroy'))
                with self.assertRaises(PrimarySemanticUnavailable):service.finish_private_online_task(runtime)

    def test_private_interval_rejects_changed_bindings_without_retirement(self):
        for problem in ('lease','launch','port','reverse','region','pin','close'):
            with self.subTest(problem=problem),self.closing() as (service,runtime,row,order):
                original=service._heartbeat_import
                def imports(actual,name):
                    call=original(actual,name)
                    def invoke(*args):
                        call(*args)
                        if name!='AcquireSRWLockExclusive':return
                        if problem=='lease':service._registrar._leases[service._owner[1]].append(NS())
                        elif problem=='launch':row['_launch']=NS()
                        elif problem=='port':row['_caller_mode1_port']=NS()
                        elif problem=='reverse':runtime.memory.store(0x40C0,1,8,source='MODEL damage')
                        elif problem=='region':
                            runtime.memory.unmap(0x2000)
                            runtime.memory.map(0x2000,bytearray(24),name='MODEL replacement',initialized=True)
                            for off,value in ((0,_VTABLE),(8,0x1D019D0),(16,0x4000)):
                                runtime.memory.store(0x2000+off,value,8,source='MODEL replacement')
                        elif problem=='pin':row['_caller_mode1_port'].pins[1][0]=object()
                        else:runtime._primary_close_direct_owner.active=False
                    return invoke
                service._heartbeat_import=imports
                if problem=='lease':
                    # The real suspended lease detects the altered stack while resuming.
                    original_lease=service._registrar.current_lease()
                with self.assertRaises((InputError,AttributeError)):
                    service.finish_private_online_task(runtime)
                if problem=='lease':
                    service._registrar._leases[service._owner[1]][:]=[original_lease]
                    original_lease.suspended=False  # MODEL fixture disposal after deliberate resume failure.
                self.assertEqual(order.count('ReleaseSRWLockExclusive'),1)
                self.assertNotIn('join',order)
                self.assertNotIn('consumer_destroy',order)
                self.assertFalse(row['joined'])
                self.assertFalse(service._private_online_stop.active)

    def test_ordinary_context_still_requires_live_control(self):
        with self.closing() as (service,runtime,row,order):
            runtime.memory.unmap(0x3000)
            from qq_nt_replica.primary_memory import PrimaryMemoryLimit
            with self.assertRaises(PrimaryMemoryLimit):service._caller_mode1_context(runtime,row['_caller_mode1_port'])

    def test_post_acquire_failures_release_once_and_keep_first_exception(self):
        for problem in ('restore','save','execution','record','release','release_record','native'):
            with self.subTest(problem=problem),self.closing() as (service,runtime,row,order):
                first=RuntimeError('MODEL first '+problem)
                second=ValueError('MODEL release failed')
                imported=service._heartbeat_import
                def imports(actual,name):
                    call=imported(actual,name)
                    def invoke(*args):
                        call(*args)
                        if name=='AcquireSRWLockExclusive':
                            if problem=='native':raise first
                            if problem in ('restore','release'):
                                service._restore_retained_domain=lambda *args:(_ for _ in ()).throw(first)
                            elif problem=='save':service._save_domain=lambda:(_ for _ in ()).throw(first)
                            elif problem=='execution':
                                lock=service._execution
                                service._execution=NS(locked=lock.locked,release=lock.release,
                                    acquire=lambda:(_ for _ in ()).throw(first))
                        if name=='ReleaseSRWLockExclusive' and problem=='release':raise second
                    return invoke
                service._heartbeat_import=imports
                record=runtime.memory._record_native_write
                def write(token,port,*,source):
                    if source==('caller.SRW.release' if problem=='release_record' else 'caller.SRW.acquire') and problem in ('record','release_record'):
                        raise first
                    return record(token,port,source=source)
                runtime.memory._record_native_write=write
                with self.assertRaises(RuntimeError) as caught:service.finish_private_online_task(runtime)
                self.assertIs(caught.exception,first)
                self.assertEqual(order.count('ReleaseSRWLockExclusive'),0 if problem=='native' else 1)
                self.assertNotIn('join',order)
                self.assertNotIn('consumer_destroy',order)
                port=row['_caller_mode1_port']
                self.assertEqual(len(port.pins),2)
                if problem=='release':
                    self.assertEqual(port.state,'release_unknown')
                    self.assertIn(second,port.failures)
                    self.assertIs(port._srw_obligation.failure,second)
                elif problem=='native':self.assertEqual(port.state,'acquire_unknown')
                else:self.assertIsNone(port.held)
                with self.assertRaises((InputError,PrimarySemanticUnavailable)):
                    service.finish_private_online_task(runtime)
                self.assertEqual(order.count('ReleaseSRWLockExclusive'),0 if problem=='native' else 1)

    def test_combined_acquire_and_lease_restore_failures_keep_first_exception(self):
        for problem in ('native','execution','native_execution','execution_release'):
            with self.subTest(problem=problem),self.closing() as (service,runtime,row,order):
                first=RuntimeError('MODEL original acquire failure')
                execution_error=ValueError('MODEL secondary execution restore failure')
                release_error=ValueError('MODEL secondary release failure')
                lease=service._registrar.current_lease()
                imported=service._heartbeat_import
                def imports(actual,name):
                    call=imported(actual,name)
                    def invoke(*args):
                        call(*args)
                        if name=='AcquireSRWLockExclusive':
                            service._registrar._leases[service._owner[1]].append(NS())
                            if problem!='native':
                                lock=service._execution
                                error=execution_error if problem=='native_execution' else first
                                service._execution=NS(locked=lock.locked,release=lock.release,
                                    acquire=lambda:(_ for _ in ()).throw(error))
                            if problem in ('native','native_execution'):raise first
                        elif name=='ReleaseSRWLockExclusive' and problem=='execution_release':
                            raise release_error
                    return invoke
                service._heartbeat_import=imports
                try:
                    with self.assertRaises(RuntimeError) as caught:service.finish_private_online_task(runtime)
                finally:
                    # Dispose only this MODEL's deliberately broken lease stack.
                    service._registrar._leases[service._owner[1]][:]=[lease]
                    lease.suspended=False
                self.assertIs(caught.exception,first)
                port=row['_caller_mode1_port']
                self.assertTrue(any(isinstance(error,InputError) and
                    str(error)=='suspended exit lease stack changed' for error in port.failures))
                native_failed=problem in ('native','native_execution')
                self.assertEqual(order.count('ReleaseSRWLockExclusive'),0 if native_failed else 1)
                self.assertEqual(len(port.pins),2)
                self.assertNotIn('join',order)
                self.assertNotIn('consumer_destroy',order)
                self.assertFalse(row['joined'] or row['_launch'].retired)
                self.assertFalse(service._private_online_stop.active)
                if native_failed:self.assertEqual(port.state,'acquire_unknown')
                elif problem=='execution_release':
                    self.assertEqual(port.state,'release_unknown')
                    self.assertIs(port._srw_obligation.failure,release_error)
                else:
                    self.assertEqual(port.state,'idle')
                    self.assertIsNone(port.held)
                if problem=='native_execution':self.assertIn(execution_error,port.failures)
