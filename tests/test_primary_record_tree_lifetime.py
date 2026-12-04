"""Controlled Windows identity boundary; never genuine Windows ownership proof."""
import threading
import unittest
from contextlib import nullcontext
from types import SimpleNamespace as NS
from unittest.mock import patch

import test_provider_cache_upper_delete as allocation_fixture
import test_primary_device_adapter_cache_lifetime as adapter_fixture
from qq_nt_replica import primary_device_records as records
from qq_nt_replica.primary_custom_allocator import CustomDomainUnsupported, dispose_model_allocator
from qq_nt_replica.primary_logger import _String
from qq_nt_replica.primary_host_services import _ExitRecord, _ExecutionLease
from qq_nt_replica.primary_worker_consumer import _invoke
from qq_nt_replica.primary_memory import PrimaryMemoryLimit
from qq_nt_replica.errors import InputError


class RecordTreeLifetime(unittest.TestCase):
    def fixture(self,crt=False):
        r,reg=allocation_fixture.CacheUpperDelete().fixture(crt)
        head=r.image_base+0x6751D98
        r.memory.write(head,bytes(24),source='MODEL empty original global record tree')
        r.memory.store(head,head+8,8,source='MODEL original record tree sentinel')
        return r,reg

    def boundary(self,r,reg):
        return adapter_fixture.AdapterCacheLifetime().synthetic_windows_boundary(r,reg)

    def close_owner(self,r,reg,owner):
        owner._state='closing'
        r._primary_close_direct_owner=NS(runtime=r,signer=r._primary_entry_owner,windows=owner,
                                       registrar=reg,valid=lambda:True)

    def dispose(self,r):
        r.__dict__.pop('_primary_close_direct_owner',None)
        dispose_model_allocator(r)

    def worker_publish(self,r,reg,keys=(3,),duplicate=False,head=None,transient=False):
        head=r.image_base+0x6751D98 if head is None else head
        ready,stop=threading.Event(),threading.Event();result={'rows':[]}
        def worker():
            try:
                with reg.operation():
                    result['thread']=threading.get_ident()
                    pair,out=r._operator_new(32),r._operator_new(16)
                    try:
                        for key in keys:
                            raw=b'short' if key==9 else b'MODEL long record '+str(key).encode()*35
                            r.memory.store(pair,key,4,source='MODEL input record key')
                            value=_String.construct(r,raw)
                            payload=value.get(16,8) if value.get(0,1)&1 else None
                            record=r._custom_allocator_backend.records.get(payload)
                            if transient:
                                result['rows'].append((key,0,payload,record,raw))
                                continue
                            value.write_to(pair+8)
                            records.insert_record(r,head,out,pair)
                            node=r.memory.load(out,8)
                            result['rows'].append((key,node,payload,record,raw))
                        if duplicate:
                            r.memory.store(pair,keys[0],4,source='MODEL duplicate input key')
                            value=_String.construct(r,b'MODEL duplicate candidate'*3)
                            pointer=value.get(16,8)
                            result['duplicate']=(pointer,r._custom_allocator_backend.records[pointer])
                            value.write_to(pair+8)
                            records.insert_record(r,head,out,pair)
                            result['duplicate_inserted']=r.memory.load(out+8,1)
                    finally:
                        r._free_allocation(out);r._free_allocation(pair)
            except BaseException as error:result['error']=error
            finally:
                ready.set();stop.wait(10)
        thread=threading.Thread(target=worker);thread.start()
        def finish():
            stop.set();thread.join(2);self.assertFalse(thread.is_alive())
        self.addCleanup(finish)
        self.assertTrue(ready.wait(5))
        if 'error' in result:raise result['error']
        self.assertNotEqual(result['thread'],threading.get_ident())
        return result

    def test_registered_creator_close_postorder_multinode_rotations_custom_crt(self):
        for crt in (False,True):
            with self.subTest(crt=crt):
                r,reg=self.fixture(crt);boundary,owner=self.boundary(r,reg)
                try:
                    with boundary:
                        reg(r.image_base+0xBEE430)
                        result=self.worker_publish(r,reg,(3,1,2,5,4,6,9),duplicate=True)
                        backend=r._custom_allocator_backend
                        self.assertNotEqual(r.memory.load(r.image_base+0x6751DA0,8),result['rows'][0][1])
                        self.assertEqual(r.memory.load(r.image_base+0x6751DA8,8),7)
                        duplicate,duplicate_record=result['duplicate']
                        self.assertEqual(result['duplicate_inserted'],0)
                        self.assertNotIn(duplicate,backend.records)
                        self.assertFalse(hasattr(duplicate_record[0],'_record_tree_lifetime'))
                        lifetimes=[]
                        for key,node,payload,record,raw in result['rows']:
                            if payload is None:
                                self.assertFalse(r.memory.load(node+40,1)&1)
                                continue
                            life=record[0]._record_tree_lifetime;lifetimes.append(life)
                            self.assertIs(life.upper_record,record)
                            self.assertEqual(record[3],result['thread'])
                            self.assertEqual(life.node,node)
                            if not crt:self.assertIs(life.storage_record,backend.storage.live[payload])
                        deleted=[];dispatch=backend.dispatch
                        def observed(rva,values):
                            value=dispatch(rva,values)
                            if rva==0xB75029:deleted.append(values[0])
                            return value
                        self.close_owner(r,reg,owner)
                        with patch.object(backend,'dispatch',side_effect=observed):reg.close()
                        self.assertEqual(reg._records[0].status,'completed')
                        self.assertCountEqual(deleted,[row[2] for row in result['rows'] if row[2] is not None])
                        for key,node,payload,record,raw in result['rows']:
                            self.assertNotIn(node,r.allocations)
                            if payload is not None:
                                self.assertEqual(deleted.count(payload),1)
                                self.assertNotIn(payload,backend.records)
                                self.assertNotIn(payload,backend.storage.live)
                                self.assertNotIn(payload,r.allocations)
                        if not crt:
                            for life in lifetimes:
                                self.assertEqual(sum(item is life.storage_record for item in backend.storage.source_free_seen),1)
                finally:self.dispose(r)

    def test_record_lifetime_rejects_changed_identity_before_any_payload_free(self):
        for fault in ('epoch','family','lower','node_backing','payload_backing','descriptor','detached',
                      'native_pin','wrong_exit','no_close','invalid_close','nonclosing','direct_delete'):
            with self.subTest(fault=fault):
                r,reg=self.fixture();boundary,owner=self.boundary(r,reg);restore=lambda:None
                try:
                    with boundary:
                        reg(r.image_base+0xBEE430)
                        result=self.worker_publish(r,reg)
                        key,node,payload,record,raw=result['rows'][0]
                        backend=r._custom_allocator_backend;life=record[0]._record_tree_lifetime
                        self.close_owner(r,reg,owner)
                        if fault=='epoch':
                            backend.records[payload]=record[:2]+(object(),)+record[3:]
                            restore=lambda:backend.records.__setitem__(payload,record)
                        elif fault=='family':
                            backend.records[payload]=record[:-1]+('CRT',)
                            restore=lambda:backend.records.__setitem__(payload,record)
                        elif fault=='lower':
                            lower=backend.storage.live[payload]
                            backend.storage.live[payload]=lower[:-1]+(1,)
                            restore=lambda:backend.storage.live.__setitem__(payload,lower)
                        elif fault in ('node_backing','payload_backing'):
                            region=life.node_region if fault=='node_backing' else record[0]
                            backing=region.data;region.data=memoryview(bytearray(backing))
                            restore=lambda:setattr(region,'data',backing)
                        elif fault=='descriptor':
                            previous=r.memory.load(node+48,8)
                            r.memory.store(node+48,previous-1,8,source='MODEL replaced String length')
                            restore=lambda:r.memory.store(node+48,previous,8,source='MODEL restore test metadata')
                        elif fault=='detached':
                            r.memory.store(node+16,node,8,source='MODEL wrong current root parent')
                        elif fault=='native_pin':
                            issuer=object();token,view=r.memory._pin_native_span(payload,record[1],issuer)
                            def restore():
                                r.memory._unpin_native_span(token,issuer);view.release()
                        elif fault=='wrong_exit':reg._records[0]=_ExitRecord(0,r.image_base+0xBEE430)
                        elif fault=='no_close':del r._primary_close_direct_owner
                        elif fault=='invalid_close':r._primary_close_direct_owner.valid=lambda:False
                        with patch.object(backend.storage,'free',wraps=backend.storage.free) as freed:
                            if fault=='nonclosing':
                                with reg.operation(),self.assertRaises(CustomDomainUnsupported):records._destroy_record_tree(r,node)
                            elif fault=='direct_delete':
                                reg._lifecycle='closing'
                                with _ExecutionLease(reg,closing=True),self.assertRaises(CustomDomainUnsupported):_invoke(r,0xB75029,payload)
                            else:
                                with self.assertRaises((InputError,CustomDomainUnsupported,PrimaryMemoryLimit)):reg.close()
                        self.assertEqual(freed.call_count,0)
                        self.assertIn(payload,backend.records);self.assertIn(payload,backend.storage.live)
                        self.assertIn(node,r.allocations)
                finally:
                    restore();self.dispose(r)

    def test_unpublished_or_other_tree_does_not_gain_cross_thread_free(self):
        for windows,other_tree,transient in ((False,False,False),(True,True,False),(True,False,True)):
            with self.subTest(windows=windows,other_tree=other_tree,transient=transient):
                r,reg=self.fixture()
                boundary,owner=self.boundary(r,reg) if windows else (nullcontext(),None)
                try:
                    with boundary:
                        reg(r.image_base+0xBEE430)
                        head=None
                        if other_tree:
                            head=r._operator_new(24);r.memory.write(head,bytes(24),source='MODEL another tree')
                            r.memory.store(head,head+8,8,source='MODEL another sentinel')
                        result=self.worker_publish(r,reg,head=head,transient=transient)
                        payload=result['rows'][0][2]
                        self.assertFalse(hasattr(r._custom_allocator_backend.records[payload][0],'_record_tree_lifetime'))
                        with reg.operation(),self.assertRaises(CustomDomainUnsupported):_invoke(r,0xB75029,payload)
                        self.assertIn(payload,r._custom_allocator_backend.records)
                finally:self.dispose(r)

    def test_lower_revalidates_after_upper_preflight_and_publication_failure_is_unlicensed(self):
        r,reg=self.fixture();boundary,owner=self.boundary(r,reg)
        lower=None;payload=None
        try:
            with boundary:
                reg(r.image_base+0xBEE430)
                row=self.worker_publish(r,reg)['rows'][0]
                payload=row[2];backend=r._custom_allocator_backend
                lower=backend.storage.live[payload]
                original_free=backend.storage.free
                def changed(pointer):
                    backend.storage.live[pointer]=lower[:-1]+(1,)
                    return original_free(pointer)
                self.close_owner(r,reg,owner)
                before=len(backend.storage.source_free_seen)
                with patch.object(backend.storage,'free',side_effect=changed) as free:
                    with self.assertRaises(InputError):reg.close()
                self.assertEqual(free.call_count,1)
                self.assertEqual(len(backend.storage.source_free_seen),before)
                self.assertIn(payload,backend.records);self.assertIn(payload,backend.storage.live)
        finally:
            if lower is not None:r._custom_allocator_backend.storage.live[payload]=lower
            self.dispose(r)
        r,reg=self.fixture();boundary,owner=self.boundary(r,reg)
        try:
            with boundary:
                with self.assertRaises(InputError):self.worker_publish(r,reg)
                backend=r._custom_allocator_backend
                self.assertEqual(len(backend.records),1)
                self.assertFalse(any(hasattr(record[0],'_record_tree_lifetime') for record in backend.records.values()))
        finally:self.dispose(r)

    def test_data_storage_global_tree_needs_no_windows_publication_interface(self):
        from qq_nt_replica.primary_device_record_collector import _StringStorage
        data=_StringStorage();head=data.image_base+0x6751D98
        data.memory.map(head,bytearray(24),name='MODEL original data tree',initialized=True)
        data.memory.store(head,head+8,8,source='MODEL data sentinel')
        pair,out=data.allocate(32),data.allocate(16)
        try:
            data.memory.store(pair,1,4,source='MODEL data key')
            _String.construct(data,b'data long payload'*4).write_to(pair+8)
            records.insert_record(data,head,out,pair)
            node=data.memory.load(out,8);payload=data.memory.load(node+56,8)
            self.assertFalse(hasattr(data.memory._span(payload,1)[0],'_record_tree_lifetime'))
            records._destroy_record_tree(data,node)
            self.assertNotIn(payload,data.allocations);self.assertNotIn(node,data.allocations)
        finally:data.close()


if __name__=='__main__':unittest.main()
