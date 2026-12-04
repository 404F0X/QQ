"""MODEL Windows identity boundary; real key, registrar, leases and frees."""
import threading
from unittest.mock import patch
import test_primary_device_adapter_cache_lifetime as adapter_model
import unittest
from qq_nt_replica import primary_notification_integrity_files as integrity
from qq_nt_replica.primary_worker_consumer import _invoke
from qq_nt_replica.primary_custom_allocator import CustomDomainUnsupported
from qq_nt_replica.errors import InputError

class IntegrityKeyLifetime(unittest.TestCase):
    model=adapter_model.AdapterCacheLifetime.model
    synthetic_windows_boundary=adapter_model.AdapterCacheLifetime.synthetic_windows_boundary
    close_context=adapter_model.AdapterCacheLifetime.close_context
    dispose=adapter_model.AdapterCacheLifetime.dispose
    def worker_key(self,r,reg):
        ready,finish=threading.Event(),threading.Event();result={}
        def worker():
            try:
                with reg.operation():
                    integrity._key(r)
                    result['pointer']=r.memory.load(r.image_base+0x6D88EC8,8)
                    result['thread']=threading.get_ident()
            except BaseException as error:result['error']=error
            finally:ready.set();finish.wait(10)
        thread=threading.Thread(target=worker);thread.start()
        def stop():
            finish.set();thread.join(2);self.assertFalse(thread.is_alive())
        self.addCleanup(stop);self.assertTrue(ready.wait(5))
        if 'error' in result:raise result['error']
        self.assertNotEqual(result['thread'],threading.get_ident())
        return result['pointer'],result['thread']

    def test_key_worker_close(self):
        for crt in (False,True):
            r,reg=self.model(crt);boundary,owner=self.synthetic_windows_boundary(r,reg)
            try:
                with boundary:
                    pointer,worker=self.worker_key(r,reg);backend=r._custom_allocator_backend
                    upper=backend.records[pointer];life=upper[0]._integrity_key_lifetime
                    self.assertEqual(upper[3],worker)
                    self.close_context(r,reg,owner);reg.close()
                    self.assertNotIn(pointer,backend.records);self.assertNotIn(pointer,backend.storage.live)
                    self.assertEqual(life.exit_record.status,'completed')
                    if not crt:self.assertIn(life.storage_record,backend.storage.source_free_seen)
                    with self.assertRaises(InputError):_invoke(r,0xB75029,pointer)
            finally:self.dispose(r)

    def test_key_rejects_changed_ownership(self):
        for fault in ('record','epoch','backing','descriptor','nonclosing'):
            with self.subTest(fault=fault):
                r,reg=self.model();boundary,owner=self.synthetic_windows_boundary(r,reg);restore=lambda:None
                try:
                    with boundary:
                        pointer,_=self.worker_key(r,reg);backend=r._custom_allocator_backend
                        upper=backend.records[pointer];region=upper[0]
                        self.close_context(r,reg,owner)
                        if fault=='record':
                            from qq_nt_replica.primary_host_services import _ExitRecord
                            reg._records[0]=_ExitRecord(0,r.image_base+0x35BDB60)
                        elif fault=='epoch':
                            backend.records[pointer]=upper[:2]+(object(),)+upper[3:]
                            restore=lambda:backend.records.__setitem__(pointer,upper)
                        elif fault=='backing':
                            backing=region.data;region.data=memoryview(bytearray(backing))
                            restore=lambda:setattr(region,'data',backing)
                        elif fault=='descriptor':r.memory.store(r.image_base+0x6D88ED8,pointer,8,source='MODEL corruption')
                        elif fault=='nonclosing':
                            with reg.operation(),self.assertRaises(CustomDomainUnsupported):integrity.invoke(r,0x35BDB60,())
                            continue
                        with self.assertRaises((InputError,CustomDomainUnsupported)):reg.close()
                        self.assertIn(pointer,backend.records);self.assertIn(pointer,backend.storage.live)
                finally:restore();self.dispose(r)
