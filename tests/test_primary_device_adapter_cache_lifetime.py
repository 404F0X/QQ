"""Controlled model checks; patched Windows identities are never native evidence."""
import threading
import unittest
from contextlib import ExitStack
from types import SimpleNamespace as NS
from unittest.mock import patch

import test_provider_cache_upper_delete as provider_cache
from qq_nt_replica import primary_device_adapters as adapters
from qq_nt_replica.primary_custom_allocator import (
    CustomDomainUnsupported, ModelAllocatorIssuer, dispose_model_allocator,
)
from qq_nt_replica.primary_host_services import GuestExitRegistrar
from qq_nt_replica.primary_memory import PrimaryMemoryLimit
from qq_nt_replica.primary_worker_consumer import _invoke
from qq_nt_replica.errors import InputError


class AdapterCacheLifetime(unittest.TestCase):
    def model(self, crt=False):
        r, reg = provider_cache.CacheUpperDelete().fixture(crt)
        head = r.image_base + 0x677BF68
        r.memory.write(head, bytes(24), source='explicit model empty adapter cache')
        r.memory.store(head, head + 8, 8, source='explicit model adapter sentinel')
        return r, reg

    def synthetic_windows_boundary(self, r, reg):
        # Only Windows issuer/owner type and close-owner validity are isolated.
        # Actual selector, allocator, tree insert, records, leases, callback loop,
        # source destructors, native-pin guards and storage frees remain real.
        from qq_nt_replica import primary_windows_allocator_issuer as wi
        from qq_nt_replica import primary_windows_signer as ws
        from qq_nt_replica import primary_sign_lifecycle as lifecycle
        issuer = r._primary_allocator_issuer
        owner = NS(_signer=r._primary_entry_owner, _registrar=reg,
                   _thread=threading.get_native_id(), _state='open')
        issuer.owner, issuer.registrar = owner, reg
        stack = ExitStack()
        stack.enter_context(patch.object(wi, 'WindowsAllocatorIssuer', ModelAllocatorIssuer))
        stack.enter_context(patch.object(ws, 'WindowsSigner', NS))
        stack.enter_context(patch.object(lifecycle, '_CloseDirectOwner', NS))
        return stack, owner

    def worker_node(self, r, reg, publish=True):
        ready, finish = threading.Event(), threading.Event()
        result = {}
        def worker():
            try:
                with reg.operation():
                    result['thread'] = threading.get_ident()
                    result['node'] = adapters._cache_node(r, 3) if publish else _invoke(r, 0xB75000, 72)
            except BaseException as error:
                result['error'] = error
            finally:
                ready.set()
                finish.wait(10)
        thread = threading.Thread(target=worker)
        thread.start()
        def stop():
            finish.set()
            thread.join(2)
            self.assertFalse(thread.is_alive())
        self.addCleanup(stop)
        self.assertTrue(ready.wait(5))
        if 'error' in result:
            raise result['error']
        self.assertNotEqual(result['thread'], threading.get_ident())
        return result['node'], result['thread']

    def close_context(self, r, reg, owner):
        owner._state = 'closing'
        close = NS(runtime=r, signer=r._primary_entry_owner, windows=owner,
                   registrar=reg, valid=lambda: True)
        r._primary_close_direct_owner = close
        return close

    def dispose(self, r):
        r.__dict__.pop('_primary_close_direct_owner', None)
        dispose_model_allocator(r)

    def test_synthetic_boundary_worker_publication_creator_registered_free(self):
        for crt in (False, True):
            with self.subTest(crt=crt):
                r, reg = self.model(crt)
                boundary, owner = self.synthetic_windows_boundary(r, reg)
                try:
                    with boundary:
                        reg(r.image_base + 0x1BEA4E0)
                        node, worker = self.worker_node(r, reg)
                        backend = r._custom_allocator_backend
                        upper = backend.records[node]
                        region = upper[0]
                        lifetime = region._adapter_cache_lifetime
                        self.assertIs(lifetime.upper_record, upper)
                        self.assertEqual(upper[3], worker)
                        if not crt:
                            self.assertIs(lifetime.storage_record, backend.storage.live[node])
                            self.assertEqual(backend.storage.live[node][3], worker)
                        # Re-reading an existing node never rebinds its lifetime.
                        with reg.operation():
                            self.assertEqual(adapters._cache_node(r, 3), node)
                        self.assertIs(region._adapter_cache_lifetime, lifetime)
                        self.close_context(r, reg, owner)
                        with patch.object(backend.storage, 'free', wraps=backend.storage.free) as lower:
                            reg.close()
                        self.assertEqual(reg._records[0].status, 'completed')
                        self.assertNotIn(node, backend.records)
                        self.assertNotIn(node, backend.storage.live)
                        self.assertEqual(lower.call_count, 0 if crt else 1)
                        self.assertEqual(upper[3], worker)
                        if not crt:
                            self.assertEqual(backend.storage.source_free_seen.count(lifetime.storage_record), 1)
                finally:
                    self.dispose(r)

    def test_synthetic_windows_domain_missing_binding_or_bad_owner_still_fails(self):
        for fault in ('issuer','backend','owner'):
            with self.subTest(fault=fault):
                r,reg=self.model()
                boundary,owner=self.synthetic_windows_boundary(r,reg)
                backend=r._custom_allocator_backend
                issuer=r._primary_allocator_issuer
                insert=adapters._Tree.insert
                def inserted(tree,*args):
                    node=insert(tree,*args)
                    if fault=='backend':del r._custom_allocator_backend
                    if fault=='owner':issuer.owner=NS(_signer=NS())
                    return node
                try:
                    with boundary,reg.operation():
                        reg(r.image_base+0x1BEA4E0)
                        if fault=='issuer':r._primary_allocator_issuer=None
                        error=AttributeError if fault=='backend' else (CustomDomainUnsupported if fault=='issuer' else InputError)
                        with patch.object(adapters._Tree,'insert',new=inserted),self.assertRaises(error):
                            adapters._cache_node(r,3)
                        for record in backend.records.values():
                            self.assertFalse(hasattr(record[0],'_adapter_cache_lifetime'))
                        if fault=='issuer':self.assertFalse(backend.records)
                        else:self.assertEqual(len(backend.records),1)
                finally:
                    r._custom_allocator_backend=backend
                    r._primary_allocator_issuer=issuer
                    issuer.owner=owner
                    self.dispose(r)

    def test_original_model_worker_pointers_still_thread_bound(self):
        for publish in (False, True):
            with self.subTest(tree_node=publish):
                r, reg = self.model()
                try:
                    pointer, _ = self.worker_node(r, reg, publish=publish)
                    original = r._custom_allocator_backend.records[pointer]
                    self.assertFalse(hasattr(original[0], '_adapter_cache_lifetime'))
                    with reg.operation(), self.assertRaises(CustomDomainUnsupported):
                        _invoke(r, 0xB75029, pointer)
                    self.assertIs(r._custom_allocator_backend.records[pointer], original)
                finally:
                    self.dispose(r)

    def test_publication_failure_does_not_grant_lifetime(self):
        # No pending registered destructor: all live upper/lower metadata survives.
        r, reg = self.model()
        boundary, owner = self.synthetic_windows_boundary(r, reg)
        try:
            with boundary:
                with reg.operation(), self.assertRaises(InputError):
                    adapters._cache_node(r, 3)
                with reg.operation():
                    reg(r.image_base + 0x1BEA4E0)
                    existing = adapters._cache_node(r, 3)
            backend = r._custom_allocator_backend
            node = r.memory.load(r.image_base + 0x677BF70, 8)
            self.assertIn(node, backend.records)
            self.assertIn(node, backend.storage.live)
            self.assertFalse(hasattr(backend.records[node][0], '_adapter_cache_lifetime'))
            self.assertEqual(existing, node)
        finally:
            self.dispose(r)

    def test_interrupted_insert_does_not_publish(self):
        r, reg = self.model()
        boundary, owner = self.synthetic_windows_boundary(r, reg)
        try:
            with boundary:
                reg(r.image_base + 0x1BEA4E0)
                with reg.operation(), patch.object(adapters._Tree, 'balance', side_effect=InputError('interrupted insert')):
                    with self.assertRaisesRegex(InputError, 'interrupted insert'):
                        adapters._cache_node(r, 3)
                node = r.memory.load(r.image_base + 0x677BF70, 8)
                self.assertIn(node, r._custom_allocator_backend.records)
                self.assertFalse(hasattr(r._custom_allocator_backend.records[node][0], '_adapter_cache_lifetime'))
        finally:
            self.dispose(r)

    def test_synthetic_boundary_rejects_changed_ownership_before_free(self):
        for fault in ('epoch', 'runtime', 'backing', 'header', 'family', 'lower',
                      'native_pin', 'wrong_exit', 'no_close', 'invalid_close', 'no_closing_lease'):
            with self.subTest(fault=fault):
                r, reg = self.model()
                boundary, owner = self.synthetic_windows_boundary(r, reg)
                backend = r._custom_allocator_backend
                restore = lambda: None
                try:
                    with boundary:
                        reg(r.image_base + 0x1BEA4E0)
                        node, _ = self.worker_node(r, reg)
                        original = backend.records[node]
                        region = original[0]
                        lifetime = region._adapter_cache_lifetime
                        close = self.close_context(r, reg, owner)
                        if fault == 'epoch':
                            backend.records[node] = original[:2] + (object(),) + original[3:]
                            restore = lambda: backend.records.__setitem__(node, original)
                        elif fault == 'runtime':
                            issuer = r._primary_allocator_issuer
                            issuer.runtime = NS()
                            restore = lambda: setattr(issuer, 'runtime', r)
                        elif fault == 'backing':
                            backing = region.data
                            region.data = memoryview(bytearray(backing))
                            restore = lambda: setattr(region, 'data', backing)
                        elif fault == 'header':
                            header = lifetime.header[0]
                            backing = header.data
                            header.data = memoryview(bytearray(backing))
                            restore = lambda: setattr(header, 'data', backing)
                        elif fault == 'family':
                            backend.records[node] = original[:-1] + ('CRT',)
                            restore = lambda: backend.records.__setitem__(node, original)
                        elif fault == 'lower':
                            lower = backend.storage.live[node]
                            backend.storage.live[node] = lower[:-1] + (1,)
                            restore = lambda: backend.storage.live.__setitem__(node, lower)
                        elif fault == 'native_pin':
                            issuer = object()
                            token, view = r.memory._pin_native_span(node, 72, issuer)
                            def restore():
                                r.memory._unpin_native_span(token, issuer)
                                view.release()
                        elif fault == 'wrong_exit':
                            # Same address/status cannot substitute another record identity.
                            from qq_nt_replica.primary_host_services import _ExitRecord
                            reg._records[0] = _ExitRecord(0, r.image_base + 0x1BEA4E0)
                        elif fault == 'no_close':
                            del r._primary_close_direct_owner
                        elif fault == 'invalid_close':
                            close.valid = lambda: False
                        elif fault == 'no_closing_lease':
                            with reg.operation(), self.assertRaises(CustomDomainUnsupported):
                                adapters.destroy_cache(r)
                            self.assertIn(node, backend.records)
                            continue
                        with patch.object(backend.storage, 'free', wraps=backend.storage.free) as free:
                            with self.assertRaises((InputError, CustomDomainUnsupported, PrimaryMemoryLimit)):
                                reg.close()
                        self.assertEqual(free.call_count, 0)
                        self.assertIn(node, backend.records)
                        self.assertIn(node, backend.storage.live)
                        self.assertIs(r.memory._span(node, 72)[0], region)
                finally:
                    restore()
                    self.dispose(r)

    def test_synthetic_boundary_wrong_delete_callee_rejected(self):
        r, reg = self.model()
        boundary, owner = self.synthetic_windows_boundary(r, reg)
        try:
            with boundary:
                reg(r.image_base + 0x1BEA4E0)
                node, _ = self.worker_node(r, reg)
                self.close_context(r, reg, owner)
                # Keep the real source frames but alter just the requested delete entry.
                invoke = adapters._invoke
                def wrong(runtime, rva, *values, **kwargs):
                    return invoke(runtime, 0xB758ED if rva == 0xB75029 else rva, *values, **kwargs)
                with patch.object(adapters, '_invoke', side_effect=wrong):
                    with self.assertRaises(CustomDomainUnsupported):
                        reg.close()
                self.assertIn(node, r._custom_allocator_backend.records)
                self.assertIn(node, r._custom_allocator_backend.storage.live)
        finally:
            self.dispose(r)


if __name__ == '__main__':
    unittest.main()
